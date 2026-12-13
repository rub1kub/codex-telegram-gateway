"""Offline checks. No VPN, subscription, Telegram session or GitHub token needed."""
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from urllib.request import Request

import gateway as gw


DE = {"country": "DE", "host": "192.0.2.1", "port": 443}
PL = {"country": "PL", "host": "192.0.2.2", "port": 443}


class GatewayTests(unittest.TestCase):
    def test_https_origin_is_required(self):
        for url in ("http://example.invalid", "https://alice@example.invalid",
                    "https://example.invalid:0", "https://example.invalid/#x",
                    "https://example.invalid\\other", "https://example.invalid/a\nb"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                gw.subscription_origin(url)
        self.assertEqual(gw.subscription_origin("https://example.invalid"), ("example.invalid", 443))

    def test_no_redirect_to_another_provider(self):
        handler = gw.SameProvider()
        req = Request("https://example.invalid")
        for destination in ("https://other.invalid", "https://example.invalid:8443",
                            "http://example.invalid"):
            with self.assertRaises(ValueError):
                handler.redirect_request(req, None, 302, "", {}, destination)
        scoped = handler.redirect_request(req, None, 302, "", {}, "https://example.invalid:443/next")
        self.assertTrue(scoped.full_url.endswith("/next"))

    def test_secret_prompt_refuses_noninteractive_input(self):
        with patch.object(gw.sys, "stdin", io.StringIO("not-a-subscription")):
            with self.assertRaises(ValueError):
                gw.ask_subscription()

    def test_probe_timeout_is_recoverable(self):
        with patch.object(gw.socket, "create_connection", side_effect=TimeoutError):
            self.assertEqual(gw.http_probe(1, gw.OPENAI_API), "")

    def test_check_requires_both_services_and_correct_country(self):
        with patch.object(gw, "http_probe", return_value="405") as codex, \
                patch.object(gw, "telegram_probe", return_value=True) as tg, \
                patch.object(gw, "detect_country", return_value="PL"):
            self.assertTrue(gw.check(1, "PL")["ok"])
            self.assertFalse(gw.check(1, "DE")["ok"])
            tg.return_value = False
            self.assertFalse(gw.check(1, "PL")["ok"])
            tg.return_value = True
            codex.return_value = "503"
            self.assertFalse(gw.check(1, "PL")["ok"])

    def test_failover_in_both_directions(self):
        for current, other in ((DE, PL), (PL, DE)):
            with self.subTest(source=current["country"]), \
                    patch.object(gw, "test_candidate", return_value={"ok": True}):
                node, _ = gw.choose([current, other], current=current, failed=True)
                self.assertEqual(node, other)

    def test_hot_spare_is_distinct_and_not_on_cooldown(self):
        alt = dict(DE, host="192.0.2.3")
        aliases = [DE, dict(DE, country="PL"), alt, PL, dict(PL)]
        self.assertEqual(gw.reserve_candidates(aliases, DE, {}, 10), [PL, alt])
        self.assertEqual(gw.reserve_candidates(aliases, DE, {gw.node_key(PL): 15}, 10), [alt])

    def make_supervisor(self):
        s = gw.Supervisor({"url": "https://example.invalid", "nodes": [DE, PL],
                           "fetched": time.time()}, Mock())
        self.addCleanup(s.pool.shutdown)
        s.relay.closed.is_set.return_value = False
        s.active = s.relay.active = Mock(node=DE, region="DE")
        s.spares = [Mock(node=PL, region="PL")]
        s.next_reserve = float("inf")
        s.active.probe.return_value = {"ok": False}
        s.spares[0].probe.return_value = {"ok": True}
        s.maintain = Mock()
        s.snapshot = Mock()
        return s

    @patch.object(gw, "persist")
    def test_transient_timeout_keeps_current_route(self, persist):
        s = self.make_supervisor()
        s.step()
        self.assertEqual(s.failures, 1)
        s.next_check = 0
        s.active.probe.return_value = {"ok": True}
        s.step()
        self.assertEqual(s.failures, 0)
        s.relay.select.assert_not_called()
        s.active.close.assert_not_called()
        persist.assert_not_called()

    @patch.object(gw, "persist")
    def test_two_failures_promote_verified_spare_and_retire_old_core(self, persist):
        s = self.make_supervisor()
        primary, spare = s.active, s.spares[0]
        s.step()
        s.next_check = 0
        s.step()
        s.relay.select.assert_called_once_with(spare)
        spare.probe.assert_called_with(via_port=gw.PORT)
        self.assertIs(s.active, spare)
        self.assertEqual(s.spares, [])
        primary.close.assert_called_once()
        persist.assert_called_once()

    @patch.object(gw, "persist")
    def test_unhealthy_spare_does_not_kill_original(self, persist):
        s = self.make_supervisor()
        primary, spare = s.active, s.spares[0]
        spare.probe.return_value = {"ok": False}
        s.failures = 1
        s.step()
        s.relay.select.assert_not_called()
        primary.close.assert_not_called()
        spare.close.assert_called_once()
        persist.assert_not_called()

    @patch.object(gw, "persist")
    def test_unverified_listener_reverts_without_saving(self, persist):
        s = self.make_supervisor()
        primary, spare = s.active, s.spares[0]
        spare.probe.side_effect = [{"ok": True}, {"ok": False}]
        s.failures = 1
        s.step()
        self.assertIs(s.active, primary)
        self.assertEqual([c.args[0] for c in s.relay.select.call_args_list], [spare, primary])
        primary.close.assert_not_called()
        spare.close.assert_called_once()
        persist.assert_not_called()

    @patch.object(gw, "persist")
    def test_dead_process_uses_spare_immediately(self, persist):
        s = self.make_supervisor()
        spare = s.spares[0]
        s.active.alive.return_value = False
        s.active.core.returncode = 1
        s.next_check = float("inf")
        s.step()
        self.assertIs(s.active, spare)
        s.relay.select.assert_called_with(spare)
        persist.assert_called_once()

    @patch.object(gw, "persist")
    def test_complete_outage_races_both_backups_immediately(self, persist):
        s = self.make_supervisor()
        primary, faulty = s.active, s.spares[0]
        primary.probe.return_value = {"ok": False, "telegram_dc_ok": 0, "codex_endpoint_http": None}
        faulty.probe.return_value = {"ok": False}
        good = Mock(node=dict(PL, country="IT", host="192.0.2.3"), region="IT")
        good.probe.return_value = {"ok": True}
        s.spares.append(good)
        s.step()
        self.assertIs(s.active, good)
        self.assertEqual(s.failures, 0)
        s.relay.select.assert_called_once_with(good)
        persist.assert_called_once()

    @patch.object(gw, "persist")
    def test_unverified_cached_exit_not_exposed_to_clients(self, persist):
        s = self.make_supervisor()
        s.relay.active = None
        s.spares = []
        s.active.probe.return_value = {"ok": False, "wrong_region": True}
        s.step()
        s.relay.select.assert_called_once_with(None)
        persist.assert_not_called()

    def test_region_filter_and_same_address_different_routes(self):
        base = "hysteria2://example@1.1.1.1:443?sni=example.invalid&insecure=0#"
        values = [base + flag for flag in ["🇷🇺", "🇺🇸", "🇯🇵", "🇩🇪 🇷🇺", "🇪🇺", "🇹🇷"]]
        values += [base.replace("example@", "other@") + "🇮🇹"]
        nodes = gw.parse_profiles(values)
        self.assertEqual([n["country"] for n in nodes], ["TR", "IT"])
        self.assertEqual(gw.reserve_candidates(nodes, nodes[0], {}, 1), [nodes[1]])
        with self.assertRaises(ValueError):
            gw.parse_profiles([base.replace("insecure=0", "insecure=1")+"🇹🇷"])
        self.assertNotIn("RU", gw.REGIONS)

    def test_tls_grpc_verification_cannot_be_disabled(self):
        line = ("vless://00000000-0000-4000-8000-000000000001@1.1.1.1:443?security=tls"
                "&type=grpc&sni=example.invalid&serviceName=test&allowInsecure=1#🇫🇷")
        node = gw.parse_profiles([line])[0]
        cfg = json.loads(gw.config(node, 12345))
        stream = cfg["outbounds"][0]["streamSettings"]
        self.assertNotIn("allowInsecure", stream["tlsSettings"])
        self.assertEqual(stream["network"], "grpc")
        self.assertEqual(stream["grpcSettings"]["serviceName"], "test")

    def test_older_cache_gets_a_regional_refresh(self):
        _, _, fetched = gw.migrate({"nodes": [DE], "fetched": 777})
        self.assertEqual(fetched, 0)

    def test_never_select_a_failed_node(self):
        with patch.object(gw, "test_candidate", return_value={"ok": False}) as probe:
            with self.assertRaises(ConnectionError):
                gw.choose([DE, dict(DE), PL], current=DE, failed=True)
            self.assertEqual(probe.call_count, 2)

    def test_fallback_does_not_replace_the_original_on_a_probe_error(self):
        with patch.object(gw, "start_core", side_effect=OSError("internal failure")):
            result = gw.test_candidate(PL)
        self.assertEqual(result, {"ok": False, "error": "OSError"})

    def test_config_uses_local_socks_only(self):
        node = dict(PL, fp="chrome", sni="example.invalid", pbk="", sid="", user="", flow="")
        cfg = json.loads(gw.config(node, 12345))
        self.assertEqual(cfg["inbounds"][0]["listen"], "127.0.0.1")
        self.assertEqual(cfg["inbounds"][0]["protocol"], "socks")
        self.assertEqual([o["protocol"] for o in cfg["outbounds"]], ["vless"])

    def test_cache_is_not_an_unencrypted_url_file(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(gw, "STATE", Path(folder) / "sample.dpapi"), \
                patch.object(gw, "dpapi", return_value=b"encrypted") as protect:
            gw.save({"url": "https://example.invalid", "nodes": [PL]})
            protect.assert_called_once()
            self.assertEqual(gw.STATE.read_bytes(), b"encrypted")

    @unittest.skipUnless(os.name == "nt", "requires Windows DPAPI")
    def test_windows_protect_round_trip(self):
        plain = b"synthetic test payload"
        encrypted = gw.dpapi(plain)
        self.assertNotEqual(encrypted, plain)
        self.assertEqual(gw.dpapi(encrypted, decrypt=True), plain)


if __name__ == "__main__":
    unittest.main()

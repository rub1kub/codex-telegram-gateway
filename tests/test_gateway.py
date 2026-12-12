"""Offline checks. No VPN, subscription, Telegram session or GitHub token needed."""
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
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
        with patch.object(gw.subprocess, "run", side_effect=subprocess.TimeoutExpired("probe", 7)):
            self.assertEqual(gw.curl(1, gw.OPENAI_API), "")

    def test_check_requires_both_services_and_correct_country(self):
        with patch.object(gw, "curl", return_value="405") as codex, \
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

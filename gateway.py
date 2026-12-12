"""User-level, loopback-only SOCKS5 gateway for ChatGPT and Telegram Desktop."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes as wt
import getpass
import http.client
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid
import warnings


ROOT = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "CodexTelegramGateway"
STATE = ROOT / "subscription.dpapi"
STATUS = ROOT / "status.json"
DEFAULT_CORE = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "FlyFrogLLC/Happ/core/xray.exe"
CORE = Path(os.environ.get("CTG_XRAY_PATH", DEFAULT_CORE))
CURL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/curl.exe"
INTERFACE = os.environ.get("CTG_INTERFACE", "Ethernet")
PORT = 28763
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
OPENAI_TRACE = "https://chatgpt.com/cdn-cgi/trace"
OPENAI_API = "https://chatgpt.com/backend-api/codex/responses"
REGIONS = {
    "DE": r"Германи[яию]|Germany|Deutschland|Frankfurt|🇩🇪",
    "PL": r"Польш[аиуе]|Poland|Polska|Warsaw|Warszawa|Варшава|🇵🇱",
}
# Built-in production IPv4 endpoints in Telegram Desktop (DC2 and DC4).
TELEGRAM_DC = ("149.154.167.51", "149.154.167.91")
HEALTH_INTERVAL = 30
CONFIRM_INTERVAL = 8
RETRY_INTERVAL = 20
REFRESH_INTERVAL = 86_400
REFRESH_RETRY = 180
PROBE_WORKERS = 4
NETWORK_ERRORS = (OSError, RuntimeError, ValueError, subprocess.SubprocessError, http.client.HTTPException)
LOG = logging.getLogger("codex_telegram_gateway")
LOG.addHandler(logging.NullHandler())


def enable_log():
    if any(isinstance(handler, RotatingFileHandler) for handler in LOG.handlers):
        return
    try:
        handler = RotatingFileHandler(ROOT / "gateway.log", maxBytes=256 * 1024,
                                      backupCount=3, encoding="utf-8")
    except OSError:
        return
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%dT%H:%M:%S%z"))
    LOG.addHandler(handler)
    LOG.setLevel(logging.INFO)
    LOG.propagate = False


def audit(event, **details):
    # Callers pass only region codes, counts, HTTP statuses and exception class names.
    LOG.info("%s %s", event, json.dumps(details, separators=(",", ":"), sort_keys=True))


def atomic(path, data):
    temp = path.with_name(path.name + "." + str(os.getpid()) + ".tmp")
    try:
        temp.write_bytes(data)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


class Blob(ctypes.Structure):
    _fields_ = [("length", wt.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def dpapi(data, decrypt=False):
    raw = ctypes.create_string_buffer(data)
    src = Blob(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_ubyte)))
    dst = Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(Blob)]
    if not fn(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(dst)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(dst.data, dst.length)
    finally:
        local_free = ctypes.windll.kernel32.LocalFree
        local_free.argtypes = [ctypes.c_void_p]
        local_free.restype = ctypes.c_void_p
        local_free(dst.data)


def subscription_origin(url):
    """Only explicit HTTPS URLs. Never put the URL in an exception message."""
    if not url or len(url) > 4096 or "\\" in url or any(
        c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url
    ):
        raise ValueError("invalid subscription URL")
    parts = urllib.parse.urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.fragment or parts.port == 0):
        raise ValueError("expected an HTTPS subscription without userinfo or a fragment")
    return parts.hostname.lower(), parts.port or 443


class SameProvider(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        if subscription_origin(new_url) != subscription_origin(req.full_url):
            raise ValueError("cross-origin subscription redirect rejected")
        return super().redirect_request(req, fp, code, msg, headers, new_url)


def profiles(url):
    subscription_origin(url)
    req = urllib.request.Request(url, headers={"User-Agent": "v2rayN"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), SameProvider)
    with opener.open(req, timeout=8) as res:
        raw = res.read(2_097_153)
    if len(raw) > 2_097_152:
        raise ValueError("subscription too large")
    if b"vless://" not in raw:
        raw = base64.b64decode(b"".join(raw.split()) + b"===")
    matches = []
    seen = set()
    for line in raw.decode("utf-8-sig").splitlines():
        if not line.startswith("vless://"):
            continue
        try:
            u = urllib.parse.urlsplit(line.strip())
            label = urllib.parse.unquote(u.fragment)
            regions = [code for code, pattern in REGIONS.items() if re.search(pattern, label, re.I)]
            if len(regions) != 1:
                continue
            country = regions[0]
            q = dict(urllib.parse.parse_qsl(u.query))
            if (q.get("security") != "reality" or q.get("type") not in ("tcp", "raw")
                or q.get("encryption", "none") != "none" or q.get("flow", "") not in ("", "xtls-rprx-vision")
                or q.get("headerType", "none") not in ("", "none")):
                continue
            host = str(ipaddress.IPv4Address(u.hostname))
            if not ipaddress.ip_address(host).is_global or ipaddress.ip_address(host).is_multicast or not u.port:
                continue
            user = str(uuid.UUID(u.username))
            if not re.fullmatch(r"[A-Za-z0-9_-]{42,44}", q["pbk"]):
                continue
            if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", q["sni"]) or not re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}", q.get("sid", "")):
                continue
            token = (host, u.port, user, q["pbk"], q.get("sid"), q["sni"])
            if token in seen:
                continue
            seen.add(token)
            item = {"country":country,"host":host,"port":u.port,"user":user,"pbk":q["pbk"],
                    "sni":q["sni"],"sid":q.get("sid",""),"fp":q.get("fp") or "chrome",
                    "flow":q.get("flow","")}
            rank = (bool(re.search(r"LTE|[0-9][.,][0-9]X", label, re.I)),
                    bool(re.search(r"Мост|Bridge", label,re.I)), bool(re.search(r"#\d+",label)))
            matches.append((rank,item))
        except (KeyError, ValueError):
            continue
    if not matches:
        raise ValueError("no compatible German or Polish nodes in the subscription")
    ordered = [entry for _, entry in sorted(matches, key=lambda x:x[0])]
    result = []
    for country in REGIONS:
        endpoints = set()
        for node in ordered:
            endpoint = (node["host"], node["port"])
            if node["country"] != country or endpoint in endpoints:
                continue
            endpoints.add(endpoint)
            result.append(node)
            if len(endpoints) == 8:
                break
    return result


def config(node, port, sniff=False):
    inbound = {"listen":"127.0.0.1", "port":port, "protocol":"socks",
               "settings":{"auth":"noauth", "udp":True, "ip":"127.0.0.1"}}
    if sniff:
        inbound["sniffing"] = {"enabled":True, "destOverride":["http","tls","quic"], "routeOnly":False}
    reality = {"fingerprint":node["fp"],"serverName":node["sni"],
               "password":node["pbk"],"shortId":node["sid"]}
    outbound = {"protocol":"vless", "settings":{"vnext":[{"address":node["host"],
                "port":node["port"],"users":[{"id":node["user"],"encryption":"none","flow":node["flow"]}]}]},
                "streamSettings":{"network":"tcp","security":"reality","realitySettings":reality,
                                  "sockopt":{"interface":INTERFACE}}}
    return json.dumps({"log":{"loglevel":"none"},"inbounds":[inbound],"outbounds":[outbound]}).encode()


def start_core(node, port):
    child = subprocess.Popen([str(CORE),"run","-format","json","-c","stdin:"],cwd=CORE.parent,
                             stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                             creationflags=HIDDEN)
    try:
        child.stdin.write(config(node, port, True))
        child.stdin.close()
        for _ in range(60):
            if child.poll() is not None:
                raise RuntimeError("local core exited")
            try:
                with socket.create_connection(("127.0.0.1",port),.15):
                    return child
            except OSError:
                time.sleep(.05)
        raise TimeoutError("local core failed to start")
    except BaseException:
        stop_core(child)
        raise


def stop_core(child):
    if child is not None and child.poll() is None:
        try:
            child.terminate()
        except ProcessLookupError:
            return
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)


def curl(port, url, status_only=False):
    # -q ignores .curlrc. Empty noproxy forces this request through the local SOCKS server.
    args = [str(CURL),"-q","--silent","--noproxy","","--proxy",f"socks5h://127.0.0.1:{port}",
            "--connect-timeout","3","--max-time","5","--max-filesize","65536"]
    if status_only:
        args += ["-o","NUL","-w","%{http_code}"]
    try:
        p = subprocess.run(args + [url],capture_output=True,timeout=7,creationflags=HIDDEN)
    except (OSError, subprocess.SubprocessError) as error:
        audit("http_probe_error", error=type(error).__name__)
        return ""
    if p.returncode:
        audit("http_probe_failed", curl_exit=p.returncode)
        return ""
    return p.stdout.decode("utf-8","replace").strip()


def job_for_children():
    # When Task Scheduler ends the user session, the kernel also stops our Xray.
    # The supervisor joins the job before spawning any process, so the relationship
    # is inherited atomically. Keep the handle open for the supervisor's lifetime.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    class Limits(ctypes.Structure):
        _fields_ = [("processTime", ctypes.c_int64), ("jobTime", ctypes.c_int64),
                    ("flags", wt.DWORD), ("minWS", ctypes.c_size_t), ("maxWS", ctypes.c_size_t),
                    ("active", wt.DWORD), ("affinity", ctypes.c_size_t),
                    ("priority", wt.DWORD), ("scheduling", wt.DWORD)]
    class Extended(ctypes.Structure):
        _fields_ = [("basic", Limits), ("ioCounters", ctypes.c_uint64 * 6),
                    ("memory", ctypes.c_size_t * 4)]
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
    kernel.CreateJobObjectW.restype = wt.HANDLE
    kernel.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
    kernel.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    kernel.GetCurrentProcess.restype = wt.HANDLE
    kernel.CloseHandle.argtypes = [wt.HANDLE]
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    settings = Extended()
    settings.basic.flags = 0x2000
    if (not kernel.SetInformationJobObject(job, 9, ctypes.byref(settings), ctypes.sizeof(settings))
        or not kernel.AssignProcessToJobObject(job, kernel.GetCurrentProcess())):
        err = ctypes.get_last_error()
        kernel.CloseHandle(job)
        raise ctypes.WinError(err)
    return job


def detect_country(port):
    for site in (OPENAI_TRACE,TRACE):
        page = curl(port,site)
        location = re.search(r"^loc=([A-Z]{2})\s*$",page,re.M)
        if location:
            return location[1]
    return None


def telegram_probe(port, host):
    # One unauthenticated req_pq_multi, then close; no Telegram account data.
    # https://core.telegram.org/mtproto/mtproto-transports
    deadline = time.monotonic() + 4
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5) as conn:
            def exact(number):
                result = bytearray()
                while len(result) < number:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    conn.settimeout(remaining)
                    part = conn.recv(number - len(result))
                    if not part:
                        raise ConnectionError
                    result.extend(part)
                return bytes(result)

            conn.sendall(b"\x05\x01\x00")
            if exact(2) != b"\x05\x00":
                return False
            conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", 443))
            header = exact(4)
            if header[:3] != b"\x05\x00\x00":
                return False
            size = 4 if header[3] == 1 else 16 if header[3] == 4 else exact(1)[0] if header[3] == 3 else 0
            if not size:
                return False
            exact(size + 2)
            nonce = os.urandom(16)
            message_id = (time.time_ns() * (1 << 32) // 1_000_000_000) & ~3
            payload = struct.pack("<QQII", 0, message_id, 20, 0xBE7E8EF1) + nonce
            conn.sendall(bytes((0xEF, len(payload) // 4)) + payload)
            length = exact(1)[0]
            if length == 0x7F:
                length = int.from_bytes(exact(3), "little")
            length *= 4
            if not 40 <= length <= 1024:
                return False
            reply = exact(length)
            return reply[:8] == b"\0" * 8 and reply[20:40] == struct.pack("<I", 0x05162463) + nonce
    except OSError:
        return False


def check(port, region=None, require_country=True):
    with ThreadPoolExecutor(max_workers=4) as pool:
        codex = pool.submit(curl, port, OPENAI_API, True)
        telegram = [pool.submit(telegram_probe, port, dc) for dc in TELEGRAM_DC]
        geo = pool.submit(detect_country, port) if require_country else None
        response = codex.result()
        telegram_count = sum(probe.result() for probe in telegram)
        country = geo.result() if geo else region
    return {"ok": bool(country in REGIONS and (region is None or country == region)
                       and response in ("401", "405") and telegram_count),
            "country": country if country in REGIONS else None,
            "codex_endpoint_http": int(response) if re.fullmatch(r"[1-5]\d{2}", response) else None,
            "telegram_dc_ok": telegram_count}


def node_key(node):
    return tuple(node.get(k, "") for k in ("host", "port", "user", "pbk", "sid", "sni", "fp", "flow"))


def merge_nodes(*groups):
    unique = {}
    for group in groups:
        for node in group:
            unique.setdefault(node_key(node), node)
    return list(unique.values())


def close_core(child):
    try:
        stop_core(child)
    except NETWORK_ERRORS as error:
        audit("core_stop_error", error=type(error).__name__)


def test_candidate(node):
    child = None
    try:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        child = start_core(node, port)
        return check(port, node["country"])
    except NETWORK_ERRORS as error:
        return {"ok": False, "error": type(error).__name__}
    finally:
        close_core(child)


def choose(nodes, current=None, failed=False):
    if current and failed:
        # Try the other country first after a verified outage, not just another
        # alias of the failed host. Keep a working fallback until it too fails.
        eligible = [n for n in nodes if n["country"] != current["country"]]
        eligible += [n for n in nodes if n["country"] == current["country"]
                     and node_key(n) != node_key(current)]
        eligible.append(current)
    else:
        eligible = ([current] if current else []) + nodes

    ordered = []
    seen = set()
    for node in eligible:
        key = (node["host"], node["port"])
        if key not in seen:
            ordered.append(node)
            seen.add(key)
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
        for offset in range(0, len(ordered), PROBE_WORKERS):
            batch = ordered[offset:offset + PROBE_WORKERS]
            choices = list(pool.map(test_candidate, batch))
            for node, result in zip(batch, choices):
                if result["ok"]:
                    return node, result
                audit("candidate_failed", region=node["country"], **result)
    raise ConnectionError("no node passed the Codex and Telegram probes")


def save(state):
    atomic(STATE,dpapi(json.dumps(state).encode()))


def load():
    return json.loads(dpapi(STATE.read_bytes(),True))


def status(**fields):
    fields.update(updated=int(time.time()),supervisor=os.getpid())
    try:
        atomic(STATUS,json.dumps(fields).encode())
    except OSError as error:
        audit("status_write_failed", error=type(error).__name__)


def migrate(state):
    # Legacy cache allowed only Germany. Keep it usable while loading the
    # broadened list; do not discard the encrypted last-known-good state.
    legacy = any("country" not in candidate for candidate in state["nodes"])
    nodes = [{"country": "DE", **candidate} for candidate in state["nodes"]]
    nodes = [node for node in nodes if node["country"] in REGIONS]
    if not nodes:
        raise ValueError("no valid cached nodes")
    current = nodes[0]
    nodes = merge_nodes(nodes[1:], [current])
    return current, nodes, 0 if legacy else state["fetched"]


def persist(url, current, nodes, fetched):
    try:
        save({"url": url, "nodes": merge_nodes([current], nodes), "fetched": fetched})
    except OSError as error:
        audit("cache_write_failed", error=type(error).__name__)


def refresh_profiles(url):
    candidates = profiles(url)
    if not candidates:
        raise ValueError("empty subscription")
    audit("subscription_refreshed", **{
        region: sum(n["country"] == region for n in candidates) for region in REGIONS
    })
    return candidates


def serve():
    import msvcrt
    with (ROOT / "gateway.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            return
        state = load()
        current, nodes, fetched = migrate(state)
        child = None
        next_check = time.monotonic()
        next_refresh_allowed = time.monotonic()
        failures = 0
        last_good = False
        forced_refresh_pending = False
        audit("supervisor_started", region=current["country"], candidates=len(nodes))
        try:
            while True:
                now = time.monotonic()
                try:
                    if child is None or child.poll() is not None:
                        if child is not None:
                            audit("core_exited", exit_code=child.returncode)
                        child = start_core(current, PORT)
                        next_check = now
                        status(state="listening", port=PORT, core=child.pid, country=current["country"])
                    if now < next_check:
                        time.sleep(1)
                        continue

                    health = check(PORT, current["country"], require_country=not last_good)
                    if health["ok"]:
                        if not last_good or failures:
                            audit("route_verified", region=current["country"], **health)
                        failures = 0
                        last_good = True
                        if time.time() - fetched >= REFRESH_INTERVAL and now >= next_refresh_allowed:
                            next_refresh_allowed = time.monotonic() + REFRESH_RETRY
                            try:
                                nodes = refresh_profiles(state["url"])
                                fetched = int(time.time())
                                persist(state["url"], current, nodes, fetched)
                            except NETWORK_ERRORS as error:
                                audit("subscription_refresh_failed", error=type(error).__name__)
                        status(state="verified", port=PORT, core=child.pid, **health)
                        next_check = time.monotonic() + HEALTH_INTERVAL
                        continue

                    failures += 1
                    last_good = False
                    audit("probe_failed", region=current["country"], consecutive=failures, **health)
                    status(state="recovering", port=PORT, core=child.pid,
                           region=current["country"], consecutive_failures=failures, **health)
                    if failures < 2:
                        next_check = time.monotonic() + CONFIRM_INTERVAL
                        continue

                    if (fetched == 0 or forced_refresh_pending) and now >= next_refresh_allowed:
                        next_refresh_allowed = time.monotonic() + REFRESH_RETRY
                        forced_refresh_pending = False
                        try:
                            nodes = refresh_profiles(state["url"])
                            fetched = int(time.time())
                            persist(state["url"], current, nodes, fetched)
                        except NETWORK_ERRORS as error:
                            audit("subscription_refresh_failed", error=type(error).__name__)
                    try:
                        replacement, _ = choose(nodes, current, failed=True)
                    except ConnectionError:
                        forced_refresh_pending = True
                        audit("no_healthy_candidate", region=current["country"], candidates=len(nodes))
                        status(state="upstream_unavailable", port=PORT, core=child.pid, region=current["country"])
                        next_check = time.monotonic() + RETRY_INTERVAL
                        continue

                    changed = node_key(current) != node_key(replacement)
                    if changed:
                        previous_country = current["country"]
                        old_node = current
                        stop_core(child)
                        child = None
                        try:
                            child = start_core(replacement, PORT)
                        except NETWORK_ERRORS as error:
                            audit("switch_start_failed", previous=previous_country,
                                  attempted=replacement["country"], error=type(error).__name__)
                            child = start_core(old_node, PORT)
                            next_check = time.monotonic() + RETRY_INTERVAL
                            continue
                        current = replacement
                        audit("failover", previous=previous_country, active=current["country"])
                        persist(state["url"], current, nodes, fetched)
                    else:
                        audit("route_recovered", region=current["country"])
                    failures = 0
                    # Check the real application listener after switching, not just
                    # the candidate's temporary test port.
                    next_check = time.monotonic()
                except NETWORK_ERRORS as error:
                    audit("gateway_retry", region=current["country"], error=type(error).__name__)
                    status(state="retrying", port=PORT, core=child.pid if child else None,
                           region=current["country"], error=type(error).__name__)
                    next_check = time.monotonic() + CONFIRM_INTERVAL
                    time.sleep(CONFIRM_INTERVAL)
        finally:
            close_core(child)


def ask_subscription():
    if not sys.stdin or not sys.stdin.isatty():
        raise ValueError("interactive console required")
    with warnings.catch_warnings():
        # Fail closed if getpass would fall back to an echoed prompt.
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass("Subscription URL (hidden): ").strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "serve", "check"))
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("this gateway requires Windows")
    try:
        if args.mode == "check":
            result = check(PORT)
            print(json.dumps(result))
            return 0 if result["ok"] else 1

        if not CORE.is_absolute() or not CORE.is_file() or not CURL.is_file():
            raise FileNotFoundError("Xray or curl is missing")
        ROOT.mkdir(parents=True, exist_ok=True)
        if args.mode == "prepare":
            # Never refresh credentials under an active instance.
            with socket.socket() as test:
                test.bind(("127.0.0.1", PORT))
            url = ask_subscription()
            nodes = profiles(url)
            selected, result = choose(nodes)
            save({"url": url, "nodes": merge_nodes([selected], nodes), "fetched": int(time.time())})
            print(json.dumps({**result, "candidates": len(nodes)}))
        else:
            job_handle = job_for_children()
            enable_log()
            serve()
        return 0
    except Exception as error:
        # Even HTTP exception text can contain a private subscription URL.
        if args.mode == "serve":
            audit("fatal", error=type(error).__name__)
            status(state="error", error=type(error).__name__)
        if sys.stderr is not None:
            print("Gateway error: " + type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

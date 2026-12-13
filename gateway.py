"""User-level, loopback-only SOCKS5 gateway for ChatGPT and Telegram Desktop."""
import argparse
import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
from ctypes import wintypes as wt
import functools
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
import ssl
import struct
import subprocess
import sys
import threading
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
INTERFACE = os.environ.get("CTG_INTERFACE", "Ethernet")
PORT = 28763
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
OPENAI_TRACE = "https://chatgpt.com/cdn-cgi/trace"
OPENAI_API = "https://chatgpt.com/backend-api/codex/responses"
# Approx. 4,000 km by country reference coordinates, never Russia.
# Confirm the actual exit before it is eligible for client traffic.
REGIONS = frozenset("""
GE UA AM TR MD AZ RO SY BG BY CY LB IQ MK RS XK HU PS SK IL GR JO PL ME AL LT
LV BA EE TM KW CZ HR SI IR AT UZ IT AX SM EG VA KZ FI LI MT SA DE BH DK CH QA
SE MC LU NL AF NO BE AE TJ TN FR KG LY AD GB JE GG OM PK IM ER SD YE FO IE ES
DZ DJ SJ GI TD PT
""".split()) - {"RU"}
LEGACY_LABELS = {
    "DE": r"Германи[яию]|Germany|Deutschland|Frankfurt|🇩🇪",
    "PL": r"Польш[аиуе]|Poland|Polska|Warsaw|Warszawa|Варшава|🇵🇱",
}
# Built-in production IPv4 endpoints in Telegram Desktop (DC2 and DC4).
TELEGRAM_DC = ("149.154.167.51", "149.154.167.91")
HEALTH_INTERVAL = 6
CONFIRM_INTERVAL = 1
STANDBY_INTERVAL = 25
RESERVE_COUNT = 2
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
    if b"://" not in raw:
        raw = base64.b64decode(b"".join(raw.split()) + b"===")
    return parse_profiles(raw.decode("utf-8-sig").splitlines())


def parse_profiles(lines):
    found = {}
    for line in lines:
        if not line.startswith(("vless://", "hysteria2://", "hy2://")):
            continue
        try:
            u = urllib.parse.urlsplit(line.strip())
            label = urllib.parse.unquote(u.fragment)
            flags = re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", label)
            codes = {"".join(chr(ord(c) - 0x1F1E6 + 65) for c in flag) for flag in flags}
            if not codes:
                codes = {code for code, pattern in LEGACY_LABELS.items() if re.search(pattern, label, re.I)}
            if len(codes) != 1 or not codes.issubset(REGIONS) or re.search(
                    r"(?i)\b(?:Russia|Russian|Moscow|Moskva|Россия|России|Москва|Хабаровск|Екатеринбург|Санкт-Петербург)\b", label):
                continue
            country = codes.pop()
            q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True, max_num_fields=40))
            host = ipaddress.IPv4Address(u.hostname)
            if not host.is_global or host.is_multicast or not u.port or not u.username or u.password:
                continue
            if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", q["sni"]):
                continue
            item = {"country": country, "host": str(host), "port": u.port, "sni": q["sni"]}
            if u.scheme in ("hysteria2", "hy2"):
                if q.get("insecure", "0") not in ("0", "false") or q.get("alpn", "h3") != "h3":
                    continue
                method = q.get("obfs", "")
                password = q.get("obfs-password", "")
                if method not in ("", "salamander") or bool(password) != bool(method) or len(password) > 256:
                    continue
                auth = urllib.parse.unquote(u.username)
                if not 1 <= len(auth) <= 256:
                    continue
                item.update(kind="hy2", user=auth, obfs=password)
            else:
                if q.get("encryption", "none") != "none":
                    continue
                fp = q.get("fp") or "chrome"
                if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,40}", fp):
                    continue
                item.update(user=str(uuid.UUID(u.username)), fp=fp)
                if q.get("security") == "reality" and q.get("type") in ("tcp", "raw"):
                    if q.get("flow", "") not in ("", "xtls-rprx-vision") or q.get("headerType", "") not in ("", "none"):
                        continue
                    if not re.fullmatch(r"[A-Za-z0-9_-]{42,44}", q["pbk"]):
                        continue
                    if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}", q.get("sid", "")):
                        continue
                    item.update(pbk=q["pbk"], sid=q.get("sid", ""), flow=q.get("flow", ""))
                elif q.get("security") == "tls" and q.get("type") == "grpc":
                    if (q.get("mode", "gun") not in ("gun", "") or
                            not re.fullmatch(r"[a-zA-Z0-9._/=-]{1,1024}", q["serviceName"])):
                        continue
                    pin = q.get("pcs", "").replace(":", "")
                    if pin and not re.fullmatch("[a-fA-F0-9]{64}", pin):
                        continue
                    # Never inherit allowInsecure, even when requested by a profile.
                    item.update(kind="grpc", service=q["serviceName"], pin=pin)
                else:
                    continue
            item["priority"] = 2 if re.search(r"LTE|[0-9][.,][0-9]X", label, re.I) else (
                1 if re.search(r"Мост|Bridge", label, re.I) else 0)
            found.setdefault(node_key(item), item)
        except (KeyError, ValueError, TypeError):
            continue
    if not found:
        raise ValueError("no compatible regional nodes")
    return sorted(found.values(), key=lambda node: node["priority"])


def config(node, port, sniff=False):
    inbound = {"listen":"127.0.0.1", "port":port, "protocol":"socks",
               "settings":{"auth":"noauth", "udp":True, "ip":"127.0.0.1"}}
    if sniff:
        inbound["sniffing"] = {"enabled":True, "destOverride":["http","tls","quic"], "routeOnly":False}
    kind = node.get("kind", "tcp")
    stream = {"sockopt": {"interface": INTERFACE}}
    if kind == "hy2":
        stream.update(network="hysteria", security="tls",
                      tlsSettings={"serverName": node["sni"], "alpn": ["h3"]},
                      hysteriaSettings={"version": 2, "auth": node["user"]})
        if node["obfs"]:
            stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": node["obfs"]}}]}
        outbound = {"protocol": "hysteria", "settings": {"version": 2, "address": node["host"],
                    "port": node["port"]}, "streamSettings": stream}
    else:
        if kind == "grpc":
            tls = {"serverName": node["sni"], "alpn": ["h2"], "fingerprint": node["fp"]}
            if node["pin"]:
                tls["pinnedPeerCertSha256"] = node["pin"]
            stream.update(network="grpc", security="tls", tlsSettings=tls,
                          grpcSettings={"serviceName": node["service"], "multiMode": False})
        elif kind == "tcp":
            reality = {"fingerprint": node["fp"], "serverName": node["sni"],
                       "password": node["pbk"], "shortId": node["sid"]}
            stream.update(network="tcp", security="reality", realitySettings=reality)
        else:
            raise ValueError("unrecognized transport")
        user = {"id": node["user"], "encryption": "none", "flow": node.get("flow", "")}
        outbound = {"protocol": "vless", "settings": {"vnext": [{"address": node["host"],
                    "port": node["port"], "users": [user]}]}, "streamSettings": stream}
    return json.dumps({"log": {"loglevel": "none"}, "inbounds": [inbound], "outbounds": [outbound]}).encode()


def normal_priority():
    """Only our process: Task Scheduler may start it below normal priority."""
    if os.name == "nt":
        try:
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.GetCurrentProcess.restype = wt.HANDLE
            k.SetPriorityClass.argtypes = [wt.HANDLE, wt.DWORD]
            if not k.SetPriorityClass(k.GetCurrentProcess(), subprocess.NORMAL_PRIORITY_CLASS):
                raise ctypes.WinError(ctypes.get_last_error())
        except OSError as error:
            audit("priority_unchanged", error=type(error).__name__)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_core(node, port):
    started = time.monotonic()
    child = subprocess.Popen([str(CORE), "run", "-format", "json", "-c", "stdin:"],
                             cwd=CORE.parent, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             creationflags=HIDDEN | getattr(subprocess, "NORMAL_PRIORITY_CLASS", 0))
    try:
        child.stdin.write(config(node, port, True))
        child.stdin.close()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise RuntimeError("local core exited")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.4) as sock:
                    sock.settimeout(1.0)
                    sock.sendall(b"\x05\x01\x00")
                    if sock.recv(2) == b"\x05\x00" and child.poll() is None:
                        return child
            except OSError:
                pass
            time.sleep(.1)
        raise TimeoutError("local core failed to start")
    except BaseException as error:
        audit("core_start_failed", region=node["country"], error=type(error).__name__,
              elapsed_ms=int((time.monotonic() - started) * 1000))
        close_core(child)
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


@functools.lru_cache(maxsize=1)
def tls_context():
    return ssl.create_default_context()


def recv_exact(conn, n, deadline):
    out = bytearray()
    while len(out) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        conn.settimeout(remaining)
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise ConnectionError
        out.extend(chunk)
    return bytes(out)


def socks_connect(conn, address, deadline):
    conn.sendall(b"\x05\x01\x00")
    if recv_exact(conn, 2, deadline) != b"\x05\x00":
        raise ConnectionError("SOCKS negotiation failed")
    conn.sendall(b"\x05\x01\x00" + address + struct.pack(">H", 443))
    header = recv_exact(conn, 4, deadline)
    if header[:3] != b"\x05\x00\x00":
        raise ConnectionError("SOCKS connect failed")
    size = {1: 4, 4: 16}.get(header[3])
    if header[3] == 3:
        size = recv_exact(conn, 1, deadline)[0]
    if not size:
        raise ConnectionError("SOCKS address type")
    recv_exact(conn, size + 2, deadline)


def http_probe(port, url, status_only=False):
    """One bounded HTTPS request through SOCKS with remote hostname resolution."""
    start = time.monotonic()
    deadline = start + 3.0
    parts = urllib.parse.urlsplit(url)
    domain = parts.hostname.encode("idna")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
            socks_connect(raw, b"\x03" + bytes([len(domain)]) + domain, deadline)
            raw.settimeout(max(.1, deadline - time.monotonic()))
            with tls_context().wrap_socket(raw, server_hostname=parts.hostname) as tls:
                tls.settimeout(max(.1, deadline - time.monotonic()))
                request = (f"GET {parts.path} HTTP/1.1\r\nHost: {parts.hostname}\r\n"
                           "User-Agent: GatewayHealth/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")
                tls.sendall(request.encode("ascii"))
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    if status_only:
                        return str(response.status)
                    if response.status != 200:
                        return ""
                    tls.settimeout(max(.1, deadline - time.monotonic()))
                    return response.read(65536).decode("utf-8", "replace")
    except (OSError, ValueError, http.client.HTTPException) as error:
        audit("https_probe_failed", error=type(error).__name__,
              kind="codex" if status_only else "location",
              elapsed_ms=int((time.monotonic() - start) * 1000))
        return ""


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
        page = http_probe(port, site)
        location = re.search(r"^loc=([A-Z]{2})\s*$",page,re.M)
        if location:
            return location[1]
    return None


def telegram_probe(port, host):
    # One unauthenticated req_pq_multi, then close; no Telegram account data.
    # https://core.telegram.org/mtproto/mtproto-transports
    deadline = time.monotonic() + 2.8
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5) as conn:
            socks_connect(conn, b"\x01" + socket.inet_aton(host), deadline)
            nonce = os.urandom(16)
            message_id = (time.time_ns() * (1 << 32) // 1_000_000_000) & ~3
            payload = struct.pack("<QQII", 0, message_id, 20, 0xBE7E8EF1) + nonce
            conn.sendall(bytes((0xEF, len(payload) // 4)) + payload)
            length = recv_exact(conn, 1, deadline)[0]
            if length == 0x7F:
                length = int.from_bytes(recv_exact(conn, 3, deadline), "little")
            length *= 4
            if not 40 <= length <= 1024:
                return False
            reply = recv_exact(conn, length, deadline)
            return reply[:8] == b"\0" * 8 and reply[20:40] == struct.pack("<I", 0x05162463) + nonce
    except OSError:
        return False


def check(port, region=None, require_country=True):
    with ThreadPoolExecutor(max_workers=4) as pool:
        codex = pool.submit(http_probe, port, OPENAI_API, True)
        telegram = [pool.submit(telegram_probe, port, dc) for dc in TELEGRAM_DC]
        geo = pool.submit(detect_country, port) if require_country else None
        response = codex.result()
        telegram_count = sum(probe.result() for probe in telegram)
        country = geo.result() if geo else region
    return {"ok": bool(country in REGIONS and (region is None or country == region)
                       and response in ("401", "405") and telegram_count),
            "country": country if country in REGIONS else None,
            "wrong_region": bool(country and (country not in REGIONS or (region and country != region))),
            "codex_endpoint_http": int(response) if re.fullmatch(r"[1-5]\d{2}", response) else None,
            "telegram_dc_ok": telegram_count}


def node_key(node):
    return tuple(node.get(k, "") for k in ("host", "port", "kind", "user", "pbk", "sid", "sni",
                                           "fp", "flow", "service", "pin", "obfs"))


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
        port = free_port()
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
        key = node_key(node)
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
    return current, nodes, 0 if legacy or state.get("schema") != 2 else state["fetched"]


def persist(url, current, nodes, fetched):
    try:
        save({"schema": 2, "url": url, "nodes": merge_nodes([current], nodes), "fetched": fetched})
    except OSError as error:
        audit("cache_write_failed", error=type(error).__name__)


def refresh_profiles(url):
    candidates = profiles(url)
    if not candidates:
        raise ValueError("empty subscription")
    audit("subscription_refreshed", candidates=len(candidates),
          countries=len({n["country"] for n in candidates}), hosts=len({n["host"] for n in candidates}))
    return candidates


class LoopbackRelay:
    """Keep the app port bound while switching between local Xray cores.

    Only TCP is forwarded here. SOCKS5 UDP ASSOCIATE is passed through intact:
    Xray returns its own loopback UDP endpoint, valid for the control stream.
    """
    def __init__(self, port):
        self.address = ("127.0.0.1", port)
        self.active = None
        self.ready = threading.Event()
        self.closed = threading.Event()
        self.clients = {}
        self.failure = None
        self.thread = threading.Thread(target=self._thread, name="local-socks-relay", daemon=True)

    def start(self):
        self.thread.start()
        if not self.ready.wait(15) or self.failure is not None:
            raise RuntimeError("local relay failed to start")

    def _thread(self):
        try:
            asyncio.run(self._run())
        except Exception as error:
            self.failure = type(error).__name__
        finally:
            self.closed.set()
            self.ready.set()

    async def _run(self):
        self.loop = asyncio.get_running_loop()
        self.done = asyncio.Event()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind(self.address)
            listener.listen(256)
            listener.setblocking(False)
            server = await asyncio.start_server(self._client, sock=listener)
        except BaseException:
            listener.close()
            raise
        async with server:
            self.ready.set()
            await self.done.wait()
            self._select(None)

    @staticmethod
    async def _pipe(reader, writer):
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()

    async def _client(self, reader, writer):
        route = self.active
        remote = None
        pending = []
        task = asyncio.current_task()
        try:
            if route is None or not route.alive():
                return
            self.clients[task] = route
            upstream, remote = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", route.port), timeout=4)
            if route is not self.active or not route.alive():
                return
            pending = [asyncio.create_task(self._pipe(reader, remote)),
                       asyncio.create_task(self._pipe(upstream, writer))]
            await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, RuntimeError):
            pass
        finally:
            self.clients.pop(task, None)
            for stream in (writer, remote):
                if stream is not None:
                    stream.close()
            for item in pending:
                item.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    def _select(self, route):
        self.active = route
        for client, previous in list(self.clients.items()):
            if previous is not route:
                client.cancel()

    def select(self, route):
        if route is not None and not route.alive():
            raise ConnectionError("core not running")
        if self.closed.is_set():
            raise RuntimeError("relay not running")
        applied = threading.Event()

        def apply():
            self._select(route)
            applied.set()

        self.loop.call_soon_threadsafe(apply)
        if not applied.wait(10):
            raise TimeoutError("local relay busy")

    def stop(self):
        if self.ready.is_set() and not self.closed.is_set():
            self.loop.call_soon_threadsafe(self.done.set)
        self.thread.join(timeout=5)


class Slot:
    def __init__(self, node):
        self.node = node
        self.region = node["country"]
        self.port = free_port()
        self.core = start_core(node, self.port)
        self.last_good = None
        self.last_geo = None

    def alive(self):
        return self.core.poll() is None

    def probe(self, full=False, via_port=None):
        if not self.alive():
            return {"ok": False, "error": "CoreExited"}
        geo = full or self.last_geo is None or time.monotonic() - self.last_geo >= 300
        try:
            result = check(via_port or self.port, self.region, require_country=geo)
        except NETWORK_ERRORS as error:
            return {"ok": False, "error": type(error).__name__}
        if result["ok"] and self.alive():
            self.last_good = time.monotonic()
            if geo:
                self.last_geo = self.last_good
        else:
            result["ok"] = False
        return result

    def close(self):
        close_core(self.core)


def reserve_candidates(nodes, current, bad_until, now, others=(), host_penalty=None):
    """Preserve different exit profiles on shared gateways, prefer independent paths."""
    used = [current, *others]
    hosts = {n["host"] for n in used}
    regions = {n["country"] for n in used}
    kinds = {n.get("kind", "tcp") for n in used}
    seen = {node_key(n) for n in used}
    routes = []
    for node in nodes:
        key = node_key(node)
        if node["country"] not in REGIONS or key in seen or bad_until.get(key, 0) > now:
            continue
        seen.add(key)
        routes.append(node)
    return sorted(routes, key=lambda n: (
        (host_penalty or {}).get(n["host"], 0) > now, n["host"] in hosts,
        n["country"] in regions, n.get("priority", 0), n.get("kind", "tcp") in kinds,
        n.get("kind", "tcp") == "grpc"))


def open_reserve(node):
    """Only keep an extra core if its country and both service probes pass."""
    slot = None
    try:
        slot = Slot(node)
        result = slot.probe(full=True)
        if result["ok"]:
            return slot, result
        slot.close()
        return None, result
    except NETWORK_ERRORS as error:
        if slot is not None:
            slot.close()
        return None, {"ok": False, "error": type(error).__name__}


class Supervisor:
    """One stable SOCKS listener, two hot paths, no direct fallback."""
    def __init__(self, state, relay):
        self.current, self.nodes, self.fetched = migrate(state)
        self.url = state["url"]
        self.relay = relay
        self.active = None
        self.spares = []
        self.preparing = {}
        self.testing = {}
        self.bad_until = {}
        self.host_penalty = {}
        self.next_check = 0.0
        self.next_reserve = 0.0
        self.next_refresh = 0.0
        self.next_spawn = 0.0
        self.failures = 0
        self.refresh_requested = False
        self.refreshing = None
        self.pool = ThreadPoolExecutor(max_workers=7, thread_name_prefix="gateway-health")

    def snapshot(self, state, **fields):
        ready = [slot for slot in self.spares if slot.alive()]
        status(state=state, port=PORT, core=self.active.core.pid if self.active else None,
               region=self.current["country"], listener=os.getpid(),
               transport=self.current.get("kind", "tcp"),
               standby=ready[0].region if ready else None,
               standby_core=ready[0].core.pid if ready else None,
               backups=[{"region": s.region, "transport": s.node.get("kind", "tcp"),
                         "pid": s.core.pid} for s in ready],
               profiles=len(self.nodes), countries=len({n["country"] for n in self.nodes}),
               consecutive_failures=self.failures, **fields)

    def penalize(self, node):
        now = time.monotonic()
        self.bad_until[node_key(node)] = now + 300
        self.host_penalty[node["host"]] = now + 120

    def retire(self, slot):
        if not slot:
            return
        if slot in self.spares:
            self.spares.remove(slot)
        self.testing.pop(slot, None)
        self.penalize(slot.node)
        slot.close()

    def take_ready(self):
        for future, node in list(self.preparing.items()):
            if not future.done():
                continue
            del self.preparing[future]
            try:
                spare, result = future.result()
            except NETWORK_ERRORS as error:
                spare, result = None, {"ok": False, "error": type(error).__name__}
            if not spare or not spare.alive():
                if spare:
                    spare.close()
                self.penalize(node)
                audit("standby_unavailable", region=node["country"],
                      transport=node.get("kind", "tcp"), **result)
                continue
            key = node_key(node)
            if (key == node_key(self.current) or key not in {node_key(n) for n in self.nodes} or
                    len(self.spares) >= RESERVE_COUNT):
                spare.close()
                continue
            self.spares.append(spare)
            if not self.next_reserve:
                self.next_reserve = time.monotonic() + STANDBY_INTERVAL
            if self.failures or not self.active:
                self.next_check = 0.0
            audit("standby_ready", region=spare.region, transport=node.get("kind", "tcp"), **result)

        for slot, future in list(self.testing.items()):
            if future.done():
                del self.testing[slot]
                result = future.result()
                if not result["ok"] and slot in self.spares:
                    audit("standby_probe_failed", region=slot.region, **result)
                    self.retire(slot)

        if self.refreshing and self.refreshing.done():
            future = self.refreshing
            self.refreshing = None
            try:
                new_nodes = future.result()
            except NETWORK_ERRORS as error:
                audit("subscription_refresh_failed", error=type(error).__name__)
            else:
                self.nodes = new_nodes
                self.fetched = int(time.time())
                self.refresh_requested = False
                allowed = {node_key(n) for n in self.nodes}
                self.bad_until = {key: when for key, when in self.bad_until.items() if key in allowed}
                for slot in list(self.spares):
                    if node_key(slot.node) not in allowed:
                        self.retire(slot)
                persist(self.url, self.current, self.nodes, self.fetched)

    def maintain(self, now):
        for slot in list(self.spares):
            if not slot.alive():
                audit("standby_exited", region=slot.region)
                self.retire(slot)
        if now >= self.next_spawn:
            while len(self.spares) + len(self.preparing) < RESERVE_COUNT:
                used = [s.node for s in self.spares] + list(self.preparing.values())
                pending = reserve_candidates(self.nodes, self.current, self.bad_until,
                                             now, used, self.host_penalty)
                if not pending:
                    self.next_spawn = now + 4
                    if self.failures and not self.spares:
                        self.refresh_requested = True
                    break
                node = pending[0]
                self.preparing[self.pool.submit(open_reserve, node)] = node
                self.next_spawn = now + (0.5 if self.failures else 2)
        if (self.refresh_requested or time.time() - self.fetched >= REFRESH_INTERVAL) and (
                self.refreshing is None and now >= self.next_refresh):
            self.next_refresh = now + REFRESH_RETRY
            self.refreshing = self.pool.submit(refresh_profiles, self.url)
        if self.spares and not self.failures and now >= self.next_reserve:
            self.next_reserve = now + STANDBY_INTERVAL
            for slot in self.spares:
                if slot not in self.testing and now - slot.last_good >= STANDBY_INTERVAL / 2:
                    self.testing[slot] = self.pool.submit(slot.probe)

    def switch(self, proposed):
        old = self.active
        previous = self.current["country"]
        self.relay.select(proposed)
        actual = proposed.probe(via_port=PORT)
        if not actual["ok"]:
            self.relay.select(old if old and old.alive() and old.last_good else None)
            audit("switch_reverted", previous=previous, attempted=proposed.region, **actual)
            self.retire(proposed)
            return False
        self.spares.remove(proposed)
        self.testing.pop(proposed, None)
        self.active = proposed
        self.current = proposed.node
        self.failures = 0
        self.next_spawn = 0.0
        self.next_check = time.monotonic() + HEALTH_INTERVAL
        audit("failover", previous=previous, active=proposed.region,
              transport=self.current.get("kind", "tcp"), **actual)
        self.snapshot("verified", **actual)
        self.retire(old)
        persist(self.url, self.current, self.nodes, self.fetched)
        return True

    def race(self):
        # Start both at once. A slow or unreachable spare cannot delay the good one.
        for slot in self.spares:
            if slot not in self.testing:
                self.testing[slot] = self.pool.submit(slot.probe)
        tasks = {f: slot for slot, f in self.testing.items() if slot in self.spares}
        for future in as_completed(tasks):
            slot = tasks[future]
            self.testing.pop(slot, None)
            result = future.result()
            if not result["ok"] or not slot.alive():
                audit("standby_probe_failed", region=slot.region, **result)
                self.retire(slot)
                continue
            if self.switch(slot):
                return True
        return False

    def step(self):
        self.take_ready()
        now = time.monotonic()
        if self.relay.closed.is_set():
            raise SystemExit(1)
        if self.active and not self.active.alive():
            audit("core_exited", region=self.current["country"], exit_code=self.active.core.returncode)
            self.retire(self.active)
            self.active = None
            self.relay.select(None)
        self.maintain(now)
        if not self.active:
            if self.spares and self.race():
                return
            self.active = Slot(self.current)
            self.next_check = 0.0
        if now < self.next_check:
            return

        start = time.monotonic()
        missed_ms = int(max(0.0, now - self.next_check) * 1000) if self.next_check else 0
        if missed_ms > 3000:
            audit("scheduler_delay", delay_ms=missed_ms)
        # Test an untrusted cache entry on its own private port BEFORE opening the app route.
        if self.relay.active is self.active:
            health = self.active.probe(via_port=PORT)
        else:
            health = self.active.probe(full=True)
            if health["ok"]:
                self.relay.select(self.active)
                health = self.active.probe(via_port=PORT)
        took_ms = int((time.monotonic() - start) * 1000)
        if health["ok"]:
            if self.failures or self.next_check == 0:
                audit("route_verified", region=self.active.region, elapsed_ms=took_ms, **health)
            self.failures = 0
            self.next_check = time.monotonic() + HEALTH_INTERVAL
            self.snapshot("verified", elapsed_ms=took_ms, **health)
            return

        self.failures += 1
        audit("probe_failed", region=self.active.region, consecutive=self.failures,
              elapsed_ms=took_ms, **health)
        self.snapshot("recovering", elapsed_ms=took_ms, **health)
        self.next_check = time.monotonic() + CONFIRM_INTERVAL
        if health.get("wrong_region"):
            self.relay.select(None)
            self.active.last_good = None
        complete_loss = (health.get("telegram_dc_ok") == 0 and not health.get("codex_endpoint_http"))
        if self.failures < 2 and not complete_loss and not health.get("wrong_region"):
            return
        self.take_ready()
        if self.spares and self.race():
            return
        self.maintain(time.monotonic())
        self.snapshot("upstream_unavailable", **health)

    def shutdown(self):
        self.relay.stop()
        self.pool.shutdown(wait=True, cancel_futures=True)
        for future in self.preparing:
            if not future.cancelled():
                try:
                    spare, _ = future.result()
                    if spare:
                        spare.close()
                except NETWORK_ERRORS:
                    pass
        for slot in [self.active, *self.spares]:
            if slot:
                slot.close()

    def run(self):
        try:
            self.relay.start()
            audit("supervisor_started", region=self.current["country"], candidates=len(self.nodes),
                  strategy="regional_dual_reserve")
            while True:
                try:
                    self.step()
                except NETWORK_ERRORS as error:
                    audit("gateway_retry", region=self.current["country"], error=type(error).__name__)
                    self.snapshot("retrying", error=type(error).__name__)
                    time.sleep(2)
                time.sleep(.25)
        finally:
            self.shutdown()


def serve():
    import msvcrt
    with (ROOT / "gateway.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return
        normal_priority()
        Supervisor(load(), LoopbackRelay(PORT)).run()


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

        if not CORE.is_absolute() or not CORE.is_file():
            raise FileNotFoundError("Xray is missing")
        ROOT.mkdir(parents=True, exist_ok=True)
        if args.mode == "prepare":
            # Never refresh credentials under an active instance.
            with socket.socket() as test:
                test.bind(("127.0.0.1", PORT))
            url = ask_subscription()
            nodes = profiles(url)
            selected, result = choose(nodes)
            save({"schema": 2, "url": url, "nodes": merge_nodes([selected], nodes), "fetched": int(time.time())})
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

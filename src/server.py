#!/usr/bin/python3
"""Hardened localhost-only OS-user API key isolation proxy (llm-keygate).

Runs as dedicated unprivileged macOS system account `_keygate` via LaunchDaemon
(`/usr/bin/python3 -I -B /usr/local/libexec/llm-keygate/server.py`).
Routes are loaded from root-owned `/etc/llm-keygate/routes.json` (`0644 root:wheel`).
Keys live in `/etc/llm-keygate/keys/<route>.key` (`0640 root:_keygate`),
unreadable and undeletable by the interactive user or any AI coding agent.

Zero third-party dependencies (Apple system Python 3.9+ stdlib only).
"""

import http.client
import http.server
import json
import os
import signal
import socket
import ssl
import sys
import threading
import time
import urllib.parse

# Ensure sibling config.py is importable under `python3 -I` (isolated mode omits script dir)
_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import config as cfg_mod  # noqa: E402

BIND_HOST = "127.0.0.1"
CONFIG_PATH = os.environ.get("LLM_KEYGATE_CONFIG", cfg_mod.DEFAULT_CONFIG_PATH)
KEY_DIR = os.environ.get("LLM_KEYGATE_KEY_DIR", cfg_mod.DEFAULT_KEY_DIR)
CANARY_KEY_FILE = cfg_mod.CANARY_KEY_FILE

MAX_REQ_BYTES = 10 * 1024 * 1024   # 10 MB
MAX_RESP_BYTES = 20 * 1024 * 1024  # 20 MB
MIN_KEY_LEN = 16
DEFAULT_TIMEOUT = 60
MIN_TIMEOUT = 1
MAX_TIMEOUT = 300
CLIENT_READ_TIMEOUT = 30
MAX_CONCURRENT_REQUESTS = 16

FORWARDED_REQ_HEADERS = (
    "content-type",
    "accept",
    "anthropic-version",
    "anthropic-beta",
    "openai-beta",
    "http-referer",
    "x-title",
)

STRIPPED_RESP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "transfer-encoding",
    "set-cookie",
    "content-length",
    "proxy-authenticate",
    "trailer",
    "upgrade",
})


def _safe_log_str(val: str, limit: int = 80) -> str:
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in (val or ""))
    return cleaned[:limit]


def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    sys.stdout.write(f"{ts} [llm-keygate] {msg}\n")
    sys.stdout.flush()


def read_key(filename: str, key_dir: str = None):
    """Load key on demand from key_dir. Returns stripped str or None."""
    base = KEY_DIR if key_dir is None else key_dir
    full_path = os.path.join(base, filename)
    try:
        with open(full_path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
    except (OSError, UnicodeDecodeError):
        return None
    if len(raw) < MIN_KEY_LEN or any(c in raw for c in ("\r", "\n", "\x00")):
        return None
    return raw


def has_bad_header_chars(val: str) -> bool:
    return "\r" in val or "\n" in val or "\x00" in val


def make_upstream_connection(host: str, timeout: int):
    """Direct HTTPS connection (ignores HTTP_PROXY/HTTPS_PROXY/ALL_PROXY; no redirects)."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)


class KeygateHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = CLIENT_READ_TIMEOUT

    def log_message(self, format, *args):
        return

    def _allowed_hosts(self):
        port = self.server.server_port
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _send_json(self, status: int, obj: dict) -> None:
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _check_host_and_origin(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].strip().lower() not in self._allowed_hosts():
            log("BLOCKED invalid Host header")
            self._send_json(403, {"error": "forbidden host"})
            return False
        if self.headers.get("Origin") is not None:
            log("BLOCKED browser Origin header")
            self._send_json(403, {"error": "browser origins not allowed"})
            return False
        return True

    def _parse_exact_path(self):
        raw_url = self.path or ""
        if not raw_url.startswith("/") or "\r" in raw_url or "\n" in raw_url or "\x00" in raw_url:
            self._send_json(400, {"error": "malformed request"})
            return None
        parsed = urllib.parse.urlsplit(raw_url)
        if parsed.scheme or parsed.netloc:
            self._send_json(400, {"error": "malformed request"})
            return None
        if parsed.query or "?" in raw_url or parsed.fragment or "#" in raw_url or ".." in parsed.path:
            self._send_json(403, {"error": "route not allowed"})
            return None
        return parsed.path

    def do_GET(self):
        if not self._check_host_and_origin():
            return
        path = self._parse_exact_path()
        if path is None:
            return

        key_dir = self.server.key_dir
        routes = self.server.routes

        if path == "/health":
            routes_out = {}
            for name, cfg in routes.items():
                present = read_key(cfg["key_file"], key_dir) is not None
                routes_out[name] = {
                    "status": "present" if present else "absent",
                    "upstream": cfg["upstream_host"],
                }
            canary_ok = read_key(CANARY_KEY_FILE, key_dir) is not None
            routes_out["canary"] = {
                "status": "present" if canary_ok else "absent",
                "upstream": "none",
            }
            log("GET /health -> 200")
            self._send_json(200, {"status": "ok", "routes": routes_out})
            return

        if path == "/v1/canary/status":
            if read_key(CANARY_KEY_FILE, key_dir) is not None:
                log("GET /v1/canary/status -> 200")
                self._send_json(200, {"status": "present"})
            else:
                log("GET /v1/canary/status -> 503")
                self._send_json(503, {"status": "absent"})
            return

        log(f"BLOCKED GET {_safe_log_str(path)} -> 403")
        self._send_json(403, {"error": "route not allowed"})

    def do_POST(self):
        if not self._check_host_and_origin():
            return
        path = self._parse_exact_path()
        if path is None:
            return

        entry = self.server.path_to_route.get(path)
        if entry is None:
            log(f"BLOCKED POST {_safe_log_str(path)} -> 403")
            self._send_json(403, {"error": "route not allowed"})
            return
        route_name, cfg = entry

        # Reject Transfer-Encoding and duplicate/missing/invalid Content-Length (smuggling defense)
        if self.headers.get_all("Transfer-Encoding"):
            self._send_json(400, {"error": "transfer-encoding not supported"})
            return
        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) != 1:
            self._send_json(400, {"error": "invalid content-length"})
            return
        cl_raw = cl_headers[0].strip()
        if not cl_raw or not cl_raw.isascii() or not cl_raw.isdigit():
            self._send_json(400, {"error": "invalid content-length"})
            return
        cl = int(cl_raw)
        if cl > MAX_REQ_BYTES:
            log(f"BLOCKED POST {path} oversized ({cl} bytes) -> 413")
            self._send_json(413, {"error": "request too large"})
            return

        # Validate optional X-Keygate-Timeout
        raw_to = self.headers.get("X-Keygate-Timeout")
        timeout = DEFAULT_TIMEOUT
        if raw_to is not None:
            try:
                timeout = int(raw_to.strip())
            except ValueError:
                self._send_json(400, {"error": "invalid timeout"})
                return
            if timeout < MIN_TIMEOUT or timeout > MAX_TIMEOUT:
                self._send_json(400, {"error": "invalid timeout"})
                return

        # Forward only explicitly allowlisted safe headers (never client-supplied auth_header)
        auth_header_lower = cfg["auth_header"].lower()
        upstream_headers = {}
        for name in FORWARDED_REQ_HEADERS:
            if name == auth_header_lower:
                continue
            val = self.headers.get(name)
            if val is not None:
                if has_bad_header_chars(val):
                    self._send_json(400, {"error": "invalid header"})
                    return
                upstream_headers[name] = val
        if "content-type" not in upstream_headers:
            upstream_headers["content-type"] = "application/json"

        # Read exact Content-Length bytes; reject truncated bodies
        body = self.rfile.read(cl) if cl > 0 else b""
        if len(body) != cl:
            self._send_json(400, {"error": "truncated request body"})
            return

        # Load key on demand (never fails server startup when keys are absent)
        api_key = read_key(cfg["key_file"], self.server.key_dir)
        if api_key is None:
            log(f"POST {path} -> 503 (key not configured)")
            self._send_json(503, {"error": "key not configured"})
            return

        upstream_headers[cfg["auth_header"]] = f"{cfg['auth_prefix']}{api_key}"
        upstream_headers["content-length"] = str(len(body))

        conn = None
        try:
            conn = make_upstream_connection(cfg["upstream_host"], timeout)
            conn.request("POST", cfg["upstream_path"], body=body, headers=upstream_headers)
            resp = conn.getresponse()
            raw_resp = resp.read(MAX_RESP_BYTES + 1)
            if len(raw_resp) > MAX_RESP_BYTES:
                log(f"POST {path} -> 502 (upstream response too large)")
                self._send_json(502, {"error": "upstream response too large"})
                return
            status = resp.status
            resp_headers = resp.getheaders()
        except (socket.timeout, TimeoutError):
            log(f"POST {path} -> 504 (upstream timeout)")
            self._send_json(504, {"error": "upstream timeout"})
            return
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            log(f"POST {path} -> 502 (upstream error)")
            self._send_json(502, {"error": "upstream error"})
            return
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

        # Byte-level redaction of exact UTF-8 key sequence + header redaction + exact Content-Length
        key_bytes = api_key.encode("utf-8")
        redacted = raw_resp.replace(key_bytes, b"[REDACTED]")

        log(f"POST {path} ({route_name}) -> {status}")
        self.send_response(status)
        for k, v in resp_headers:
            if k.lower() in STRIPPED_RESP_HEADERS:
                continue
            v_clean = v.replace(api_key, "[REDACTED]")
            if has_bad_header_chars(k) or has_bad_header_chars(v_clean):
                continue
            self.send_header(k, v_clean)
        self.send_header("Content-Length", str(len(redacted)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(redacted)

    def _reject_other_method(self):
        if not self._check_host_and_origin():
            return
        log(f"BLOCKED {_safe_log_str(self.command, 16)} {_safe_log_str(self.path)} -> 403")
        self._send_json(403, {"error": "route not allowed"})

    do_PUT = _reject_other_method
    do_DELETE = _reject_other_method
    do_PATCH = _reject_other_method
    do_HEAD = _reject_other_method
    do_OPTIONS = _reject_other_method


class KeygateServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        routes: dict,
        key_dir: str = KEY_DIR,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
    ):
        self.routes = routes
        self.path_to_route = {cfg["path"]: (name, cfg) for name, cfg in routes.items()}
        self.key_dir = key_dir
        self._concurrency_sem = threading.BoundedSemaphore(max_concurrent)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address):
        if not self._concurrency_sem.acquire(blocking=False):
            body = b'{"error":"server busy"}'
            resp = (
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                b"Connection: close\r\n\r\n" + body
            )
            try:
                request.settimeout(2)
                request.sendall(resp)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._concurrency_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_sem.release()


def main() -> int:
    try:
        loaded = cfg_mod.load_config(CONFIG_PATH)
    except cfg_mod.ConfigError as exc:
        log(f"FATAL: invalid config {CONFIG_PATH}: {exc}")
        return 1

    try:
        port = cfg_mod.resolve_port(CONFIG_PATH)
    except cfg_mod.ConfigError as exc:
        log(f"FATAL: {exc}")
        return 1

    server = KeygateServer((BIND_HOST, port), KeygateHandler, routes=loaded["routes"], key_dir=KEY_DIR)

    def _stop(_signum, _frame):
        log("Received shutdown signal, exiting")
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    log(f"Listening on http://{BIND_HOST}:{server.server_port} (routes: {', '.join(sorted(loaded['routes']))})")
    try:
        server.serve_forever()
    except SystemExit:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

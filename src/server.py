#!/usr/bin/python3
"""Hardened localhost-only OS-user API key isolation proxy (llm-keygate).

Runs as a dedicated unprivileged OS identity (`_keygate` on macOS/Linux via
launchd/systemd, or `NT SERVICE\\llm-keygate` on Windows via src/win_service.py).
Routes are loaded from root/Administrator-owned `routes.json`.
Keys live in `keys/<key_id>.key` (`0640 root:_keygate` on POSIX, or locked
NTFS ACLs on Windows), unreadable and undeletable by the interactive user or
any AI coding agent.

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import http.client
import http.server
import json
import os
import signal
import socket
import ssl
import stat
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

MAX_REQ_BYTES = 10 * 1024 * 1024     # 10 MB
MAX_RESP_BYTES = 20 * 1024 * 1024    # 20 MB (buffered responses)
MAX_STREAM_BYTES = 50 * 1024 * 1024  # 50 MB (opt-in SSE streaming responses)
STREAM_READ_CHUNK = 8192
MIN_KEY_LEN = 16
DEFAULT_TIMEOUT = 60
MIN_TIMEOUT = 1
MAX_TIMEOUT = 300
CLIENT_READ_TIMEOUT = 30
MAX_CONCURRENT_REQUESTS = 16
SATURATION_WRITE_TIMEOUT = 2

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
    if sys.stdout is None:
        return
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        sys.stdout.write(f"{ts} [llm-keygate] {msg}\n")
        sys.stdout.flush()
    except (OSError, ValueError):
        pass


def read_key(filename: str, key_dir: str = None):
    """Load key on demand from key_dir, refusing symlinks, reparse points, and special files."""
    base = KEY_DIR if key_dir is None else key_dir
    full_path = os.path.join(base, filename)
    try:
        st = os.lstat(full_path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    if bool(getattr(st, "st_file_attributes", 0) & reparse_flag):
        return None

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_binary = getattr(os, "O_BINARY", 0)
    if o_nofollow:
        try:
            fd = os.open(full_path, os.O_RDONLY | o_nofollow | o_nonblock | o_binary)
        except OSError:
            return None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                fd = -1
                return None
            with os.fdopen(fd, "r", encoding="utf-8") as f:
                fd = -1
                raw = f.read().strip()
        except (OSError, UnicodeDecodeError):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            return None
    else:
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


def _canonicalize_query(raw_query: str, allowed_params: dict):
    """Validate raw_query against allowed_params and return canonical sorted query string, or None."""
    if not allowed_params or not raw_query:
        return None
    try:
        pairs = urllib.parse.parse_qsl(raw_query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None
    if not pairs:
        return None
    seen_keys = set()
    for k, v in pairs:
        if k in seen_keys:
            return None
        seen_keys.add(k)
        allowed_vals = allowed_params.get(k)
        if not allowed_vals or v not in allowed_vals:
            return None
    return urllib.parse.urlencode(sorted(pairs))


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

    def _parse_url_parts(self, *, allow_query: bool):
        raw_url = self.path or ""
        if not raw_url.startswith("/") or "\r" in raw_url or "\n" in raw_url or "\x00" in raw_url:
            self._send_json(400, {"error": "malformed request"})
            return None
        parsed = urllib.parse.urlsplit(raw_url)
        if parsed.scheme or parsed.netloc:
            self._send_json(400, {"error": "malformed request"})
            return None
        if parsed.fragment or "#" in raw_url or ".." in parsed.path:
            self._send_json(403, {"error": "route not allowed"})
            return None
        has_q = "?" in raw_url or bool(parsed.query)
        if not allow_query and has_q:
            self._send_json(403, {"error": "route not allowed"})
            return None
        return parsed.path, parsed.query, has_q

    def _write_chunk(self, data: bytes) -> None:
        if not data:
            return
        self.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
        self.wfile.flush()

    def _stream_sse_response(self, resp, status: int, resp_headers: list, api_key: str, path: str, route_name: str):
        """Stream SSE upstream response in HTTP/1.1 chunked encoding with cross-chunk key redaction."""
        key_bytes = api_key.encode("utf-8")
        overlap = max(len(key_bytes) - 1, 0)
        read_fn = getattr(resp, "read1", resp.read)

        log(f"POST {path} ({route_name}) -> {status} (stream)")
        pending = b""
        total_bytes = 0
        try:
            self.send_response(status)
            for k, v in resp_headers:
                if k.lower() in STRIPPED_RESP_HEADERS or k.lower() == "cache-control":
                    continue
                v_clean = v.replace(api_key, "[REDACTED]")
                if has_bad_header_chars(k) or has_bad_header_chars(v_clean):
                    continue
                self.send_header(k, v_clean)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()

            while True:
                chunk = read_fn(STREAM_READ_CHUNK)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_STREAM_BYTES:
                    log(f"POST {path} ({route_name}) stream aborted (exceeded {MAX_STREAM_BYTES} bytes)")
                    # Abort without emitting held overlap tail or terminating 0-chunk
                    self.close_connection = True
                    return
                buf = (pending + chunk).replace(key_bytes, b"[REDACTED]")
                if overlap > 0:
                    if len(buf) > overlap:
                        emit, pending = buf[:-overlap], buf[-overlap:]
                    else:
                        emit, pending = b"", buf
                else:
                    emit, pending = buf, b""
                if emit:
                    self._write_chunk(emit)
            if pending:
                final = pending.replace(key_bytes, b"[REDACTED]")
                self._write_chunk(final)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (socket.timeout, TimeoutError):
            log(f"POST {path} ({route_name}) stream aborted (upstream timeout)")
            self.close_connection = True
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            log(f"POST {path} ({route_name}) stream aborted (stream error)")
            self.close_connection = True

    def do_GET(self):
        if not self._check_host_and_origin():
            return
        parts = self._parse_url_parts(allow_query=False)
        if parts is None:
            return
        path, _, _ = parts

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
        parts = self._parse_url_parts(allow_query=True)
        if parts is None:
            return
        path, raw_query, has_q = parts

        entry = self.server.path_to_route.get(path)
        if entry is None:
            log(f"BLOCKED POST {_safe_log_str(path)} -> 403")
            self._send_json(403, {"error": "route not allowed"})
            return
        route_name, cfg = entry

        # Enforce strict per-route query-parameter allowlist (zero raw passthrough)
        upstream_target = cfg["upstream_path"]
        if has_q:
            canonical_qs = _canonicalize_query(raw_query, cfg.get("allowed_query_params") or {})
            if canonical_qs is None:
                log(f"BLOCKED POST {path} disallowed query -> 403")
                self._send_json(403, {"error": "query parameter not allowed"})
                return
            upstream_target = f"{cfg['upstream_path']}?{canonical_qs}"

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
            conn.request("POST", upstream_target, body=body, headers=upstream_headers)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = resp.getheaders()
            ct_val = ""
            for hk, hv in resp_headers:
                if hk.lower() == "content-type":
                    ct_val = hv
                    break
            media_type = ct_val.split(";", 1)[0].strip().lower()

            if cfg.get("stream") and media_type == "text/event-stream":
                self._stream_sse_response(resp, status, resp_headers, api_key, path, route_name)
                return

            raw_resp = resp.read(MAX_RESP_BYTES + 1)
            if len(raw_resp) > MAX_RESP_BYTES:
                log(f"POST {path} -> 502 (upstream response too large)")
                self._send_json(502, {"error": "upstream response too large"})
                return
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
                request.settimeout(SATURATION_WRITE_TIMEOUT)
                request.sendall(resp)
                request.shutdown(socket.SHUT_WR)
                request.settimeout(0.1)
                if request.recv(4096):
                    request.setblocking(False)
                    for _ in range(3):
                        if not request.recv(4096):
                            break
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._concurrency_sem.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_sem.release()


def build_server(config_path: str = CONFIG_PATH, key_dir: str = KEY_DIR):
    """Load and validate config and construct a bound KeygateServer, returning (server, cfg)."""
    cfg = cfg_mod.load_config(config_path)
    port = cfg["port"]
    routes = cfg["routes"]
    server = KeygateServer((BIND_HOST, port), KeygateHandler, routes=routes, key_dir=key_dir)
    return server, cfg


def main() -> int:
    try:
        server, cfg = build_server(CONFIG_PATH, KEY_DIR)
    except cfg_mod.ConfigError as exc:
        log(f"FATAL config error: {exc}")
        return 1

    port = cfg["port"]
    routes = cfg["routes"]

    def _handle_sig(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    log(f"listening on http://{BIND_HOST}:{port} (routes={len(routes)})")
    try:
        server.serve_forever()
    finally:
        server.server_close()
        log("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

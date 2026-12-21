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

import hmac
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
CALLER_DIR = os.environ.get("LLM_KEYGATE_CALLER_DIR", cfg_mod.DEFAULT_CALLER_DIR)
CANARY_KEY_FILE = cfg_mod.CANARY_KEY_FILE

MAX_REQ_BYTES = cfg_mod.DEFAULT_MAX_REQ_BYTES  # 10 MB
MAX_RESP_BYTES = 20 * 1024 * 1024    # 20 MB (buffered responses)
MAX_STREAM_BYTES = 50 * 1024 * 1024  # 50 MB (opt-in SSE streaming responses)
STREAM_READ_CHUNK = 8192
MAX_SECRET_BYTES = 4096
MIN_KEY_LEN = 16
MIN_CALLER_TOKEN_LEN = 32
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


def _has_unsafe_symlink_parent(full_path: str) -> bool:
    """Return True if any parent directory is a symlink or reparse point (allowing strict macOS OS aliases)."""
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    immediate_parent = os.path.dirname(full_path)
    if not immediate_parent:
        return True
    try:
        imm_st = os.lstat(immediate_parent)
    except OSError:
        return True
    if (
        stat.S_ISLNK(imm_st.st_mode)
        or bool(getattr(imm_st, "st_file_attributes", 0) & reparse_flag)
        or not stat.S_ISDIR(imm_st.st_mode)
    ):
        return True

    cur = immediate_parent
    seen = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except OSError:
            return True
        if bool(getattr(st, "st_file_attributes", 0) & reparse_flag):
            return True
        if stat.S_ISLNK(st.st_mode):
            if sys.platform == "darwin" and cur in ("/etc", "/var", "/tmp"):
                try:
                    expected = f"private/{cur.lstrip('/')}"
                    pst = os.lstat(f"/private{cur}")
                    if os.readlink(cur) == expected and stat.S_ISDIR(pst.st_mode) and pst.st_uid == 0:
                        parent = os.path.dirname(cur)
                        if parent == cur:
                            break
                        cur = parent
                        continue
                except OSError:
                    return True
            return True
        if not stat.S_ISDIR(st.st_mode):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return False


def _caller_posix_stat_ok(st) -> bool:
    """Enforce strict POSIX ownership, link-count, and permission invariants on caller tokens."""
    if st.st_nlink != 1:
        return False
    if st.st_uid != os.geteuid() and st.st_uid != 0:
        return False
    if st.st_mode & 0o007:
        return False
    if st.st_mode & 0o222:
        return False
    return True


def _read_secret_file(
    full_path: str,
    min_len: int,
    *,
    max_bytes: int = MAX_SECRET_BYTES,
    printable_ascii_only: bool = False,
    strict_caller_perms: bool = False,
):
    """Safely read a bounded regular secret file, refusing symlinks, reparse points, and special files."""
    if strict_caller_perms:
        if _has_unsafe_symlink_parent(full_path):
            return None
    try:
        st = os.lstat(full_path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    if bool(getattr(st, "st_file_attributes", 0) & reparse_flag):
        return None
    if st.st_size > max_bytes:
        return None
    if strict_caller_perms and os.name == "posix" and not _caller_posix_stat_ok(st):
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
            fst = os.fstat(fd)
            if os.name == "posix" and (st.st_dev != fst.st_dev or st.st_ino != fst.st_ino):
                os.close(fd)
                fd = -1
                return None
            if not stat.S_ISREG(fst.st_mode) or fst.st_size > max_bytes:
                os.close(fd)
                fd = -1
                return None
            if strict_caller_perms and os.name == "posix" and not _caller_posix_stat_ok(fst):
                os.close(fd)
                fd = -1
                return None
            with os.fdopen(fd, "rb") as f:
                fd = -1
                raw_bytes = f.read(max_bytes + 1)
        except OSError:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            return None
    else:
        try:
            with open(full_path, "rb") as f:
                fst = os.fstat(f.fileno())
                if os.name == "posix" and (st.st_dev != fst.st_dev or st.st_ino != fst.st_ino):
                    return None
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > max_bytes:
                    return None
                if strict_caller_perms and os.name == "posix" and not _caller_posix_stat_ok(fst):
                    return None
                raw_bytes = f.read(max_bytes + 1)
        except OSError:
            return None

    if len(raw_bytes) > max_bytes:
        return None

    if printable_ascii_only:
        try:
            content = raw_bytes.decode("ascii")
        except UnicodeDecodeError:
            return None
        if content.endswith("\r\n"):
            raw = content[:-2]
        elif content.endswith("\n"):
            raw = content[:-1]
        else:
            raw = content
        if len(raw) < min_len or any(not (33 <= ord(c) <= 126) for c in raw):
            return None
        return raw

    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    raw = content.strip()
    if len(raw) < min_len or any(c in raw for c in ("\r", "\n", "\x00")):
        return None
    return raw


def read_key(filename: str, key_dir: str = None):
    """Load key on demand from key_dir, refusing symlinks, reparse points, and special files."""
    base = KEY_DIR if key_dir is None else key_dir
    return _read_secret_file(
        os.path.join(base, filename),
        min_len=MIN_KEY_LEN,
        max_bytes=MAX_SECRET_BYTES,
        printable_ascii_only=False,
        strict_caller_perms=False,
    )


def read_caller_token(token_file: str, caller_dir: str = None):
    """Load per-route caller token on demand, failing closed on any invalid path, mode, or content."""
    try:
        validated = cfg_mod.validate_caller_token_file(token_file)
    except cfg_mod.ConfigError:
        return None
    if os.path.isabs(validated):
        full_path = validated
    else:
        base = CALLER_DIR if caller_dir is None else caller_dir
        full_path = os.path.join(base, validated)
    return _read_secret_file(
        full_path,
        min_len=MIN_CALLER_TOKEN_LEN,
        max_bytes=MAX_SECRET_BYTES,
        printable_ascii_only=True,
        strict_caller_perms=True,
    )


def _parse_bearer_token(headers):
    """Extract token from an exact single 'Authorization: Bearer <token>' header, or None."""
    auth_headers = headers.get_all("Authorization") or []
    if len(auth_headers) != 1:
        return None
    raw = auth_headers[0]
    if has_bad_header_chars(raw):
        return None
    scheme, sep, token = raw.partition(" ")
    if sep != " " or scheme.lower() != "bearer":
        return None
    if not token or any(not (33 <= ord(c) <= 126) for c in token):
        return None
    return token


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

    def _send_json(self, status: int, obj: dict, extra_headers: dict = None) -> None:
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                if not has_bad_header_chars(k) and not has_bad_header_chars(v):
                    self.send_header(k, v)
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

        # Opt-in per-caller Bearer token authentication (fail-closed when configured)
        caller_token_file = cfg.get("caller_token_file")
        if caller_token_file is not None:
            expected_token = read_caller_token(caller_token_file, self.server.caller_dir)
            if expected_token is None:
                log(f"BLOCKED POST {path} ({route_name}) -> 503 (caller_auth_unavailable)")
                self._send_json(
                    503,
                    {
                        "error": "caller_auth_unavailable",
                        "message": "caller token is missing, unreadable, or invalid",
                    },
                )
                return
            provided_token = _parse_bearer_token(self.headers)
            if provided_token is None:
                log(f"BLOCKED POST {path} ({route_name}) -> 401 (missing or malformed caller token)")
                self._send_json(
                    401,
                    {
                        "error": "unauthorized",
                        "message": "missing or malformed Authorization Bearer token",
                    },
                    extra_headers={"WWW-Authenticate": "Bearer"},
                )
                return
            if not hmac.compare_digest(provided_token, expected_token):
                log(f"BLOCKED POST {path} ({route_name}) -> 403 (invalid caller token)")
                self._send_json(
                    403,
                    {
                        "error": "forbidden",
                        "message": "invalid caller token",
                    },
                )
                return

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
        cl_raw = cl_headers[0].strip(" \t")
        if not cl_raw or len(cl_raw) > 16 or not cl_raw.isascii() or not cl_raw.isdigit():
            self._send_json(400, {"error": "invalid content-length"})
            return
        cl = int(cl_raw)
        route_max_bytes = cfg.get("max_req_bytes", MAX_REQ_BYTES)
        if (
            type(route_max_bytes) is not int
            or route_max_bytes < 1
            or route_max_bytes > cfg_mod.MAX_ALLOWED_REQ_BYTES
        ):
            log(f"BLOCKED POST {path} ({route_name}) -> 503 (invalid route config)")
            self._send_json(503, {"error": "invalid route config"})
            return
        if cl > route_max_bytes:
            log(f"BLOCKED POST {path} oversized ({_safe_log_str(cl_raw, 16)} bytes) -> 413")
            self._send_json(413, {"error": "request too large"})
            return

        # Validate optional X-Keygate-Timeout (reject duplicate headers)
        to_headers = self.headers.get_all("X-Keygate-Timeout") or []
        if len(to_headers) > 1:
            self._send_json(400, {"error": "invalid timeout"})
            return
        raw_to = to_headers[0] if to_headers else None
        timeout = DEFAULT_TIMEOUT
        if raw_to is not None:
            s_to = raw_to.strip(" \t")
            if not s_to or len(s_to) > 4 or not s_to.isascii() or not s_to.isdigit():
                self._send_json(400, {"error": "invalid timeout"})
                return
            timeout = int(s_to)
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

        # Load key on demand before buffering request body (never fails server startup when keys are absent)
        api_key = read_key(cfg["key_file"], self.server.key_dir)
        if api_key is None:
            log(f"POST {path} -> 503 (key not configured)")
            self._send_json(503, {"error": "key not configured"})
            return

        # Read exact Content-Length bytes; reject truncated bodies
        body = self.rfile.read(cl) if cl > 0 else b""
        if len(body) != cl:
            self._send_json(400, {"error": "truncated request body"})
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
        caller_dir: str = CALLER_DIR,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
    ):
        self.routes = routes
        self.path_to_route = {cfg["path"]: (name, cfg) for name, cfg in routes.items()}
        self.key_dir = key_dir
        self.caller_dir = caller_dir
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


def build_server(config_path: str = CONFIG_PATH, key_dir: str = KEY_DIR, caller_dir: str = CALLER_DIR):
    """Load and validate config and construct a bound KeygateServer, returning (server, cfg)."""
    cfg = cfg_mod.load_config(config_path)
    port = cfg["port"]
    routes = cfg["routes"]
    server = KeygateServer(
        (BIND_HOST, port),
        KeygateHandler,
        routes=routes,
        key_dir=key_dir,
        caller_dir=caller_dir,
    )
    return server, cfg


def main() -> int:
    try:
        server, cfg = build_server(CONFIG_PATH, KEY_DIR, CALLER_DIR)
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

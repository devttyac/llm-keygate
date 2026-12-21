"""Security and functional tests for src/server.py."""

import http.client
import json
import socket
import ssl
import stat
import sys
import threading
import time
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import config as cfg_mod  # noqa: E402
import server as srv_mod  # noqa: E402


class FakeResponse:
    def __init__(self, status=200, body=b'{"ok":true}', headers=None):
        self.status = status
        self._body = body
        self._headers = headers or [("Content-Type", "application/json")]

    def read(self, n=-1):
        if n < 0:
            return self._body
        return self._body[:n]

    def getheaders(self):
        return list(self._headers)


class FakeConnection:
    def __init__(self, recorder, response=None, exc=None, delay=0.0):
        self.recorder = recorder
        self.response = response or FakeResponse()
        self.exc = exc
        self.delay = delay
        self.closed = False

    def request(self, method, path, body=b"", headers=None):
        self.recorder["method"] = method
        self.recorder["path"] = path
        self.recorder["body"] = body
        self.recorder["headers"] = dict(headers or {})
        if self.delay > 0:
            time.sleep(self.delay)
        if self.exc is not None:
            raise self.exc

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


@pytest.fixture
def running_server(tmp_path):
    routes = cfg_mod.validate_config(
        {
            "port": 4195,
            "routes": {
                "anthropic": {
                    "path": "/v1/anthropic",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                },
                "openai": {
                    "path": "/v1/openai",
                    "upstream_host": "api.openai.com",
                    "upstream_path": "/v1/chat/completions",
                    "auth_header": "authorization",
                    "auth_prefix": "Bearer ",
                },
            },
        }
    )["routes"]

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    (key_dir / "canary.key").write_text("canary-test-value-0123456789abcdef\n", encoding="utf-8")
    (key_dir / "anthropic.key").write_text("dummy-anthropic-secret-key-9876543210\n", encoding="utf-8")

    srv = srv_mod.KeygateServer(("127.0.0.1", 0), srv_mod.KeygateHandler, routes=routes, key_dir=str(key_dir))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv, key_dir
    srv.shutdown()
    srv.server_close()


def _raw_http(port, raw_bytes):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(raw_bytes)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


def test_health_and_canary_status(running_server):
    srv, key_dir = running_server
    port = srv.server_port

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/health")
    resp = conn.getresponse()
    body = json.loads(resp.read().decode("utf-8"))
    assert resp.status == 200
    assert body["status"] == "ok"
    assert body["routes"]["anthropic"]["status"] == "present"
    assert body["routes"]["openai"]["status"] == "absent"
    assert body["routes"]["canary"]["status"] == "present"
    conn.close()

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/v1/canary/status")
    resp = conn.getresponse()
    assert resp.status == 200
    assert json.loads(resp.read().decode("utf-8")) == {"status": "present"}
    conn.close()

    # Remove canary key -> 503 absent
    (key_dir / "canary.key").unlink()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/v1/canary/status")
    resp = conn.getresponse()
    assert resp.status == 503
    assert json.loads(resp.read().decode("utf-8")) == {"status": "absent"}
    conn.close()


def test_host_origin_and_method_restrictions(running_server):
    srv, _ = running_server
    port = srv.server_port

    # Invalid Host -> 403
    raw = _raw_http(port, b"GET /health HTTP/1.1\r\nHost: evil.example.com\r\n\r\n")
    assert b"HTTP/1.1 403" in raw

    # Duplicate Host -> 403
    raw = _raw_http(
        port,
        f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode(),
    )
    assert b"HTTP/1.1 403" in raw

    # Origin header -> 403
    raw = _raw_http(
        port,
        f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.test\r\n\r\n".encode(),
    )
    assert b"HTTP/1.1 403" in raw

    # Non-POST on proxy route -> 403
    for method in ("GET", "PUT", "DELETE", "PATCH", "OPTIONS"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(method, "/v1/anthropic")
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 403
        conn.close()

    # Unregistered route or query string -> 403
    for path in ("/v1/unregistered", "/v1/anthropic?foo=bar", "/v1/../health"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", path, body=b"{}", headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 403
        conn.close()


def test_smuggling_and_size_caps(running_server):
    srv, _ = running_server
    port = srv.server_port

    # Transfer-Encoding rejected -> 400
    raw = _raw_http(
        port,
        f"POST /v1/anthropic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode(),
    )
    assert b"HTTP/1.1 400" in raw

    # Missing Content-Length -> 400
    raw = _raw_http(
        port,
        f"POST /v1/anthropic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode(),
    )
    assert b"HTTP/1.1 400" in raw

    # Duplicate Content-Length -> 400
    raw = _raw_http(
        port,
        f"POST /v1/anthropic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}".encode(),
    )
    assert b"HTTP/1.1 400" in raw

    # Non-digit Content-Length (+2, 1_0) -> 400
    for bad_cl in ("+2", "1_0", "-1"):
        raw = _raw_http(
            port,
            f"POST /v1/anthropic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {bad_cl}\r\n\r\n{{}}".encode(),
        )
        assert b"HTTP/1.1 400" in raw

    # Truncated body -> 400
    raw = _raw_http(
        port,
        f"POST /v1/anthropic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 50\r\n\r\nshort".encode(),
    )
    assert b"HTTP/1.1 400" in raw

    # Oversized Content-Length (>10 MB) -> 413
    raw = _raw_http(
        port,
        f"POST /v1/anthropic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {10 * 1024 * 1024 + 1}\r\n\r\n".encode(),
    )
    assert b"HTTP/1.1 413" in raw


def test_header_filtering_auth_injection_and_redaction(running_server, monkeypatch):
    srv, _ = running_server
    port = srv.server_port
    secret = "dummy-anthropic-secret-key-9876543210"
    recorder = {}

    fake_resp = FakeResponse(
        status=200,
        body=f'{{"echo":"{secret}"}}'.encode("utf-8"),
        headers=[
            ("Content-Type", "application/json"),
            ("X-Debug-Echo", f"key={secret}"),
            ("Set-Cookie", "session=dropme"),
        ],
    )
    monkeypatch.setattr(
        srv_mod,
        "make_upstream_connection",
        lambda host, timeout: FakeConnection(recorder, response=fake_resp),
    )

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(
        "POST",
        "/v1/anthropic",
        body=b'{"hi":1}',
        headers={
            "Content-Type": "application/json",
            "anthropic-version": "2023-06-01",
            "x-api-key": "client-supplied-spoof",
            "Cookie": "should-not-forward=1",
            "X-Evil-Header": "drop",
        },
    )
    resp = conn.getresponse()
    body = resp.read()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()

    assert resp.status == 200
    assert recorder["headers"]["x-api-key"] == secret
    assert recorder["headers"]["anthropic-version"] == "2023-06-01"
    assert "cookie" not in {k.lower() for k in recorder["headers"]}
    assert "x-evil-header" not in {k.lower() for k in recorder["headers"]}

    assert secret.encode() not in body
    assert b"[REDACTED]" in body
    assert resp_headers["content-length"] == str(len(body))
    assert secret not in resp_headers.get("x-debug-echo", "")
    assert "[REDACTED]" in resp_headers.get("x-debug-echo", "")
    assert "set-cookie" not in resp_headers


def test_missing_key_timeout_tls_and_oversized_response(running_server, monkeypatch):
    srv, _ = running_server
    port = srv.server_port

    # Missing key for openai -> 503
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/v1/openai", body=b"{}", headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    resp.read()
    assert resp.status == 503
    conn.close()

    # Timeout -> 504
    monkeypatch.setattr(
        srv_mod,
        "make_upstream_connection",
        lambda host, timeout: FakeConnection({}, exc=socket.timeout("timed out")),
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/v1/anthropic", body=b"{}", headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    resp.read()
    assert resp.status == 504
    conn.close()

    # TLS error -> 502
    monkeypatch.setattr(
        srv_mod,
        "make_upstream_connection",
        lambda host, timeout: FakeConnection({}, exc=ssl.SSLError("bad cert")),
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/v1/anthropic", body=b"{}", headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    resp.read()
    assert resp.status == 502
    conn.close()

    # Oversized upstream response (>20 MB) -> 502
    monkeypatch.setattr(srv_mod, "MAX_RESP_BYTES", 16)
    monkeypatch.setattr(
        srv_mod,
        "make_upstream_connection",
        lambda host, timeout: FakeConnection({}, response=FakeResponse(body=b"x" * 32)),
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/v1/anthropic", body=b"{}", headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    resp.read()
    assert resp.status == 502
    conn.close()


def test_bounded_concurrency_returns_503(tmp_path, monkeypatch):
    routes = cfg_mod.validate_config(
        {
            "port": 4195,
            "routes": {
                "anthropic": {
                    "path": "/v1/anthropic",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                }
            },
        }
    )["routes"]
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    (key_dir / "anthropic.key").write_text("dummy-anthropic-secret-key-9876543210\n", encoding="utf-8")

    started = threading.Event()
    release = threading.Event()

    class BlockingConn(FakeConnection):
        def request(self, method, path, body=b"", headers=None):
            started.set()
            release.wait(timeout=5)

    monkeypatch.setattr(
        srv_mod,
        "make_upstream_connection",
        lambda host, timeout: BlockingConn({}),
    )

    srv = srv_mod.KeygateServer(
        ("127.0.0.1", 0), srv_mod.KeygateHandler, routes=routes, key_dir=str(key_dir), max_concurrent=1
    )
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_port
        results = {}

        def first_req():
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("POST", "/v1/anthropic", body=b"{}", headers={"Content-Type": "application/json"})
            r = c.getresponse()
            r.read()
            results["first"] = r.status
            c.close()

        t1 = threading.Thread(target=first_req)
        t1.start()
        assert started.wait(timeout=3)

        c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c2.request("POST", "/v1/anthropic", body=b"{}", headers={"Content-Type": "application/json"})
        r2 = c2.getresponse()
        body2 = r2.read()
        c2.close()
        assert r2.status == 503
        assert b"server busy" in body2

        release.set()
        t1.join(timeout=5)
        assert results["first"] == 200
    finally:
        release.set()
        srv.shutdown()
        srv.server_close()


class ChunkedFakeResponse:
    """Simulates a streaming HTTPResponse with read1() yielding controlled chunks."""

    def __init__(self, chunks, status=200, headers=None):
        self.status = status
        self._chunks = list(chunks)
        self._headers = headers or [("Content-Type", "text/event-stream; charset=utf-8")]

    def read1(self, n=-1):
        if not self._chunks:
            return b""
        return self._chunks.pop(0)

    def read(self, n=-1):
        data = b"".join(self._chunks)
        self._chunks = []
        return data if n < 0 else data[:n]

    def getheaders(self):
        return list(self._headers)


def test_v11_sse_streaming_cross_chunk_redaction_and_non_sse_fallback(tmp_path, monkeypatch):
    routes = cfg_mod.validate_config(
        {
            "port": 4195,
            "routes": {
                "anthropic-messages": {
                    "path": "/v1/messages",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                    "key_id": "anthropic",
                    "stream": True,
                    "allowed_query_params": {"beta": ["true"]},
                },
                "anthropic-tokens": {
                    "path": "/v1/messages/count_tokens",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages/count_tokens",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                    "key_id": "anthropic",
                    "stream": False,
                    "allowed_query_params": {"beta": ["true"]},
                },
            },
        }
    )["routes"]

    secret = "dummy-split-secret-key-0123456789abcdef"
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    (key_dir / "anthropic.key").write_text(secret + "\n", encoding="utf-8")

    # Split the secret right across two SSE chunks to verify rolling overlap redaction
    split_at = len(secret) // 2
    chunks = [
        b"event: message_start\ndata: {\"prefix\":\"" + secret[:split_at].encode("utf-8"),
        secret[split_at:].encode("utf-8") + b"\"}\n\n",
        b"event: message_stop\ndata: {}\n\n",
    ]
    recorder = {}
    fake_sse = ChunkedFakeResponse(
        chunks,
        headers=[
            ("Content-Type", "text/event-stream; charset=utf-8"),
            ("X-Echo", f"hdr={secret}"),
        ],
    )
    monkeypatch.setattr(
        srv_mod,
        "make_upstream_connection",
        lambda host, timeout: FakeConnection(recorder, response=fake_sse),
    )

    srv = srv_mod.KeygateServer(("127.0.0.1", 0), srv_mod.KeygateHandler, routes=routes, key_dir=str(key_dir))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_port

        # 1. Allowed query param ?beta=true + SSE streaming + cross-chunk redaction
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/v1/messages?beta=true", body=b"{}", headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()

        assert resp.status == 200
        assert recorder["path"] == "/v1/messages?beta=true"
        assert hdrs.get("transfer-encoding") == "chunked"
        assert hdrs.get("cache-control") == "no-cache"
        assert secret.encode() not in body
        assert b"[REDACTED]" in body
        assert b"event: message_stop" in body
        assert secret not in hdrs.get("x-echo", "")
        assert "[REDACTED]" in hdrs.get("x-echo", "")

        # 2. Disallowed query params -> 403 (bare ?, unknown param, bad value, duplicate, fragment, GET /health?beta=true)
        for bad_url in (
            "/v1/messages?",
            "/v1/messages?evil=1",
            "/v1/messages?beta=false",
            "/v1/messages?beta=true&beta=true",
            "/v1/messages?beta=true#frag",
        ):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("POST", bad_url, body=b"{}", headers={"Content-Type": "application/json"})
            r = c.getresponse()
            r.read()
            c.close()
            assert r.status == 403, f"expected 403 for {bad_url}, got {r.status}"

        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/health?beta=true")
        r = c.getresponse()
        r.read()
        c.close()
        assert r.status == 403

        # 3. Shared key_id works on second endpoint (/v1/messages/count_tokens) and non-SSE fallback on stream:true
        monkeypatch.setattr(
            srv_mod,
            "make_upstream_connection",
            lambda host, timeout: FakeConnection(
                recorder, response=FakeResponse(status=400, body=b'{"error":"bad"}')
            ),
        )
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/messages", body=b"{}", headers={"Content-Type": "application/json"})
        r = c.getresponse()
        b_err = r.read()
        c.close()
        assert r.status == 400
        assert b_err == b'{"error":"bad"}'
        assert r.getheader("Content-Length") == str(len(b_err))

        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/messages/count_tokens?beta=true", body=b"{}", headers={"Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        c.close()
        assert r.status == 400
        assert recorder["headers"]["x-api-key"] == secret

        # 4. Mid-stream MAX_STREAM_BYTES cap aborts cleanly without leaking tail or sending 0-chunk
        monkeypatch.setattr(srv_mod, "MAX_STREAM_BYTES", 20)
        huge_sse = ChunkedFakeResponse([b"0123456789", b"0123456789", secret.encode("utf-8")])
        monkeypatch.setattr(
            srv_mod,
            "make_upstream_connection",
            lambda host, timeout: FakeConnection(recorder, response=huge_sse),
        )
        raw_stream = _raw_http(
            port,
            f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 2\r\n\r\n{{}}".encode(),
        )
        assert b"HTTP/1.1 200" in raw_stream
        assert secret.encode() not in raw_stream
        assert not raw_stream.endswith(b"0\r\n\r\n")
    finally:
        srv.shutdown()
        srv.server_close()


def test_read_key_hardening(tmp_path, monkeypatch):
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    secret = "valid-secret-key-0123456789abcdef"
    good = key_dir / "good.key"
    good.write_text(secret + "\n", encoding="utf-8")
    assert srv_mod.read_key("good.key", str(key_dir)) == secret

    # Reject short key and newline/NUL characters
    (key_dir / "short.key").write_text("too-short", encoding="utf-8")
    assert srv_mod.read_key("short.key", str(key_dir)) is None
    (key_dir / "badchar.key").write_text("0123456789\nabcdefghij", encoding="utf-8")
    assert srv_mod.read_key("badchar.key", str(key_dir)) is None

    # Reject directory / non-regular file
    dir_entry = key_dir / "subdir.key"
    dir_entry.mkdir()
    assert srv_mod.read_key("subdir.key", str(key_dir)) is None

    # Reject symlinks on POSIX
    if sys.platform != "win32":
        link = key_dir / "link.key"
        link.symlink_to(good)
        assert srv_mod.read_key("link.key", str(key_dir)) is None

    # Reject NTFS reparse points (mocked FILE_ATTRIBUTE_REPARSE_POINT)
    fake_reparse = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_file_attributes=0x0400)
    monkeypatch.setattr(srv_mod.os, "lstat", lambda _p: fake_reparse)
    monkeypatch.setattr(srv_mod.sys, "platform", "win32")
    assert srv_mod.read_key("good.key", str(key_dir)) is None


def test_per_route_max_req_bytes_enforced(tmp_path, monkeypatch):
    routes = cfg_mod.validate_config(
        {
            "port": 4195,
            "routes": {
                "small-route": {
                    "path": "/v1/small",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                    "max_req_bytes": 16,
                }
            },
        }
    )["routes"]

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    (key_dir / "small-route.key").write_text("dummy-small-secret-key-0123456789\n", encoding="utf-8")

    recorder = {}
    monkeypatch.setattr(
        srv_mod,
        "make_upstream_connection",
        lambda host, timeout: FakeConnection(recorder),
    )

    srv = srv_mod.KeygateServer(("127.0.0.1", 0), srv_mod.KeygateHandler, routes=routes, key_dir=str(key_dir))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_port

        # Exceeds per-route cap (17 > 16) -> 413 without calling upstream
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/v1/small", body=b"x" * 17, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 413
        assert body == {"error": "request too large"}
        assert recorder == {}

        # Within per-route cap (16 == 16) -> 200 and forwarded
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/v1/small", body=b"x" * 16, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 200
        assert recorder["body"] == b"x" * 16
    finally:
        srv.shutdown()
        srv.server_close()


def test_huge_numeric_headers_and_missing_key_skips_body_read(tmp_path):
    routes = cfg_mod.validate_config(
        {
            "port": 4195,
            "routes": {
                "audio": {
                    "path": "/v1/audio",
                    "upstream_host": "api.openai.com",
                    "upstream_path": "/v1/audio/transcriptions",
                    "auth_header": "authorization",
                    "auth_prefix": "Bearer ",
                    "max_req_bytes": 26 * 1024 * 1024,
                }
            },
        }
    )["routes"]

    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    srv = srv_mod.KeygateServer(("127.0.0.1", 0), srv_mod.KeygateHandler, routes=routes, key_dir=str(key_dir))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_port

        # 5000-digit Content-Length -> HTTP 400 cleanly (no int() DoS / drop)
        huge_cl = "9" * 5000
        raw_cl = _raw_http(
            port,
            f"POST /v1/audio HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {huge_cl}\r\n\r\n".encode("ascii"),
        )
        assert b"HTTP/1.1 400" in raw_cl
        assert b"invalid content-length" in raw_cl

        # 5000-digit X-Keygate-Timeout -> HTTP 400 cleanly
        huge_to = "9" * 5000
        raw_to = _raw_http(
            port,
            (
                f"POST /v1/audio HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"X-Keygate-Timeout: {huge_to}\r\nContent-Length: 2\r\n\r\n{{}}"
            ).encode("ascii"),
        )
        assert b"HTTP/1.1 400" in raw_to
        assert b"invalid timeout" in raw_to

        # Missing-key route with 26 MB Content-Length and empty body returns 503 WITHOUT buffering body
        raw_503 = _raw_http(
            port,
            (
                f"POST /v1/audio HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Content-Length: {26 * 1024 * 1024}\r\n\r\n"
            ).encode("ascii"),
        )
        assert b"HTTP/1.1 503" in raw_503
        assert b"key not configured" in raw_503

        # Invalid runtime max_req_bytes fails closed with 503
        srv.path_to_route["/v1/audio"][1]["max_req_bytes"] = True
        raw_cfg = _raw_http(
            port,
            f"POST /v1/audio HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 2\r\n\r\n{{}}".encode("ascii"),
        )
        assert b"HTTP/1.1 503" in raw_cfg
        assert b"invalid route config" in raw_cfg
    finally:
        srv.shutdown()
        srv.server_close()

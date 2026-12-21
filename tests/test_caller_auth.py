"""Tests for opt-in per-caller Bearer token authentication and enroll-caller.sh."""

import http.client
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import config as cfg_mod  # noqa: E402
import server as srv_mod  # noqa: E402


VALID_CALLER_TOKEN = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
WRONG_CALLER_TOKEN = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"
UPSTREAM_ANTHROPIC_KEY = "dummy-anthropic-secret-key-9876543210"
UPSTREAM_OPENAI_KEY = "dummy-openai-secret-key-1234567890"


class FakeResponse:
    def __init__(self, status=200, body=b'{"ok":true}', headers=None):
        self.status = status
        self._body = body
        self._headers = headers or [("Content-Type", "application/json")]

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]

    def getheaders(self):
        return list(self._headers)


class FakeConnection:
    def __init__(self, recorder, response=None):
        self.recorder = recorder
        self.response = response or FakeResponse()
        self.closed = False

    def request(self, method, path, body=b"", headers=None):
        self.recorder["called"] = True
        self.recorder["method"] = method
        self.recorder["path"] = path
        self.recorder["body"] = body
        self.recorder["headers"] = dict(headers or {})

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def _base_config():
    return {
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


def test_example_caller_auth_config_validates():
    path = REPO_ROOT / "examples" / "routes.caller-auth.json"
    cfg = cfg_mod.load_config(str(path))
    assert cfg["routes"]["anthropic"]["caller_token_file"] == "my-service.token"


@pytest.mark.parametrize(
    "valid_value",
    [
        "a.token",
        "my-service.token",
        "app_1.prod.token",
        "0abc-def_1.token",
    ],
)
def test_config_accepts_valid_caller_token_filename(valid_value):
    data = _base_config()
    data["routes"]["anthropic"]["caller_token_file"] = valid_value
    cfg = cfg_mod.validate_config(data)
    assert cfg["routes"]["anthropic"]["caller_token_file"] == valid_value


def test_config_accepts_valid_absolute_caller_token_path(tmp_path):
    abs_tok = str(tmp_path / "svc.token")
    data = _base_config()
    data["routes"]["anthropic"]["caller_token_file"] = abs_tok
    cfg = cfg_mod.validate_config(data)
    assert cfg["routes"]["anthropic"]["caller_token_file"] == abs_tok


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        " app.token",
        "app.token ",
        "../app.token",
        "bad..name.token",
        "sub/app.token",
        "app.key",
        ".token",
        "/etc/llm-keygate/.token",
        "/etc/llm-keygate/../app.token",
        "/etc/llm-keygate//app.token",
        "//etc/llm-keygate/app.token",
        "\\\\server\\share\\app.token",
        "./app.token",
        "/etc/llm-keygate/./app.token",
        "app\n.token",
        "app\r.token",
        "app\x00.token",
        "app\t.token",
        "caf\u00e9.token",
        "-bad.token",
        "Upper.token",
        ("a" * 65) + ".token",
        123,
        None,
        True,
        ["app.token"],
    ],
)
def test_config_rejects_invalid_caller_token_file(bad_value):
    data = _base_config()
    data["routes"]["anthropic"]["caller_token_file"] = bad_value
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


def test_config_omitted_caller_token_file_defaults_to_none():
    cfg = cfg_mod.validate_config(_base_config())
    assert cfg["routes"]["anthropic"]["caller_token_file"] is None


def _write_token(path: Path, data, mode: int = 0o440) -> Path:
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(path, mode)
    return path


def test_read_caller_token_hardening(tmp_path, monkeypatch):
    caller_dir = tmp_path / "callers"
    caller_dir.mkdir()

    # Valid with trailing LF and CRLF (0440)
    lf_tok = _write_token(caller_dir / "lf.token", (VALID_CALLER_TOKEN + "\n").encode("ascii"))
    assert srv_mod.read_caller_token("lf.token", str(caller_dir)) == VALID_CALLER_TOKEN

    _write_token(caller_dir / "crlf.token", (VALID_CALLER_TOKEN + "\r\n").encode("ascii"))
    assert srv_mod.read_caller_token("crlf.token", str(caller_dir)) == VALID_CALLER_TOKEN

    # Valid via absolute path
    assert srv_mod.read_caller_token(str(lf_tok), str(tmp_path)) == VALID_CALLER_TOKEN

    # Missing file
    assert srv_mod.read_caller_token("missing.token", str(caller_dir)) is None

    # Too short (31 chars)
    _write_token(caller_dir / "short.token", "x" * 31 + "\n")
    assert srv_mod.read_caller_token("short.token", str(caller_dir)) is None

    # Oversized token (> 4096 bytes) and oversized key (> 4096 bytes)
    _write_token(caller_dir / "huge.token", b"a" * (srv_mod.MAX_SECRET_BYTES + 1))
    assert srv_mod.read_caller_token("huge.token", str(caller_dir)) is None
    huge_key = tmp_path / "huge.key"
    huge_key.write_bytes(b"k" * (srv_mod.MAX_SECRET_BYTES + 1))
    assert srv_mod.read_key("huge.key", str(tmp_path)) is None

    # Multiple trailing blank lines rejected (at most one terminator allowed)
    _write_token(caller_dir / "double-lf.token", (VALID_CALLER_TOKEN + "\n\n").encode("ascii"))
    assert srv_mod.read_caller_token("double-lf.token", str(caller_dir)) is None

    # Invalid characters: space, tab, embedded LF, NUL, non-ASCII UTF-8, raw non-ASCII byte
    for idx, bad_content in enumerate([
        (" " + VALID_CALLER_TOKEN).encode("ascii"),
        (VALID_CALLER_TOKEN + " ").encode("ascii"),
        (VALID_CALLER_TOKEN[:16] + " " + VALID_CALLER_TOKEN[16:]).encode("ascii"),
        (VALID_CALLER_TOKEN[:16] + "\t" + VALID_CALLER_TOKEN[16:]).encode("ascii"),
        (VALID_CALLER_TOKEN[:16] + "\n" + VALID_CALLER_TOKEN[16:]).encode("ascii"),
        (VALID_CALLER_TOKEN[:16] + "\x00" + VALID_CALLER_TOKEN[16:]).encode("ascii"),
        (VALID_CALLER_TOKEN + "\u00e9").encode("utf-8"),
        VALID_CALLER_TOKEN.encode("ascii") + b"\xff",
    ]):
        p = _write_token(caller_dir / f"bad{idx}.token", bad_content)
        assert srv_mod.read_caller_token(p.name, str(caller_dir)) is None

    # Directory refused
    (caller_dir / "dir.token").mkdir()
    assert srv_mod.read_caller_token("dir.token", str(caller_dir)) is None

    # Traversal / UNC / double-slash / non-normalized / bad filename refused at runtime
    for bad_name in (
        "",
        "../lf.token",
        "lf.key",
        "sub/lf.token",
        "//etc/llm-keygate/lf.token",
        "\\\\server\\share\\lf.token",
        "./lf.token",
        "/etc/llm-keygate/./lf.token",
        None,
    ):
        assert srv_mod.read_caller_token(bad_name, str(caller_dir)) is None

    # POSIX strict checks: permissions (0644, 0660), hardlink (st_nlink > 1), symlink file & symlink parent
    if sys.platform != "win32":
        world_tok = _write_token(caller_dir / "world.token", VALID_CALLER_TOKEN + "\n", mode=0o644)
        assert srv_mod.read_caller_token(world_tok.name, str(caller_dir)) is None

        grp_write_tok = _write_token(caller_dir / "grpwrite.token", VALID_CALLER_TOKEN + "\n", mode=0o660)
        assert srv_mod.read_caller_token(grp_write_tok.name, str(caller_dir)) is None

        hl_src = _write_token(caller_dir / "hardlink-src.token", VALID_CALLER_TOKEN + "\n", mode=0o440)
        hl_dst = caller_dir / "hardlink-dst.token"
        os.link(hl_src, hl_dst)
        assert srv_mod.read_caller_token(hl_src.name, str(caller_dir)) is None
        assert srv_mod.read_caller_token(hl_dst.name, str(caller_dir)) is None

        link = caller_dir / "sym.token"
        link.symlink_to(lf_tok)
        assert srv_mod.read_caller_token("sym.token", str(caller_dir)) is None

        sym_parent = tmp_path / "sym-parent"
        sym_parent.symlink_to(caller_dir)
        assert srv_mod.read_caller_token(str(sym_parent / "lf.token"), str(tmp_path)) is None

    # NTFS reparse point refused on token file (mocked)
    target_path = str(caller_dir / "lf.token")
    real_lstat = os.lstat

    def _mock_file_reparse(path):
        if str(path) == target_path:
            return types.SimpleNamespace(
                st_mode=stat.S_IFREG | 0o440,
                st_file_attributes=0x0400,
                st_size=len(VALID_CALLER_TOKEN),
                st_nlink=1,
                st_uid=0,
            )
        return real_lstat(path)

    monkeypatch.setattr(srv_mod.os, "lstat", _mock_file_reparse)
    monkeypatch.setattr(srv_mod.sys, "platform", "win32")
    monkeypatch.setattr(srv_mod.os, "name", "nt")
    assert srv_mod.read_caller_token("lf.token", str(caller_dir)) is None

    # NTFS reparse point refused on parent directory even when os.name == "nt" (mocked)
    parent_path = str(caller_dir)

    def _mock_parent_reparse(path):
        if str(path) == parent_path:
            return types.SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o755,
                st_file_attributes=0x0400,
                st_size=0,
                st_nlink=1,
                st_uid=0,
            )
        return real_lstat(path)

    monkeypatch.setattr(srv_mod.os, "lstat", _mock_parent_reparse)
    assert srv_mod._has_unsafe_symlink_parent(target_path) is True
    assert srv_mod.read_caller_token("lf.token", str(caller_dir)) is None


def test_darwin_alias_parent_check_strict(monkeypatch):
    real_lstat = os.lstat

    def _fake_lstat(path):
        if str(path) == "/etc":
            return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
        if str(path) in ("/etc/llm-keygate", "/etc/llm-keygate/callers", "/"):
            return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0)
        return real_lstat(path)

    monkeypatch.setattr(srv_mod.sys, "platform", "darwin")
    monkeypatch.setattr(srv_mod.os, "lstat", _fake_lstat)

    # Wrong readlink target -> rejected
    monkeypatch.setattr(srv_mod.os, "readlink", lambda p: "evil/etc" if p == "/etc" else "")
    monkeypatch.setattr(srv_mod.os, "stat", lambda p: types.SimpleNamespace(st_uid=0))
    assert srv_mod._has_unsafe_symlink_parent("/etc/llm-keygate/callers/app.token") is True

    # Right target but non-root owner -> rejected
    monkeypatch.setattr(srv_mod.os, "readlink", lambda p: "private/etc" if p == "/etc" else "")
    monkeypatch.setattr(
        srv_mod.os,
        "lstat",
        lambda p: (
            types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=501, st_file_attributes=0)
            if str(p) == "/private/etc"
            else _fake_lstat(p)
        ),
    )
    assert srv_mod._has_unsafe_symlink_parent("/etc/llm-keygate/callers/app.token") is True

    # Exact target and root-owned real dir -> accepted
    monkeypatch.setattr(
        srv_mod.os,
        "lstat",
        lambda p: (
            types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_file_attributes=0)
            if str(p) == "/private/etc"
            else _fake_lstat(p)
        ),
    )
    assert srv_mod._has_unsafe_symlink_parent("/etc/llm-keygate/callers/app.token") is False

    # Right target and root owner, but /private/etc is a symlink -> rejected
    monkeypatch.setattr(
        srv_mod.os,
        "lstat",
        lambda p: (
            types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0, st_file_attributes=0)
            if str(p) == "/private/etc"
            else _fake_lstat(p)
        ),
    )
    assert srv_mod._has_unsafe_symlink_parent("/etc/llm-keygate/callers/app.token") is True

    # Right target and root owner, but /private/etc is a regular file (non-dir) -> rejected
    monkeypatch.setattr(
        srv_mod.os,
        "lstat",
        lambda p: (
            types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_file_attributes=0)
            if str(p) == "/private/etc"
            else _fake_lstat(p)
        ),
    )
    assert srv_mod._has_unsafe_symlink_parent("/etc/llm-keygate/callers/app.token") is True


def test_read_caller_token_rejects_dev_ino_swap(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX st_dev/st_ino parity check")
    caller_dir = tmp_path / "callers"
    caller_dir.mkdir()
    tok = _write_token(caller_dir / "swap.token", VALID_CALLER_TOKEN + "\n", mode=0o440)
    real_fstat = os.fstat

    def _mismatch_ino(fd):
        st = real_fstat(fd)
        return types.SimpleNamespace(
            st_mode=st.st_mode,
            st_size=st.st_size,
            st_nlink=st.st_nlink,
            st_uid=st.st_uid,
            st_dev=st.st_dev,
            st_ino=st.st_ino + 1,
        )

    monkeypatch.setattr(srv_mod.os, "fstat", _mismatch_ino)
    assert srv_mod.read_caller_token(tok.name, str(caller_dir)) is None

    def _mismatch_dev(fd):
        st = real_fstat(fd)
        return types.SimpleNamespace(
            st_mode=st.st_mode,
            st_size=st.st_size,
            st_nlink=st.st_nlink,
            st_uid=st.st_uid,
            st_dev=st.st_dev + 1,
            st_ino=st.st_ino,
        )

    monkeypatch.setattr(srv_mod.os, "fstat", _mismatch_dev)
    assert srv_mod.read_caller_token(tok.name, str(caller_dir)) is None


def test_timeout_header_strict_ascii_digits(auth_server, monkeypatch):
    srv, _, _ = auth_server
    port = srv.server_port
    recorder = {}
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(recorder)
    )
    for bad_timeout_bytes in (b"1_0", "\u00b2".encode("latin-1"), b"+5"):
        raw = _raw_http(
            port,
            (
                f"POST /v1/open HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"X-Keygate-Timeout: ".encode("ascii")
                + bad_timeout_bytes
                + b"\r\nContent-Length: 2\r\n\r\n{}"
            ),
        )
        assert b"HTTP/1.1 400" in raw, f"expected 400 for {bad_timeout_bytes!r}"
        assert b"invalid timeout" in raw
    assert "called" not in recorder


def test_duplicate_timeout_header_returns_400(auth_server, monkeypatch):
    srv, _, _ = auth_server
    port = srv.server_port
    recorder = {}
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(recorder)
    )
    raw = _raw_http(
        port,
        (
            f"POST /v1/open HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-Keygate-Timeout: 5\r\n"
            f"X-Keygate-Timeout: 10\r\n"
            f"Content-Length: 2\r\n\r\n{{}}"
        ).encode("ascii"),
    )
    assert b"HTTP/1.1 400" in raw
    assert b"invalid timeout" in raw
    assert "called" not in recorder


@pytest.fixture
def auth_server(tmp_path):
    key_dir = tmp_path / "keys"
    caller_dir = tmp_path / "callers"
    key_dir.mkdir()
    caller_dir.mkdir()
    (key_dir / "canary.key").write_text("canary-test-value-0123456789abcdef\n", encoding="utf-8")
    (key_dir / "anthropic.key").write_text(UPSTREAM_ANTHROPIC_KEY + "\n", encoding="utf-8")
    (key_dir / "openai.key").write_text(UPSTREAM_OPENAI_KEY + "\n", encoding="utf-8")
    _write_token(caller_dir / "app.token", VALID_CALLER_TOKEN + "\n", mode=0o440)
    _write_token(caller_dir / "short.token", "too-short-token\n", mode=0o440)
    abs_token_path = _write_token(tmp_path / "abs-caller.token", VALID_CALLER_TOKEN + "\n", mode=0o440)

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
                    "caller_token_file": "app.token",
                },
                "openai": {
                    "path": "/v1/openai",
                    "upstream_host": "api.openai.com",
                    "upstream_path": "/v1/chat/completions",
                    "auth_header": "authorization",
                    "auth_prefix": "Bearer ",
                    "caller_token_file": "app.token",
                },
                "missing-tok": {
                    "path": "/v1/missing",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                    "key_id": "anthropic",
                    "caller_token_file": "does-not-exist.token",
                },
                "short-tok": {
                    "path": "/v1/short",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                    "key_id": "anthropic",
                    "caller_token_file": "short.token",
                },
                "abs-tok": {
                    "path": "/v1/abs",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                    "key_id": "anthropic",
                    "caller_token_file": str(abs_token_path),
                },
                "open-route": {
                    "path": "/v1/open",
                    "upstream_host": "api.anthropic.com",
                    "upstream_path": "/v1/messages",
                    "auth_header": "x-api-key",
                    "auth_prefix": "",
                    "key_id": "anthropic",
                },
            },
        }
    )["routes"]

    srv = srv_mod.KeygateServer(
        ("127.0.0.1", 0),
        srv_mod.KeygateHandler,
        routes=routes,
        key_dir=str(key_dir),
        caller_dir=str(caller_dir),
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv, key_dir, caller_dir
    srv.shutdown()
    srv.server_close()


def test_caller_auth_missing_and_malformed_return_401(auth_server, monkeypatch):
    srv, _, _ = auth_server
    port = srv.server_port
    recorder = {}
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(recorder)
    )

    # Missing Authorization header
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/v1/anthropic", body=b"{}", headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    body = json.loads(resp.read().decode("utf-8"))
    assert resp.status == 401
    assert resp.getheader("WWW-Authenticate") == "Bearer"
    assert body["error"] == "unauthorized"
    conn.close()

    # Malformed headers
    for bad_auth in (
        "Basic dXNlcjpwYXNz",
        "Bearer",
        "Bearer ",
        f"Bearer  {VALID_CALLER_TOKEN}",
        f"Bearer {VALID_CALLER_TOKEN} ",
        f"Bearer {VALID_CALLER_TOKEN} extra",
        f"Bearer {VALID_CALLER_TOKEN}\textra",
    ):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/v1/anthropic",
            body=b"{}",
            headers={"Content-Type": "application/json", "Authorization": bad_auth},
        )
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 401, f"expected 401 for {bad_auth!r}, got {resp.status}"
        assert resp.getheader("WWW-Authenticate") == "Bearer"
        conn.close()

    # Duplicate Authorization headers -> 401
    raw = _raw_http(
        port,
        (
            f"POST /v1/anthropic HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {VALID_CALLER_TOKEN}\r\n"
            f"Authorization: Bearer {VALID_CALLER_TOKEN}\r\n"
            f"Content-Length: 2\r\n\r\n{{}}"
        ).encode("ascii"),
    )
    assert b"HTTP/1.1 401" in raw
    assert b"WWW-Authenticate: Bearer" in raw
    assert "called" not in recorder


def test_caller_auth_wrong_token_returns_403_and_does_not_log_secret(auth_server, monkeypatch):
    srv, _, _ = auth_server
    port = srv.server_port
    recorder = {}
    logs = []
    monkeypatch.setattr(srv_mod, "log", lambda msg: logs.append(msg))
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(recorder)
    )

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(
        "POST",
        "/v1/anthropic",
        body=b"{}",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {WRONG_CALLER_TOKEN}"},
    )
    resp = conn.getresponse()
    body = json.loads(resp.read().decode("utf-8"))
    conn.close()

    assert resp.status == 403
    assert body == {"error": "forbidden", "message": "invalid caller token"}
    assert "called" not in recorder
    joined_logs = "\n".join(logs)
    assert "403" in joined_logs
    assert WRONG_CALLER_TOKEN[:12] not in joined_logs
    assert VALID_CALLER_TOKEN[:12] not in joined_logs


def test_caller_auth_valid_token_and_no_header_forwarding(auth_server, monkeypatch):
    srv, _, _ = auth_server
    port = srv.server_port

    # Anthropic route (x-api-key): caller Authorization must NOT be forwarded upstream
    rec_anth = {}
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(rec_anth)
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(
        "POST",
        "/v1/anthropic",
        body=b'{"ok":1}',
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {VALID_CALLER_TOKEN}"},
    )
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 200
    assert rec_anth["headers"]["x-api-key"] == UPSTREAM_ANTHROPIC_KEY
    assert "authorization" not in {k.lower() for k in rec_anth["headers"]}

    # OpenAI route (authorization): case-insensitive 'bearer' accepted, upstream receives ONLY real API key
    rec_oai = {}
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(rec_oai)
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(
        "POST",
        "/v1/openai",
        body=b'{"ok":1}',
        headers={"Content-Type": "application/json", "Authorization": f"bearer {VALID_CALLER_TOKEN}"},
    )
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 200
    assert rec_oai["headers"]["authorization"] == f"Bearer {UPSTREAM_OPENAI_KEY}"
    assert VALID_CALLER_TOKEN not in json.dumps(rec_oai["headers"])

    # Absolute path route works with valid token
    rec_abs = {}
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(rec_abs)
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(
        "POST",
        "/v1/abs",
        body=b"{}",
        headers={"Content-Type": "application/json", "Authorization": f"BEARER {VALID_CALLER_TOKEN}"},
    )
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 200
    assert rec_abs["headers"]["x-api-key"] == UPSTREAM_ANTHROPIC_KEY


def test_caller_auth_fail_closed_503(auth_server, monkeypatch):
    srv, _, caller_dir = auth_server
    port = srv.server_port
    recorder = {}
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(recorder)
    )

    for path in ("/v1/missing", "/v1/short"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            path,
            body=b"{}",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {VALID_CALLER_TOKEN}"},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 503, f"expected 503 for {path}, got {resp.status}"
        assert body["error"] == "caller_auth_unavailable"

    # Replace app.token with symlink on POSIX -> fail closed 503
    if sys.platform != "win32":
        tok = caller_dir / "app.token"
        target = _write_token(caller_dir / "real-target.token", VALID_CALLER_TOKEN + "\n", mode=0o440)
        tok.unlink()
        tok.symlink_to(target)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/v1/anthropic",
            body=b"{}",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {VALID_CALLER_TOKEN}"},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 503
        assert body["error"] == "caller_auth_unavailable"

        # Oversized token file -> fail closed 503
        tok.unlink()
        _write_token(tok, b"a" * (srv_mod.MAX_SECRET_BYTES + 1), mode=0o440)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/v1/anthropic",
            body=b"{}",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {VALID_CALLER_TOKEN}"},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 503
        assert body["error"] == "caller_auth_unavailable"

    assert "called" not in recorder


def test_route_without_caller_token_remains_backwards_compatible(auth_server, monkeypatch):
    srv, _, _ = auth_server
    port = srv.server_port
    recorder = {}
    monkeypatch.setattr(
        srv_mod, "make_upstream_connection", lambda host, timeout: FakeConnection(recorder)
    )

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/v1/open", body=b"{}", headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 200
    assert recorder["headers"]["x-api-key"] == UPSTREAM_ANTHROPIC_KEY


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash script test runs on macOS/Linux")
def test_enroll_caller_script_syntax_and_help():
    script = str(SCRIPTS_DIR / "enroll-caller.sh")

    r_syntax = subprocess.run(["/bin/bash", "-n", script], capture_output=True, text=True)
    assert r_syntax.returncode == 0, r_syntax.stderr

    r_help = subprocess.run(["/bin/bash", script, "--help"], capture_output=True, text=True)
    assert r_help.returncode == 0, r_help.stderr
    assert "--caller" in r_help.stdout
    assert "--group" in r_help.stdout
    assert "--rotate" in r_help.stdout
    assert "--caller-dir" in r_help.stdout

    if os.geteuid() != 0:
        r_nonroot = subprocess.run(
            ["/bin/bash", script, "--caller", "svc", "--group", "keygate-testgrp"],
            capture_output=True,
            text=True,
        )
        assert r_nonroot.returncode != 0
        assert "root" in r_nonroot.stderr.lower()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash script test runs on macOS/Linux")
@pytest.mark.parametrize(
    "extra_args,expected_substr",
    [
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/"], "system directory"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/etc"], "system directory"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/tmp"], "system directory"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/private/var"], "system directory"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/private/var/tmp"], "system directory"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/etc/."], "normalized"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/tmp/."], "normalized"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/etc/llm-keygate/callers/"], "normalized"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", " /etc/llm-keygate/callers"], "whitespace"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/etc/llm-keygate/callers "], "whitespace"),
        (["--caller", "svc", "--group", "staff"], "broad shared os group"),
        (["--caller", "svc", "--group", "wheel"], "broad shared os group"),
        (["--caller", "svc", "--group", "Staff"], "broad shared os group"),
        (["--caller", "svc", "--group", "Admin"], "broad shared os group"),
        (["--caller", "svc", "--group", "Wheel"], "broad shared os group"),
        (["--caller", "svc", "--group", "0"], "numeric"),
        (["--caller", "svc", "--group", "27"], "numeric"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/etc/llm-keygate/a\tb"], "ascii"),
        (["--caller", "svc", "--group", "keygate-testgrp", "--caller-dir", "/etc/llm-keygate/caf\u00e9"], "ascii"),
    ],
)
def test_enroll_caller_rejects_unsafe_args(extra_args, expected_substr):
    script = str(SCRIPTS_DIR / "enroll-caller.sh")
    res = subprocess.run(["/bin/bash", script, *extra_args], capture_output=True, text=True)
    assert res.returncode != 0
    assert expected_substr in res.stderr.lower()


def test_enroll_caller_parent_chain_owner_and_mode_checks():
    import re

    script_text = (SCRIPTS_DIR / "enroll-caller.sh").read_text(encoding="utf-8")
    fn_text = script_text[script_text.index("check_parent_chain()"):]
    m = re.search(r'"\$PYTHON_BIN" -I -c \'(.*?)\' "\$target_dir" "\$OS_NAME"', fn_text, flags=re.DOTALL)
    assert m, "missing check_parent_chain inline Python check"
    snippet = m.group(1)

    harness = (
        "import os, stat, sys, types\n"
        "case = sys.argv[1]\n"
        "target = '/etc/llm-keygate/callers'\n"
        "if case in ('tmp_a', 'tmp_ab'):\n"
        "    target = '/tmp/nonexistent-sec-check' if case == 'tmp_a' else '/tmp/nonexistent-sec-check/b'\n"
        "def fake_lstat(p):\n"
        "    if p == '/etc/llm-keygate':\n"
        "        if case == 'nonroot': return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=501)\n"
        "        if case == 'grpwrite': return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0)\n"
        "        if case == 'worldwrite': return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o757, st_uid=0)\n"
        "        if case == 'ok': return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)\n"
        "    if p in ('/etc/llm-keygate/callers', '/tmp/nonexistent-sec-check', '/tmp/nonexistent-sec-check/b'):\n"
        "        raise FileNotFoundError(p)\n"
        "    if p == '/etc':\n"
        "        return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)\n"
        "    if p == '/tmp':\n"
        "        return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)\n"
        "    if p == '/private/tmp':\n"
        "        return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o1777, st_uid=0)\n"
        "    if p == '/private/etc':\n"
        "        if case == 'alias_symlink': return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)\n"
        "        if case == 'alias_nondir': return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)\n"
        "        return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)\n"
        "    if p == '/private':\n"
        "        if case == 'private_nonroot': return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=501)\n"
        "        if case == 'private_writable': return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0)\n"
        "        return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)\n"
        "    return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)\n"
        "os.lstat = fake_lstat\n"
        "os.readlink = lambda p: {'/etc': 'private/etc', '/tmp': 'private/tmp'}.get(p, '')\n"
        "sys.argv = ['<inline>', target, 'Darwin']\n"
    ) + snippet
    for case, should_pass in [
        ("ok", True),
        ("nonroot", False),
        ("grpwrite", False),
        ("worldwrite", False),
        ("alias_symlink", False),
        ("alias_nondir", False),
        ("tmp_a", False),
        ("tmp_ab", False),
        ("private_nonroot", False),
        ("private_writable", False),
    ]:
        r = subprocess.run([sys.executable, "-I", "-c", harness, case], capture_output=True, text=True)
        if should_pass:
            assert r.returncode == 0, f"expected pass for {case}, got {r.stderr}"
        else:
            assert r.returncode != 0, f"expected failure for {case}"


def test_enroll_caller_group_check_rejects_gid0_and_canonical_broad_names():
    import re

    script_text = (SCRIPTS_DIR / "enroll-caller.sh").read_text(encoding="utf-8")
    m = re.search(r'"\$PYTHON_BIN" -I -c \'(import grp, sys.*?)\' "\$GROUP_NAME"', script_text, flags=re.DOTALL)
    assert m, "missing grp.getgrnam validation snippet"
    snippet = m.group(1)

    harness = (
        "import sys, types\n"
        "grp = types.ModuleType('grp')\n"
        "sys.modules['grp'] = grp\n"
        "case = sys.argv[1]\n"
        "def fake_getgrnam(name):\n"
        "    if case == 'missing': raise KeyError(name)\n"
        "    if case == 'gid0': return types.SimpleNamespace(gr_gid=0, gr_name='custom-alias')\n"
        "    if case == 'broad': return types.SimpleNamespace(gr_gid=80, gr_name='Admin')\n"
        "    return types.SimpleNamespace(gr_gid=502, gr_name='mycallergrp')\n"
        "grp.getgrnam = fake_getgrnam\n"
        "sys.argv = ['<inline>', 'mycallergrp']\n"
    ) + snippet
    for case, should_pass in [("ok", True), ("missing", False), ("gid0", False), ("broad", False)]:
        r = subprocess.run([sys.executable, "-I", "-c", harness, case], capture_output=True, text=True)
        if should_pass:
            assert r.returncode == 0, f"expected pass for {case}, got {r.stderr}"
        else:
            assert r.returncode != 0, f"expected failure for {case}"


def test_enroll_caller_script_security_contracts():
    script_text = (SCRIPTS_DIR / "enroll-caller.sh").read_text(encoding="utf-8")
    chmod_pos = script_text.index('chmod 0440 "$TMP_FILE"')
    chown_pos = script_text.index('chown "${SERVICE_USER}:${GROUP_NAME}" "$TMP_FILE"')
    assert chmod_pos < chown_pos, "chmod 0440 must execute before chown"
    assert script_text.count('if [ -d "$TOKEN_PATH" ]; then') >= 2
    assert 'ROUTE_TOKEN_REF="$TOKEN_PATH"' in script_text
    assert "os.path.normpath(v) == v" in script_text
    assert 'os.lstat("/private" + cur)' in script_text
    assert "stat.S_ISDIR(pst.st_mode)" in script_text
    assert "(pst.st_mode & 0o022) == 0" in script_text
    assert 'cur = os.path.dirname("/private" + cur)' in script_text
    assert "grp.getgrnam" in script_text
    assert "gr.gr_gid == 0" in script_text
    assert "/private/var/tmp" in script_text
    check_pos = script_text.index('check_parent_chain "$CALLER_DIR_NORM"')
    install_pos = script_text.index('install -d -o root -g "$ROOT_GROUP" -m 0711 "$CALLER_DIR_NORM"')
    assert check_pos < install_pos


def test_windows_enroll_caller_ps1_security_contracts():
    ps_path = SCRIPTS_DIR / "windows" / "enroll-caller.ps1"
    assert ps_path.is_file(), f"missing {ps_path}"
    text = ps_path.read_text(encoding="utf-8")

    # Core headers and safe system binary resolution
    for token in (
        "#Requires -RunAsAdministrator",
        "Set-StrictMode -Version Latest",
        "$ErrorActionPreference = 'Stop'",
        "SpecialFolder]::System",
        "$IcaclsExe",
        "Get-PathChain",
        "Assert-NoReparsePoint",
        "Assert-TrustedOwnerSid",
        "Assert-NoUntrustedWriteAce",
        "Assert-CallerDirChainSafe",
        "Assert-CallerDirNoUntrustedReadOrInheritAce",
        "$ReadListAccessMask",
        "AreAccessRulesProtected",
        "InheritanceFlags]::ObjectInherit",
        "InheritanceFlags]::ContainerInherit",
        r"\AS-1-5-21-\d+-\d+-\d+-(512|513|514|515|519)\z",
        "Invoke-IcaclsChecked",
        "PropagationFlags]::InheritOnly",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        r"\A[a-z0-9][a-z0-9._-]{0,63}\z",
        "NTAccount($Account)",
        "SecurityIdentifier",
        "StartsWith('\\\\')",
        "StartsWith('//')",
        "IsPathRooted($CallerDir)",
        "GetFullPath($CallerDir).TrimEnd('\\', '/')",
        "C:\\Windows",
        "C:\\ProgramData",
        "C:\\Program Files",
        "C:\\Program Files (x86)",
        "C:\\Users",
        "$env:SystemRoot",
        "$env:TEMP",
        "$env:TMP",
        "${ServiceAccount}:(X)",
        "*${callerSid}:(X)",
        "${ServiceAccount}:R",
        "*${callerSid}:R",
        "RandomNumberGenerator",
        "[System.IO.File]::Replace($tmpPath, $TokenPath, [NullString]::Value)",
        "[System.IO.File]::Move($tmpPath, $TokenPath)",
        "[Array]::Clear($bytes, 0, $bytes.Length)",
        "$rng.Dispose()",
    ):
        assert token in text, f"missing {token!r} in scripts/windows/enroll-caller.ps1"

    # Broad/privileged caller SID denylist
    for sid in (
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-32-545",
        "S-1-5-32-544",
        "S-1-5-32-546",
        "S-1-5-7",
        "S-1-5-4",
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-14",
        "S-1-5-9",
    ):
        assert sid in text, f"missing blocked SID {sid!r} in enroll-caller.ps1"

    # Forbidden idioms and no token echo
    assert "Invoke-Expression" not in text
    assert "Write-Host" not in text
    assert "& icacls.exe" not in text
    assert "(OI)(CI)" not in text
    for line in text.splitlines():
        if "Write-Output" in line:
            assert "$tokenHex" not in line, f"tokenHex must never be echoed: {line}"
            assert "$bytes" not in line, f"bytes must never be echoed: {line}"

    # icacls lock must happen BEFORE Move/Replace and AFTER Replace
    tmp_lock_pos = text.index("Invoke-IcaclsChecked -Arguments @(\n        $tmpPath,")
    replace_pos = text.index("[System.IO.File]::Replace($tmpPath, $TokenPath, [NullString]::Value)")
    move_pos = text.index("[System.IO.File]::Move($tmpPath, $TokenPath)")
    assert tmp_lock_pos < replace_pos < move_pos
    post_replace = text[replace_pos:]
    assert "Invoke-IcaclsChecked -Arguments @(\n            $TokenPath," in post_replace

    # Non-destructive traverse-only /grant (no /grant:r when adding caller ACE to directory)
    assert "'/grant',\n    \"*${callerSid}:(X)\"" in text

    # D1-PI-31: Assert-CallerDirNoUntrustedReadOrInheritAce called before writing $tmpPath
    pre_tmp_check = text.index("Assert-CallerDirNoUntrustedReadOrInheritAce -Path $CallerDir\n\n$bytes")
    write_tmp_pos = text.index("[System.IO.File]::WriteAllText($tmpPath")
    assert pre_tmp_check < write_tmp_pos

    # D1-PI-31: must NOT skip InheritOnly inside Assert-CallerDirNoUntrustedReadOrInheritAce
    fn_start = text.index("function Assert-CallerDirNoUntrustedReadOrInheritAce")
    fn_end = text.index("function Assert-CallerDirChainSafe")
    assert "InheritOnly" not in text[fn_start:fn_end]

    # D1-PI-33: Assert-NoReparsePoint immediately after New-Item and re-checks before Replace
    new_item_pos = text.index("New-Item -ItemType Directory -Path $CallerDir -Force | Out-Null")
    after_new_item = text[new_item_pos : new_item_pos + 200]
    assert "Assert-NoReparsePoint -Path $CallerDir" in after_new_item
    rot_slice = text[text.index("if (Test-Path -LiteralPath $TokenPath) {\n        Assert-NoReparsePoint -Path $TokenPath") : replace_pos]
    assert "Assert-NoReparsePoint -Path $TokenPath" in rot_slice
    assert "Assert-TrustedOwnerSid -Path $TokenPath" in rot_slice

    # D1-PI-34: printable ASCII checked on $Caller before regex and no raw $Caller echoed in error
    ascii_caller_pos = text.index("Assert-PrintableAscii -Value $Caller -Label '-Caller'")
    regex_caller_pos = text.index(r"IsMatch($Caller, '\A[a-z0-9][a-z0-9._-]{0,63}\z')")
    assert ascii_caller_pos < regex_caller_pos
    assert "Invalid -Caller '$Caller'" not in text

    # install.ps1 deploys enroll-caller.ps1
    install_ps = (SCRIPTS_DIR / "windows" / "install.ps1").read_text(encoding="utf-8")
    assert "'enroll-caller.ps1'" in install_ps

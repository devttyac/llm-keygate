"""Tests for src/config.py strict schema validation and CLI helpers."""

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import config as cfg_mod  # noqa: E402


def _valid_config():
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


def test_example_configs_validate():
    for name in ("routes.anthropic.json", "routes.multi-provider.json", "routes.claude-code.json"):
        path = REPO_ROOT / "examples" / name
        cfg = cfg_mod.load_config(str(path))
        assert cfg["port"] == 4195
        assert len(cfg["routes"]) >= 1


@pytest.mark.parametrize(
    "route_id,expected",
    [
        ("anthropic", "anthropic.key"),
        ("openai-prod", "openai-prod.key"),
        ("team_1", "team_1.key"),
        ("openai/chat", "openai__chat.key"),
        ("a/b/c", "a__b__c.key"),
    ],
)
def test_route_key_filename_valid(route_id, expected):
    assert cfg_mod.route_key_filename(route_id) == expected


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "canary",
        "Anthropic",
        "/leading",
        "trailing/",
        "a__b",
        "a//b",
        "a_/b",
        "a/_b",
        "a..b",
        "a b",
        "-dash",
        "a" * 65,
    ],
)
def test_route_key_filename_rejects_invalid(bad_id):
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.route_key_filename(bad_id)


def test_rejects_empty_routes():
    data = _valid_config()
    data["routes"] = {}
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


def test_rejects_unknown_top_and_route_keys():
    data = _valid_config()
    data["unexpected"] = True
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)

    data2 = _valid_config()
    data2["routes"]["anthropic"]["extra"] = 1
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data2)


@pytest.mark.parametrize("bad_port", [0, 80, 1023, 65536, True, "4195"])
def test_rejects_bad_ports(bad_port):
    data = _valid_config()
    data["port"] = bad_port
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


@pytest.mark.parametrize(
    "bad_host",
    [
        "localhost",
        "sub.localhost",
        "127.0.0.1",
        "127.1",
        "0177.0.0.1",
        "::1",
        "169.254.169.254",
        "API.ANTHROPIC.COM",
        "api.anthropic.com:443",
        "user@api.anthropic.com",
        "api.anthropic.com/v1",
        "singlelabel",
        "",
    ],
)
def test_rejects_bad_upstream_host(bad_host):
    data = _valid_config()
    data["routes"]["anthropic"]["upstream_host"] = bad_host
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


@pytest.mark.parametrize(
    "bad_path",
    [
        "/health",
        "/v1/canary/status",
        "/v2/anthropic",
        "/v1/",
        "/v1/anthropic?x=1",
        "/v1/anthropic#frag",
        "/v1/../secret",
        "/v1/a//b",
        "/v1/a\nb",
    ],
)
def test_rejects_bad_route_path(bad_path):
    data = _valid_config()
    data["routes"]["anthropic"]["path"] = bad_path
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


@pytest.mark.parametrize(
    "bad_header",
    [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "cookie",
        "X-API-Key",
        "x-custom-secret",
    ],
)
def test_rejects_non_allowlisted_auth_header(bad_header):
    data = _valid_config()
    data["routes"]["anthropic"]["auth_header"] = bad_header
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


def test_rejects_bad_auth_prefix():
    data = _valid_config()
    data["routes"]["anthropic"]["auth_prefix"] = "Bearer \r\nInjected: 1"
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)

    data2 = _valid_config()
    data2["routes"]["anthropic"]["auth_prefix"] = "x" * 33
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data2)


def test_rejects_duplicate_paths():
    data = _valid_config()
    data["routes"]["other"] = dict(data["routes"]["anthropic"])
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


def test_resolve_port_precedence(tmp_path, monkeypatch):
    cfg_file = tmp_path / "routes.json"
    data = _valid_config()
    data["port"] = 4321
    cfg_file.write_text(json.dumps(data), encoding="utf-8")

    monkeypatch.delenv("LLM_KEYGATE_PORT", raising=False)
    assert cfg_mod.resolve_port(str(cfg_file)) == 4321
    assert cfg_mod.resolve_port(str(tmp_path / "missing.json")) == 4195

    monkeypatch.setenv("LLM_KEYGATE_PORT", "4444")
    assert cfg_mod.resolve_port(str(cfg_file)) == 4444
    assert cfg_mod.resolve_port(str(cfg_file), cli_port=4555) == 4555


def test_cli_modes():
    cfg_path = str(REPO_ROOT / "examples" / "routes.multi-provider.json")
    py = sys.executable if sys.platform == "win32" else "/usr/bin/python3"
    script = str(SRC_DIR / "config.py")

    r1 = subprocess.run([py, "-I", script, "--validate", cfg_path], capture_output=True, text=True)
    assert r1.returncode == 0
    assert "OK port=4195" in r1.stdout

    r2 = subprocess.run([py, "-I", script, "--port", cfg_path], capture_output=True, text=True)
    assert r2.returncode == 0
    assert r2.stdout.strip() == "4195"

    r3 = subprocess.run([py, "-I", script, "--list-routes", cfg_path], capture_output=True, text=True)
    assert r3.returncode == 0
    assert set(r3.stdout.strip().splitlines()) == {"anthropic", "gemini", "openai", "openrouter"}

    r4 = subprocess.run(
        [py, "-I", script, "--key-file", cfg_path, "anthropic"], capture_output=True, text=True
    )
    assert r4.returncode == 0
    assert r4.stdout.strip() == "anthropic.key"

    r5 = subprocess.run(
        [py, "-I", script, "--key-file", cfg_path, "nonexistent"], capture_output=True, text=True
    )
    assert r5.returncode == 2

    # v1.1 CLI modes on shared-key_id claude-code config
    cc_path = str(REPO_ROOT / "examples" / "routes.claude-code.json")
    r6 = subprocess.run([py, "-I", script, "--list-keys", cc_path], capture_output=True, text=True)
    assert r6.returncode == 0
    assert r6.stdout.strip().splitlines() == ["anthropic"]

    r7 = subprocess.run([py, "-I", script, "--key-file", cc_path, "anthropic"], capture_output=True, text=True)
    assert r7.returncode == 0
    assert r7.stdout.strip() == "anthropic.key"

    r8 = subprocess.run(
        [py, "-I", script, "--key-file", cc_path, "anthropic-count-tokens"], capture_output=True, text=True
    )
    assert r8.returncode == 0
    assert r8.stdout.strip() == "anthropic.key"

    r9 = subprocess.run([py, "-I", script, "--routes-for-key", cc_path, "anthropic"], capture_output=True, text=True)
    assert r9.returncode == 0
    assert r9.stdout.strip().splitlines() == ["anthropic-count-tokens", "anthropic-messages"]


@pytest.mark.parametrize("bad_stream", ["true", 1, 0, None, []])
def test_v11_rejects_non_bool_stream(bad_stream):
    data = _valid_config()
    data["routes"]["anthropic"]["stream"] = bad_stream
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


@pytest.mark.parametrize(
    "bad_qp",
    [
        "beta=true",
        {"bad name": ["true"]},
        {"beta": []},
        {"beta": ["a&b"]},
        {"beta": ["a=b"]},
        {"beta": ["a?b"]},
        {"beta": ["a#b"]},
        {"beta": ["a%20b"]},
        {"beta": ["x" * 65]},
        {f"p{i}": ["1"] for i in range(17)},
    ],
)
def test_v11_rejects_bad_allowed_query_params(bad_qp):
    data = _valid_config()
    data["routes"]["anthropic"]["allowed_query_params"] = bad_qp
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)


def test_v11_shared_key_id_and_ambiguity_rejection():
    data = _valid_config()
    data["routes"]["anthropic"]["key_id"] = "shared-anth"
    data["routes"]["anthropic-tokens"] = dict(data["routes"]["anthropic"])
    data["routes"]["anthropic-tokens"]["path"] = "/v1/messages/count_tokens"
    cfg = cfg_mod.validate_config(data)
    assert cfg["routes"]["anthropic"]["key_file"] == "shared-anth.key"
    assert cfg["routes"]["anthropic-tokens"]["key_file"] == "shared-anth.key"

    # Cross-route ambiguity: route 'alpha' has key_id 'beta', while route 'beta' has key_id 'gamma'
    ambig = _valid_config()
    ambig["routes"] = {
        "alpha": {
            "path": "/v1/alpha",
            "upstream_host": "api.anthropic.com",
            "upstream_path": "/v1/messages",
            "auth_header": "x-api-key",
            "auth_prefix": "",
            "key_id": "beta",
        },
        "beta": {
            "path": "/v1/beta",
            "upstream_host": "api.openai.com",
            "upstream_path": "/v1/chat/completions",
            "auth_header": "authorization",
            "auth_prefix": "Bearer ",
            "key_id": "gamma",
        },
    }
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(ambig)


def test_windows_default_paths_use_program_data(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("ProgramData", r"D:\ProgData")
    reloaded = importlib.reload(cfg_mod)
    try:
        assert reloaded.DEFAULT_CONFIG_PATH == os.path.join(r"D:\ProgData", "llm-keygate", "routes.json")
        assert reloaded.DEFAULT_KEY_DIR == os.path.join(r"D:\ProgData", "llm-keygate", "keys")
    finally:
        monkeypatch.undo()
        importlib.reload(cfg_mod)


def test_max_req_bytes_default_and_valid_custom():
    cfg = cfg_mod.validate_config(_valid_config())
    assert cfg["routes"]["anthropic"]["max_req_bytes"] == 10 * 1024 * 1024

    for valid_val in (1, 1024, 26 * 1024 * 1024):
        data = _valid_config()
        data["routes"]["anthropic"]["max_req_bytes"] = valid_val
        cfg_custom = cfg_mod.validate_config(data)
        assert cfg_custom["routes"]["anthropic"]["max_req_bytes"] == valid_val


@pytest.mark.parametrize(
    "bad_max_bytes",
    [True, False, 0, -1, 10.5, 26 * 1024 * 1024 + 1, "1024", None, [], {}],
)
def test_max_req_bytes_rejects_invalid(bad_max_bytes):
    data = _valid_config()
    data["routes"]["anthropic"]["max_req_bytes"] = bad_max_bytes
    with pytest.raises(cfg_mod.ConfigError):
        cfg_mod.validate_config(data)

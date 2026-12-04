"""Tests for src/config.py strict schema validation and CLI helpers."""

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
    for name in ("routes.anthropic.json", "routes.multi-provider.json"):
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
    py = "/usr/bin/python3"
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

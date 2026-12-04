"""End-to-end tests for src/doctor.py against a live subprocess server."""

import json
import os
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def live_daemon(tmp_path):
    port = _free_port()
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    canary = key_dir / "canary.key"
    canary.write_text("doctor-test-canary-key-0123456789abcdef\n", encoding="utf-8")

    cfg_path = tmp_path / "routes.json"
    cfg_path.write_text(
        json.dumps(
            {
                "port": port,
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
        ),
        encoding="utf-8",
    )

    env = dict(os.environ)
    env["LLM_KEYGATE_CONFIG"] = str(cfg_path)
    env["LLM_KEYGATE_KEY_DIR"] = str(key_dir)

    proc = subprocess.Popen(
        ["/usr/bin/python3", "-I", "-B", str(SRC_DIR / "server.py")],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    deadline = time.time() + 5.0
    ready = False
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                ready = True
                break
        except OSError:
            time.sleep(0.1)
    assert ready, f"server failed to start: {proc.stderr.read() if proc.poll() is not None else ''}"

    yield port, cfg_path, canary
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()


def _run_doctor(args, extra_env=None):
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["/usr/bin/python3", "-I", str(SRC_DIR / "doctor.py"), *args],
        env=env,
        capture_output=True,
        text=True,
    )


def test_doctor_trusted_health_and_foreign_route(live_daemon):
    port, cfg_path, _ = live_daemon

    # Even with broken ambient proxy env vars or spoofed LLM_KEYGATE_* env vars, doctor.py must ignore them
    poison_env = {
        "HTTP_PROXY": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "ALL_PROXY": "http://127.0.0.1:1",
        "LLM_KEYGATE_URL": "http://127.0.0.1:1",
        "LLM_KEYGATE_CONFIG": "/nonexistent/spoofed.json",
        "LLM_KEYGATE_CANARY_PATH": "/etc/sudoers",
    }

    r_health = _run_doctor(["--trusted-health", "--config", str(cfg_path)], extra_env=poison_env)
    assert r_health.returncode == 0
    assert "PASS: present" in r_health.stdout

    r_foreign = _run_doctor(["--foreign-route", "--port", str(port)], extra_env=poison_env)
    assert r_foreign.returncode == 1
    assert "BLOCKED: refused" in r_foreign.stdout

    # Verify LLM_KEYGATE_CANARY_PATH does not override default canary path
    r_intruder_env = _run_doctor(
        ["--intruder", "--canary-path", str(cfg_path)],
        extra_env={"LLM_KEYGATE_CANARY_PATH": "/etc/sudoers"},
    )
    assert r_intruder_env.returncode == 0
    assert "NOT-BLOCKED: READ-ALLOWED" in r_intruder_env.stdout


def test_doctor_intruder_and_all(live_daemon, tmp_path):
    port, cfg_path, _ = live_daemon

    # Readable file -> NOT-BLOCKED (exit 0)
    readable = tmp_path / "readable.key"
    readable.write_text("readable", encoding="utf-8")
    r_read = _run_doctor(["--intruder", "--canary-path", str(readable)])
    assert r_read.returncode == 0
    assert "NOT-BLOCKED: READ-ALLOWED" in r_read.stdout

    # Missing file -> NOT-BLOCKED (exit 0)
    r_miss = _run_doctor(["--intruder", "--canary-path", str(tmp_path / "missing.key")])
    assert r_miss.returncode == 0
    assert "NOT-BLOCKED: not installed" in r_miss.stdout

    # Unreadable file (0000) -> BLOCKED (exit 1) when running as non-root
    if os.geteuid() != 0:
        locked = tmp_path / "locked.key"
        locked.write_text("secret", encoding="utf-8")
        os.chmod(locked, 0)
        try:
            r_locked = _run_doctor(["--intruder", "--canary-path", str(locked)])
            assert r_locked.returncode == 1
            assert "BLOCKED: READ-DENIED" in r_locked.stdout

            r_all = _run_doctor(
                ["--all", "--config", str(cfg_path), "--canary-path", str(locked)]
            )
            assert r_all.returncode == 0
            assert "RESULT: PASS" in r_all.stdout
            expected_label = "PASS: root:wheel" if sys.platform == "darwin" else "PASS: root:root"
            assert expected_label in r_all.stdout
        finally:
            os.chmod(locked, stat.S_IRUSR | stat.S_IWUSR)

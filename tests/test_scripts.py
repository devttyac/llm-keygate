"""Preflight, syntax, and Python 3.9 inline-compile tests for scripts/*.sh."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
SRC_DIR = REPO_ROOT / "src"

CLEAN_ENV = {}


def test_python_files_compile_with_system_python():
    files = [
        str(SRC_DIR / "config.py"),
        str(SRC_DIR / "server.py"),
        str(SRC_DIR / "doctor.py"),
        str(REPO_ROOT / "examples" / "client_example.py"),
    ]
    res = subprocess.run(["/usr/bin/python3", "-I", "-m", "py_compile", *files], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_shell_scripts_bash_syntax():
    scripts = [
        str(SCRIPTS_DIR / "install.sh"),
        str(SCRIPTS_DIR / "set-key.sh"),
        str(SCRIPTS_DIR / "uninstall.sh"),
    ]
    res = subprocess.run(["/bin/bash", "-n", *scripts], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize("script_name", ["install.sh", "set-key.sh"])
def test_inline_python_snippets_compile_on_system_python39(script_name):
    text = (SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
    blocks = re.findall(r'-I\s+-c\s+\'(.*?)\'', text, flags=re.DOTALL)
    assert blocks, f"expected inline python3 -I -c snippet in {script_name}"
    for idx, code in enumerate(blocks):
        res = subprocess.run(
            ["/usr/bin/python3", "-I", "-c", "import sys; compile(sys.stdin.read(), '<inline>', 'exec')"],
            input=code,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"{script_name} inline block {idx} failed compile: {res.stderr}"


@pytest.mark.parametrize("script_name", ["install.sh", "set-key.sh", "uninstall.sh"])
def test_scripts_reject_dirty_env(script_name):
    dirty_env = {"EVIL_INJECTED_VAR": "1"}
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(SCRIPTS_DIR / script_name)],
        env=dirty_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "environment variable" in res.stderr.lower()


@pytest.mark.parametrize("script_name", ["install.sh", "uninstall.sh"])
def test_scripts_reject_non_tty(script_name):
    target = SCRIPTS_DIR / script_name
    if script_name == "install.sh" and Path("/usr/local/libexec/llm-keygate/install.sh").exists():
        target = Path("/usr/local/libexec/llm-keygate/install.sh")
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(target)],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "terminal" in res.stderr.lower()


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS installer runtime test")
def test_install_preflight_only_succeeds():
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(SCRIPTS_DIR / "install.sh"), "--preflight-only"],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert "Python interpreter: /usr/bin/python3 (root:wheel)" in res.stdout
    for fname in ("config.py", "server.py", "doctor.py", "install.sh", "set-key.sh", "uninstall.sh"):
        assert re.search(rf"[0-9a-f]{{64}}\s+{re.escape(fname)}", res.stdout), f"missing hash for {fname}"


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS installer runtime test")
def test_install_rejects_symlink_and_invalid_config(tmp_path):
    target = tmp_path / "real.json"
    target.write_text(json.dumps({"port": 4195, "routes": {}}), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)

    r_sym = subprocess.run(
        [
            "/bin/bash",
            "--noprofile",
            "--norc",
            str(SCRIPTS_DIR / "install.sh"),
            "--preflight-only",
            "--config",
            str(link),
        ],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert r_sym.returncode != 0
    assert "symlink refused" in r_sym.stderr.lower()

    r_bad = subprocess.run(
        [
            "/bin/bash",
            "--noprofile",
            "--norc",
            str(SCRIPTS_DIR / "install.sh"),
            "--preflight-only",
            "--config",
            str(target),
        ],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert r_bad.returncode != 0
    assert "failed validation" in r_bad.stderr.lower()


def test_install_rejects_unknown_argument():
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(SCRIPTS_DIR / "install.sh"), "--bogus"],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "unknown argument" in res.stderr.lower()


def test_set_key_rejects_missing_route_arg():
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(SCRIPTS_DIR / "set-key.sh")],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "usage" in res.stderr.lower() or "terminal" in res.stderr.lower()

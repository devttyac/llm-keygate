"""Preflight, syntax, inline-compile, and systemd-unit hardening tests for scripts/linux/*.sh."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
LINUX_SCRIPTS_DIR = REPO_ROOT / "scripts" / "linux"
PYTHON_BIN = sys.executable if sys.platform == "win32" else "/usr/bin/python3"

CLEAN_ENV = {}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash syntax test runs on macOS/Linux")
def test_linux_scripts_bash_syntax():
    scripts = [
        str(LINUX_SCRIPTS_DIR / "install.sh"),
        str(LINUX_SCRIPTS_DIR / "set-key.sh"),
        str(LINUX_SCRIPTS_DIR / "uninstall.sh"),
    ]
    res = subprocess.run(["/bin/bash", "-n", *scripts], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize("script_name", ["install.sh", "set-key.sh"])
def test_linux_inline_python_snippets_compile(script_name):
    text = (LINUX_SCRIPTS_DIR / script_name).read_text(encoding="utf-8")
    blocks = re.findall(r"-I\s+-c\s+'(.*?)'", text, flags=re.DOTALL)
    assert blocks, f"expected inline python3 -I -c snippet in scripts/linux/{script_name}"
    for idx, code in enumerate(blocks):
        res = subprocess.run(
            [PYTHON_BIN, "-I", "-c", "import sys; compile(sys.stdin.read(), '<inline>', 'exec')"],
            input=code,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"scripts/linux/{script_name} inline block {idx} failed compile: {res.stderr}"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash env test runs on macOS/Linux")
@pytest.mark.parametrize("script_name", ["install.sh", "set-key.sh", "uninstall.sh"])
def test_linux_scripts_reject_dirty_env(script_name):
    dirty_env = {"EVIL_INJECTED_VAR": "1"}
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(LINUX_SCRIPTS_DIR / script_name)],
        env=dirty_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "environment variable" in res.stderr.lower()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash tty test runs on macOS/Linux")
@pytest.mark.parametrize("script_name", ["install.sh", "uninstall.sh"])
def test_linux_scripts_reject_non_tty(script_name):
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(LINUX_SCRIPTS_DIR / script_name)],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "terminal" in res.stderr.lower() or "installed copy exists" in res.stderr.lower()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash arg test runs on macOS/Linux")
def test_linux_install_rejects_unknown_argument():
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(LINUX_SCRIPTS_DIR / "install.sh"), "--bogus"],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "unknown argument" in res.stderr.lower()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash arg test runs on macOS/Linux")
def test_linux_set_key_rejects_missing_arg():
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(LINUX_SCRIPTS_DIR / "set-key.sh")],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "usage" in res.stderr.lower()


def test_systemd_unit_hardening_directives_present():
    text = (LINUX_SCRIPTS_DIR / "install.sh").read_text(encoding="utf-8")
    m = re.search(r'tee "\$STAGING/\$UNIT_NAME".*?<<EOF.*?\n(.*?)\nEOF', text, flags=re.DOTALL)
    assert m, "missing systemd unit heredoc in scripts/linux/install.sh"
    unit = m.group(1)

    required_lines = [
        "User=$USER_NAME",
        "Group=$USER_NAME",
        "ExecStart=$PYTHON_BIN -I -B $DIR/server.py",
        "Restart=on-failure",
        "UMask=0077",
        "StandardOutput=journal",
        "StandardError=journal",
        "SyslogIdentifier=llm-keygate",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "RestrictNamespaces=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "ReadOnlyPaths=$ETC_DIR $DIR",
    ]
    for req in required_lines:
        assert req in unit, f"missing required systemd directive: {req}"


@pytest.mark.skipif(sys.platform != "linux", reason="Linux installer runtime test")
def test_linux_install_preflight_only_succeeds():
    res = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", str(LINUX_SCRIPTS_DIR / "install.sh"), "--preflight-only"],
        env=CLEAN_ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert "Python interpreter: /usr/bin/python3 (root:root)" in res.stdout
    for fname in ("config.py", "server.py", "doctor.py", "install.sh", "set-key.sh", "uninstall.sh"):
        assert re.search(rf"[0-9a-f]{{64}}\s+{re.escape(fname)}", res.stdout), f"missing hash for {fname}"


@pytest.mark.skipif(sys.platform != "linux", reason="Linux installer runtime test")
def test_linux_install_rejects_symlink_and_invalid_config(tmp_path):
    target = tmp_path / "real.json"
    target.write_text(json.dumps({"port": 4195, "routes": {}}), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)

    r_sym = subprocess.run(
        [
            "/bin/bash",
            "--noprofile",
            "--norc",
            str(LINUX_SCRIPTS_DIR / "install.sh"),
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
            str(LINUX_SCRIPTS_DIR / "install.sh"),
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

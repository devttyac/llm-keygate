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
WINDOWS_SCRIPTS_DIR = SCRIPTS_DIR / "windows"
SRC_DIR = REPO_ROOT / "src"
PYTHON_BIN = sys.executable if sys.platform == "win32" else "/usr/bin/python3"

CLEAN_ENV = {}


def test_python_files_compile_with_system_python():
    files = [
        str(SRC_DIR / "config.py"),
        str(SRC_DIR / "server.py"),
        str(SRC_DIR / "doctor.py"),
        str(SRC_DIR / "win_service.py"),
        str(REPO_ROOT / "examples" / "client_example.py"),
    ]
    res = subprocess.run([PYTHON_BIN, "-I", "-m", "py_compile", *files], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash syntax test runs on macOS/Linux")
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
            [PYTHON_BIN, "-I", "-c", "import sys; compile(sys.stdin.read(), '<inline>', 'exec')"],
            input=code,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"{script_name} inline block {idx} failed compile: {res.stderr}"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash env test runs on macOS/Linux")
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


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash tty test runs on macOS/Linux")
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


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash arg test runs on macOS/Linux")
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


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bash arg test runs on macOS/Linux")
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


def test_windows_powershell_scripts_security_contracts():
    for name in ("install.ps1", "set-key.ps1", "uninstall.ps1"):
        script_path = WINDOWS_SCRIPTS_DIR / name
        assert script_path.is_file(), f"missing {script_path}"
        text = script_path.read_text(encoding="utf-8")
        assert "#Requires -RunAsAdministrator" in text
        assert "Set-StrictMode -Version Latest" in text
        assert "$ErrorActionPreference = 'Stop'" in text
        assert "GetFolderPath" in text
        assert "SpecialFolder]::System" in text
        assert "$ScExe" in text
        assert "Invoke-Expression" not in text
        assert "Write-Host" not in text
        assert "$psi.FileName = 'sc.exe'" not in text
        assert "& sc.exe" not in text
        assert "& icacls.exe" not in text

    trusted_installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    install_text = (WINDOWS_SCRIPTS_DIR / "install.ps1").read_text(encoding="utf-8")
    for token in (
        "$IcaclsExe",
        "/inheritance:r",
        "/setowner",
        "*S-1-5-32-544",
        "*S-1-5-18",
        "S-1-5-18",
        "S-1-5-32-544",
        trusted_installer,
        "$TrustedWriteSids -notcontains $sid",
        "PropagationFlags]::InheritOnly",
        "NT SERVICE\\",
        "Assert-DestinationSafe",
        "Assert-SafePythonInterpreter",
        "Assert-NoReparsePoint",
        "Get-PathChain",
        "Assert-NoUntrustedWriteAce",
        "Write-Utf8NoBomFile",
        "LOCALAPPDATA",
        "binPath=",
        "-I -B",
        "Get-FileHash",
        "SHA256",
        "-PreflightOnly",
        "config.py",
        "--validate",
        "--port",
        "doctor.py",
        "--all",
        "win_service.py",
        "routes.json",
        "routes.anthropic.json",
        "canary.key",
    ):
        assert token in install_text, f"missing {token!r} in install.ps1"
    assert "$UntrustedWriteSids" not in install_text
    assert "windowsapps" in install_text.lower()
    assert "Set-Utf8NoBomFile" not in install_text

    set_key_text = (WINDOWS_SCRIPTS_DIR / "set-key.ps1").read_text(encoding="utf-8")
    for token in (
        "$IcaclsExe",
        "$ScExe qc",
        "[System.IO.File]::Replace($tmpPath, $finalPath, [NullString]::Value)",
        "[System.IO.File]::Move(",
        "Assert-SafePythonInterpreter",
        "Assert-NoReparsePoint",
        "Get-PathChain",
        "Assert-NoUntrustedWriteAce",
        "Assert-NoUntrustedWriteAce -Path $KeysDir",
        "S-1-5-18",
        "S-1-5-32-544",
        trusted_installer,
        "$TrustedWriteSids -notcontains $sid",
        "PropagationFlags]::InheritOnly",
        "--key-file",
        "--routes-for-key",
        "-AsSecureString",
        "ZeroFreeBSTR",
        "$secureInput.Dispose()",
        "/inheritance:r",
        "*S-1-5-18",
        "*S-1-5-32-544",
        "$MinKeyLen = 16",
        "Get-HealthJsonNoProxy",
    ):
        assert token in set_key_text, f"missing {token!r} in set-key.ps1"
    assert "$UntrustedWriteSids" not in set_key_text
    assert not re.search(r"\[System\.IO\.File\]::Replace\([^)]*\$null\s*\)", set_key_text)
    keys_owner_pos = set_key_text.index("Assert-TrustedOwnerSid -Path $KeysDir")
    keys_ace_pos = set_key_text.index("Assert-NoUntrustedWriteAce -Path $KeysDir")
    write_tmp_pos = set_key_text.index("[System.IO.File]::WriteAllText($tmpPath")
    assert keys_owner_pos < keys_ace_pos < write_tmp_pos
    replace_block = re.search(
        r"if \(Test-Path -LiteralPath \$finalPath\) \{(.*?)\n\s*\}\n\s*else \{",
        set_key_text,
        flags=re.DOTALL,
    )
    assert replace_block, "missing finalPath Replace block in set-key.ps1"
    rb_text = replace_block.group(1)
    replace_pos = rb_text.index("[System.IO.File]::Replace($tmpPath, $finalPath, [NullString]::Value)")
    assert rb_text.index("Invoke-IcaclsChecked") < replace_pos
    assert rb_text.rindex("Invoke-IcaclsChecked") > replace_pos
    assert "Get-Command -Name 'python.exe'" not in set_key_text

    uninstall_text = (WINDOWS_SCRIPTS_DIR / "uninstall.ps1").read_text(encoding="utf-8")
    for token in (
        "$ScExe delete",
        "Assert-NoReparsePoint",
        "Assert-TrustedOwnerSid",
        "Assert-NoDescendantReparsePoint",
        "Get-ChildItem -LiteralPath $Path -Recurse -Force -Attributes ReparsePoint",
        "S-1-5-18",
        "S-1-5-32-544",
        trusted_installer,
        "RemoveData",
    ):
        assert token in uninstall_text, f"missing {token!r} in uninstall.ps1"
    for target_var in ("$InstallDir", "$DataDir"):
        rm_match = re.search(
            rf"(Assert-NoReparsePoint -Path \{target_var}.*?Remove-Item -LiteralPath \{target_var} -Recurse -Force)",
            uninstall_text,
            flags=re.DOTALL,
        )
        assert rm_match, f"missing guarded Remove-Item block for {target_var} in uninstall.ps1"
        block = rm_match.group(1)
        assert f"Assert-TrustedOwnerSid -Path {target_var}" in block
        assert f"Assert-NoDescendantReparsePoint -Path {target_var}" in block

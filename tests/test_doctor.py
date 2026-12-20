"""End-to-end and unit tests for src/doctor.py."""

import ctypes
import json
import os
import socket
import stat
import subprocess
import sys
import time
import types
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import doctor as doctor_mod  # noqa: E402

PYTHON_BIN = sys.executable if sys.platform == "win32" else "/usr/bin/python3"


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
        [PYTHON_BIN, "-I", "-B", str(SRC_DIR / "server.py")],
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
        [PYTHON_BIN, "-I", str(SRC_DIR / "doctor.py"), *args],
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

    # Unreadable file (0000) -> BLOCKED (exit 1) when running as non-root on POSIX
    if sys.platform != "win32" and os.geteuid() != 0:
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


def test_doctor_python_chain_cli_and_tamper(live_daemon):
    port, _, _ = live_daemon
    if sys.platform == "win32":
        # In CI where the llm-keygate Windows Service is not registered, --python-chain must fail closed.
        r_unreg = _run_doctor(["--python-chain", "--port", str(port)])
        assert r_unreg.returncode == 1
        assert "FAIL:" in r_unreg.stdout
        return

    r_ok = _run_doctor(["--python-chain", "--port", str(port)])
    assert r_ok.returncode == 0, r_ok.stdout
    expected_label = "PASS: root:wheel" if sys.platform == "darwin" else "PASS: root:root"
    assert expected_label in r_ok.stdout

    fake_nonroot = types.SimpleNamespace(st_uid=501, st_gid=20, st_mode=stat.S_IFREG | 0o755)
    with mock.patch("os.lstat", return_value=fake_nonroot):
        assert not doctor_mod.check_python_root_chain("/usr/bin/python3")
        assert doctor_mod.check_python_chain("/usr/bin/python3") == 1

    fake_writable = types.SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o775)
    with mock.patch("os.lstat", return_value=fake_writable):
        assert not doctor_mod.check_python_root_chain("/usr/bin/python3")

    fake_link = types.SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFLNK | 0o777)
    with mock.patch("os.lstat", return_value=fake_link), mock.patch("os.readlink", return_value="/usr/bin/python3"):
        assert not doctor_mod.check_python_root_chain("/usr/bin/python3")


def test_windows_python_chain_mocked_sid_dacl_reparse_and_localfree(tmp_path):
    # 1. Service binPath parser
    sc_out = (
        "[SC] QueryServiceConfig SUCCESS\n"
        '        BINARY_PATH_NAME   : "C:\\Program Files\\Python312\\python.exe" -I -B '
        '"C:\\Program Files\\llm-keygate\\win_service.py"\n'
    )
    assert doctor_mod._parse_service_binpath_exe(sc_out) == r"C:\Program Files\Python312\python.exe"
    assert doctor_mod._parse_service_binpath_exe("no match") is None

    # 2. %LOCALAPPDATA% and WindowsApps rejection (case-insensitive)
    fake_lad = os.path.join("C:" + os.sep, "LocalApp", "Programs")
    with mock.patch.dict(os.environ, {"LOCALAPPDATA": fake_lad}):
        assert doctor_mod._is_rejected_windows_python_path(
            os.path.join(fake_lad, "Python", "python.exe").lower()
        )
        assert doctor_mod._is_rejected_windows_python_path(
            r"C:\Program Files\WindowsApps\PythonSoftwareFoundation\python.exe"
        )
        assert not doctor_mod._is_rejected_windows_python_path(r"C:\Program Files\Python312\python.exe")

    def _run_security_mock(owner_sid, aces, *, reparse_at=None, owner_by_path=None):
        allocated_sd_bufs = []
        freed_ptrs = []
        sid_map = {}
        str_bufs = []
        ace_bufs = []

        acl_obj = doctor_mod._ACL(AclRevision=2, Sbz1=0, AclSize=64, AceCount=len(aces), Sbz2=0)
        acl_addr = ctypes.addressof(acl_obj)

        for ace_type, ace_flags, mask, sid_str in aces:
            ace = doctor_mod._ACCESS_ALLOWED_ACE(
                Header=doctor_mod._ACE_HEADER(AceType=ace_type, AceFlags=ace_flags, AceSize=12),
                Mask=mask,
                SidStart=0,
            )
            sid_addr = ctypes.addressof(ace) + doctor_mod._ACCESS_ALLOWED_ACE.SidStart.offset
            sid_map[sid_addr] = sid_str
            ace_bufs.append(ace)

        class _FakeAdvapi:
            def GetNamedSecurityInfoW(
                self, path, _obj_type, _sec_info, ppsid_owner, _ppsid_group, ppdacl, _ppsacl, ppsd
            ):
                sd_buf = ctypes.create_string_buffer(16)
                allocated_sd_bufs.append(sd_buf)
                if ppsid_owner is not None:
                    eff_owner = owner_by_path.get(path, owner_sid) if owner_by_path else owner_sid
                    obuf = ctypes.create_string_buffer(8)
                    allocated_sd_bufs.append(obuf)
                    oaddr = ctypes.addressof(obuf)
                    sid_map[oaddr] = eff_owner
                    ctypes.cast(ppsid_owner, ctypes.POINTER(ctypes.c_void_p)).contents.value = oaddr
                ctypes.cast(ppdacl, ctypes.POINTER(ctypes.c_void_p)).contents.value = acl_addr
                ctypes.cast(ppsd, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(sd_buf)
                return 0

            def GetAce(self, _dacl, idx, ppace):
                ctypes.cast(ppace, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(ace_bufs[idx])
                return 1

            def ConvertSidToStringSidW(self, sid_ptr, ppstr):
                addr = sid_ptr.value if hasattr(sid_ptr, "value") else int(sid_ptr)
                buf = ctypes.create_unicode_buffer(sid_map[addr])
                str_bufs.append(buf)
                ctypes.cast(ppstr, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(buf)
                return 1

        class _FakeKernel:
            def LocalFree(self, ptr):
                freed_ptrs.append(ptr.value if hasattr(ptr, "value") else int(ptr))
                return 0

        def _fake_lstat(p):
            attrs = 0x400 if (reparse_at and p == reparse_at) else 0
            return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_file_attributes=attrs)

        target_path = str(tmp_path / "ProgramFiles" / "Python312" / "python.exe")
        with mock.patch("os.lstat", side_effect=_fake_lstat), mock.patch.dict(
            os.environ, {"LOCALAPPDATA": str(tmp_path / "NoMatch")}
        ):
            ok = doctor_mod.check_python_windows_chain(
                target_path,
                advapi32=_FakeAdvapi(),
                kernel32=_FakeKernel(),
                resolve_service=False,
            )
        expected_sd_ptrs = [ctypes.addressof(b) for b in allocated_sd_bufs if len(b) == 16]
        expected_str_ptrs = [ctypes.addressof(b) for b in str_bufs]
        for ptr in expected_sd_ptrs + expected_str_ptrs:
            assert ptr in freed_ptrs
        return ok, freed_ptrs

    trusted_installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    ok_pass, freed_pass = _run_security_mock(
        "S-1-5-32-544",
        [
            (0x01, 0, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-32-545"),  # ACCESS_DENIED_ACE ignored
            (0x00, 0, 0x001200A9, "S-1-5-32-545"),                     # Read+Execute only
            (0x00, 0, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-18"),      # SYSTEM write allowed
            (0x00, 0, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-32-544"),  # Administrators write allowed
            (0x00, 0, doctor_mod._WRITE_ACCESS_MASK, trusted_installer),  # TrustedInstaller write allowed
            (0x00, 0x08, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-21-123456-789-1001"),  # INHERIT_ONLY_ACE skipped
        ],
    )
    assert ok_pass is True
    assert freed_pass

    for bad_sid in ("S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-4", "S-1-5-21-123456-789-1001"):
        ok_bad, _ = _run_security_mock("S-1-5-18", [(0x00, 0, 0x00000002, bad_sid)])
        assert ok_bad is False
        ok_dc, _ = _run_security_mock("S-1-5-18", [(0x00, 0, 0x00000040, bad_sid)])
        assert ok_dc is False

    # ACCESS_ALLOWED_OBJECT_ACE_TYPE (0x05) must fail closed even for trusted SID or INHERIT_ONLY_ACE
    assert _run_security_mock("S-1-5-18", [(0x05, 0, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-18")])[0] is False
    assert _run_security_mock("S-1-5-18", [(0x05, 0x08, doctor_mod._WRITE_ACCESS_MASK, "S-1-5-18")])[0] is False

    assert _run_security_mock("S-1-5-32-545", [])[0] is False

    parent_dir = str(tmp_path / "ProgramFiles" / "Python312")
    assert _run_security_mock("S-1-5-32-544", [], owner_by_path={parent_dir: "S-1-5-32-545"})[0] is False

    target_path = str(tmp_path / "ProgramFiles" / "Python312" / "python.exe")
    assert _run_security_mock("S-1-5-32-544", [], reparse_at=target_path)[0] is False

    with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
        doctor_mod, "_resolve_windows_python_bin", return_value=None
    ):
        assert doctor_mod.check_python_root_chain() is False
        assert doctor_mod.check_python_chain() == 1


def test_windows_system_exe():
    def _make_windll(calls):
        idx = {"n": 0}

        class _FakeGetSysDir:
            argtypes = None
            restype = None

            def __call__(self, buf, size):
                text, ret = calls[idx["n"]]
                idx["n"] += 1
                if text is not None:
                    buf.value = text
                return ret

        fake_kernel32 = types.SimpleNamespace(GetSystemDirectoryW=_FakeGetSysDir())
        return mock.Mock(return_value=fake_kernel32)

    sys_dir = r"C:\Windows\System32"
    expected = os.path.join(sys_dir, "sc.exe")

    # Normal return
    windll_ok = _make_windll([(sys_dir, len(sys_dir))])
    with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
        doctor_mod.ctypes, "WinDLL", windll_ok, create=True
    ), mock.patch("os.path.isfile", return_value=True):
        assert doctor_mod._windows_system_exe("sc.exe") == expected
        windll_ok.assert_called_once_with("kernel32", use_last_error=True)

    # length >= len(buf) retry succeeds
    long_dir = "C:\\" + ("WindowsDir\\" * 26) + "System32"
    windll_retry = _make_windll([(None, len(long_dir) + 1), (long_dir, len(long_dir))])
    with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
        doctor_mod.ctypes, "WinDLL", windll_retry, create=True
    ), mock.patch("os.path.isfile", return_value=True):
        assert doctor_mod._windows_system_exe("sc.exe") == os.path.join(long_dir, "sc.exe")

    # length == 0 fails closed
    windll_zero = _make_windll([(None, 0)])
    with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
        doctor_mod.ctypes, "WinDLL", windll_zero, create=True
    ), mock.patch("os.path.isfile", return_value=True):
        assert doctor_mod._windows_system_exe("sc.exe") is None

    # Missing file fails closed
    windll_missing = _make_windll([(sys_dir, len(sys_dir))])
    with mock.patch.object(sys, "platform", "win32"), mock.patch.object(
        doctor_mod.ctypes, "WinDLL", windll_missing, create=True
    ), mock.patch("os.path.isfile", return_value=False):
        assert doctor_mod._windows_system_exe("sc.exe") is None


def test_resolve_windows_python_bin_uses_absolute_system32_sc_exe():
    abs_sc = r"C:\Windows\System32\sc.exe"
    sc_out = (
        "[SC] QueryServiceConfig SUCCESS\n"
        '        BINARY_PATH_NAME   : "C:\\Program Files\\Python312\\python.exe" -I -B '
        '"C:\\Program Files\\llm-keygate\\win_service.py"\n'
    )
    fake_res = types.SimpleNamespace(returncode=0, stdout=sc_out)
    with mock.patch.object(doctor_mod, "_windows_system_exe", return_value=abs_sc) as mock_sys_exe, mock.patch.object(
        doctor_mod.subprocess, "run", return_value=fake_res
    ) as mock_run:
        result = doctor_mod._resolve_windows_python_bin()
        assert result == r"C:\Program Files\Python312\python.exe"
        mock_sys_exe.assert_called_once_with("sc.exe")
        mock_run.assert_called_once()
        assert mock_run.call_args.args[0] == [abs_sc, "qc", doctor_mod.SERVICE_NAME]
        assert mock_run.call_args.kwargs.get("errors") == "replace"

    with mock.patch.object(doctor_mod, "_windows_system_exe", return_value=None) as mock_sys_exe, mock.patch.object(
        doctor_mod.subprocess, "run"
    ) as mock_run:
        assert doctor_mod._resolve_windows_python_bin() is None
        mock_sys_exe.assert_called_once_with("sc.exe")
        mock_run.assert_not_called()

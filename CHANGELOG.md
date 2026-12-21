# Changelog

All notable changes to `llm-keygate` are documented in this file.

## [1.4.1] - 2026-12-21

### Added
- **Optional per-route `max_req_bytes` (`src/config.py`, `src/server.py`):** Allows routes (such as audio or multipart upload endpoints) to override the default 10 MB request body cap (`DEFAULT_MAX_REQ_BYTES`) with a strict integer in `1..26 * 1024 * 1024` bytes (`MAX_ALLOWED_REQ_BYTES`, 26 MB). Routes omitting `max_req_bytes` continue to enforce 10 MB.

### Tests
- Added config validation tests in `tests/test_config.py` and per-route `413`/forwarding tests in `tests/test_server.py`.

## [1.4.0] - 2026-12-21

### Added
- **Opt-in per-caller Bearer token authentication (`src/config.py`, `src/server.py`):** Added optional `"caller_token_file"` route config key (accepts a safe `<name>.token` filename inside `CALLER_DIR` or a clean absolute `.token` path with no `..` or control chars) and `DEFAULT_CALLER_DIR` / `LLM_KEYGATE_CALLER_DIR`. When configured on a route, `server.py` loads the token safely (`O_NOFOLLOW | O_NONBLOCK`, regular file, reparse-point check, minimum 32 printable ASCII chars), fails closed with `503` (`caller_auth_unavailable`) if missing/unreadable/invalid, requires an exact single `Authorization: Bearer <token>` header (`401` with `WWW-Authenticate: Bearer` if missing/malformed), compares with `hmac.compare_digest` (`403` on mismatch), logs rejection statuses without token material, and never forwards the caller's `Authorization` header upstream. Routes omitting `caller_token_file` remain 100% backwards-compatible.
- **Caller enrollment helpers (`scripts/enroll-caller.sh`, `scripts/windows/enroll-caller.ps1`):** Elevated companion scripts for macOS/Linux and Windows to generate or rotate (`--rotate` / `-Rotate`) 256-bit CSPRNG caller tokens into a traverse-only directory (`0711` + `0440 _keygate:<group>` on POSIX; locked NTFS ACLs granting `(X)` on the directory and `:R` on `<name>.token` to `NT SERVICE\llm-keygate` and the enrolled caller SID on Windows), refusing symlinks/reparse points and broad/privileged groups or SIDs, and never printing token values. `scripts/windows/install.ps1` deploys `enroll-caller.ps1` alongside the existing lifecycle scripts.
- **Example config (`examples/routes.caller-auth.json`):** Demonstrates a route protected with `caller_token_file`.
- **Two-layer defense documentation (`SECURITY.md`):** Updated `L1` and `L7`, added *Two Defense Layers: Loopback Binding vs. Same-Host Caller Isolation* with diagram reference and primary-source security whitepapers/standards (`Confused Deputy`, `CWE-441`, `CWE-306`, `CaMeL`, OWASP Agentic `ASI03`).

### Tests
- Added `tests/test_caller_auth.py` covering `caller_token_file` config validation, `401`/`403`/`503`/`200` dispatch behavior, fail-closed token file hardening (missing, short, symlink, control chars, reparse point, `st_dev`/`st_ino` swap), `enroll-caller.sh` CLI and inline-helper security checks, `scripts/windows/enroll-caller.ps1` security contract checks, backwards compatibility, and ensuring caller `Authorization` headers are never forwarded upstream.

## [1.3.1] - 2026-12-20

### Fixed
- **Windows key rotation (`scripts/windows/set-key.ps1`):** Replaced the `$null` backup-file argument in `[System.IO.File]::Replace($tmpPath, $finalPath, [NullString]::Value)` so PowerShell no longer coerces `$null` to `""` and throws `ArgumentException` when rotating an existing key.
- **Key read flags (`src/server.py`):** Added `getattr(os, "O_BINARY", 0)` to `os.open()` flags in `read_key()`.
- **Windows subprocess decoding & WinDLL isolation (`src/doctor.py`):** Switched `_windows_system_exe()` to `ctypes.WinDLL("kernel32", use_last_error=True)` (under the `sys.platform == "win32"` guard) instead of mutating `ctypes.windll.kernel32`, and added `errors="replace"` to `subprocess.run()` in `_resolve_windows_python_bin()`.

### Security
- **Pre/post ACL lock and directory check on key rotation (`scripts/windows/set-key.ps1`):** Call `Assert-NoUntrustedWriteAce -Path $KeysDir` before staging the temp key file, and lock an existing `$finalPath` with `Invoke-IcaclsChecked` (`*S-1-5-18:F`, `*S-1-5-32-544:F`, `NT SERVICE\llm-keygate:R`) both before and after `[System.IO.File]::Replace(...)`.
- **Trusted-SID write-ACE allowlist (`src/doctor.py`, `scripts/windows/install.ps1`, `scripts/windows/set-key.ps1`):** Replaced the 4-SID denylist with an explicit trusted-SID allowlist (`S-1-5-18`, `S-1-5-32-544`, `S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`), skipping inherit-only ACEs (`INHERIT_ONLY_ACE` / `PropagationFlags::InheritOnly`), and fail closed in `src/doctor.py` on `ACCESS_ALLOWED_OBJECT_ACE_TYPE` (`0x05`).
- **Hardened Windows uninstall (`scripts/windows/uninstall.ps1`):** Added `Assert-TrustedOwnerSid` and recursive descendant reparse-point checks (`Get-ChildItem -LiteralPath ... -Recurse -Force -Attributes ReparsePoint`) on `$InstallDir` and `$DataDir` before `Remove-Item -LiteralPath ... -Recurse -Force`.

### Tests
- Added unit tests in `tests/test_doctor.py` for `_windows_system_exe()` (normal return, buffer resize retry, zero-length failure, missing file), trusted-SID write-ACE allowlisting, `INHERIT_ONLY_ACE` skip, and `0x05` object ACE fail-closed behavior; tightened Windows script security contract assertions in `tests/test_scripts.py`.

## [1.3.0] - 2026-12-20

### Added
- **Native Windows Service shim (`src/win_service.py`):** Pure-stdlib `ctypes` Service Control Manager wrapper for `llm-keygate` running under `NT SERVICE\llm-keygate` with zero third-party dependencies, monotonic `SERVICE_STOP_PENDING` checkpoints, console-less `sys.stdout is None` safety, and `--check-types` self-check seam.
- **Windows PowerShell lifecycle scripts (`scripts/windows/install.ps1`, `scripts/windows/set-key.ps1`, `scripts/windows/uninstall.ps1`):** `#Requires -RunAsAdministrator` scripts with locale-independent SID `icacls /inheritance:r` ACLs (`*S-1-5-18`, `*S-1-5-32-544`, read-only `NT SERVICE\llm-keygate`), `Write-Utf8NoBomFile`, `Assert-DestinationSafe` (`/setowner *S-1-5-32-544`), full-chain `Assert-SafePythonInterpreter`, `sc.exe qc` interpreter resolution, `Read-Host -AsSecureString` + `Marshal::ZeroFreeBSTR` + `$secureInput.Dispose()`, proxy-free `/health` verification across all backing routes, and `doctor.py --all` post-install check.
- **Windows chain verification (`src/doctor.py --python-chain`):** Standalone `--python-chain` CLI flag and hardened 5-step `check_python_windows_chain()` verifying `sc.exe qc llm-keygate`, `%LOCALAPPDATA%`/`WindowsApps` refusal, reparse-point chain across all components, `GetNamedSecurityInfoW` owner SID checks on non-root components, and `GetAce` DACL write-denial checks (including `FILE_DELETE_CHILD` and `S-1-5-4` `INTERACTIVE`, freeing buffers via `LocalFree`).
- **Triple-OS CI & `actions/checkout` `v7.0.1` (`.github/workflows/ci.yml`):** Added `verify-windows` (`windows-latest`) with `PSScriptAnalyzer`, `py_compile`, `win_service.py --check-types`, `pytest`, and secret/path leak checks; bumped `actions/checkout` pin to `v7.0.1` (`3d3c42e5aac5ba805825da76410c181273ba90b1`) and extended secret/home-path leak patterns across all jobs.
- **Windows threat model (`SECURITY.md`):** Integrated Windows NTFS ACL / `NT SERVICE\llm-keygate` isolation across all sections, added `W1`–`W2` accepted limits, and included Windows Credential Manager alongside macOS Keychain.

### Changed
- **Hardened `read_key()`, `build_server()`, and Winsock saturation handling (`src/server.py`):** Added `os.lstat` symlink/regular-file/`FILE_ATTRIBUTE_REPARSE_POINT` refusal plus POSIX `os.O_NOFOLLOW` open/fstat verification; guarded `log()` against `sys.stdout is None`; extracted shared `build_server()` returning `(server, cfg)`; added bounded `SHUT_WR` drain on fast `503` saturation responses for Windows Winsock compatibility.
- **Windows default paths (`src/config.py`):** Resolve `DEFAULT_CONFIG_PATH` and `DEFAULT_KEY_DIR` to `%ProgramData%\llm-keygate\routes.json` and `%ProgramData%\llm-keygate\keys` on `win32`.

## [1.2.0] - 2026-12-05

### Added
- **Linux `systemd` lifecycle scripts (`scripts/linux/install.sh`, `scripts/linux/set-key.sh`, `scripts/linux/uninstall.sh`):** Clean-environment (`env -i`) Linux installer/reinstaller, key onboarding/rotation, and interactive uninstaller with idempotent `groupadd --system _keygate` + `useradd --system -g _keygate`, `root:root` `/usr/bin/python3` symlink-chain verification, GNU `sha256sum`, `getent passwd`, atomic `0600` staging, `0750`/`0640` key DAC isolation, and `sudo -k` cleanup.
- **Hardened `systemd` service unit (`llm-keygate.service`):** Runs `/usr/bin/python3 -I -B /usr/local/libexec/llm-keygate/server.py` as `_keygate:_keygate` with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `UMask=0077`, and `journald` logging.
- **Cross-platform `src/doctor.py` & Dual-OS CI:** `doctor.py --all` reports OS-appropriate `root:wheel` (macOS) / `root:root` (Linux) labels; added `tests/test_linux_scripts.py` and `verify-linux` (`ubuntu-latest`) CI job alongside `macos-latest`.

## [1.1.0] - 2026-12-04

### Added
- **Opt-in SSE streaming passthrough (`src/server.py`, `src/config.py`):** Per-route `"stream": true` (default `false`) streams `text/event-stream` upstream responses in HTTP/1.1 chunked encoding using `read1()` with rolling overlap-buffer key redaction (`len(key_bytes) - 1`) across chunk boundaries, 50 MB stream cap (`MAX_STREAM_BYTES`), per-read timeout abort without emitting held tail bytes, and buffered fallback for non-SSE responses.
- **Strict per-route query-parameter allowlist (`src/config.py`, `src/server.py`):** Optional `"allowed_query_params"` mapping exact parameter names to exact allowed value lists (e.g., `{"beta": ["true"]}`); canonicalizes and sorts allowed parameters via `urlencode` with zero raw passthrough and rejects duplicate, unknown, malformed, or bare `?` queries with `403`.
- **Shared `key_id` across multi-endpoint providers (`src/config.py`, `scripts/set-key.sh`, `scripts/install.sh`):** Optional `"key_id"` lets multiple endpoints of one provider share a single locked `.key` file; added `config.py --list-keys` and `--routes-for-key`; `set-key.sh` accepts either a `key_id` or `route_id` and verifies `/health` across all backing routes.
- **Claude Code CLI turnkey config (`examples/routes.claude-code.json`):** Ready-to-use config for `/v1/messages` (streaming + `?beta=true`) and `/v1/messages/count_tokens` sharing `key_id: "anthropic"`.

## [1.0.0] - 2026-12-04

### Added
- **Config-driven route validation (`src/config.py`):** Strict schema validator for `/etc/llm-keygate/routes.json` with bijective route-to-key-filename mapping, non-empty route enforcement, HTTPS-only hostname validation, and 5-header `auth_header` allowlist.
- **Hardened localhost reverse proxy (`src/server.py`):** Stdlib-only Python 3.9+ HTTP-to-HTTPS proxy (`127.0.0.1:4195`) with `/health`, `/v1/canary/status`, `POST`-only routes, safe request header allowlist, client auth-header stripping, Host/Origin checks, smuggling protection, 10 MB / 20 MB caps, 30s client timeout, 16-thread bounded concurrency (`503` on saturation), direct TLS without env proxies or redirects, and response body/header key redaction.
- **macOS lifecycle scripts (`scripts/install.sh`, `scripts/set-key.sh`, `scripts/uninstall.sh`):** Clean-environment installer/reinstaller with `root:wheel` Python symlink-chain verification, fresh-Mac `/usr/local/libexec` `0755` provisioning, `launchctl bootout` wait loop, canary key provisioning, dynamic route lookup in `set-key.sh`, and interactive `uninstall.sh`.
- **Built-in self-check CLI (`src/doctor.py`):** `--intruder`, `--foreign-route`, `--trusted-health`, and `--all` checks with `--port` / `LLM_KEYGATE_PORT` / `routes.json` port resolution.
- **Examples, docs, and CI:** Single-provider and multi-provider example configs, stdlib `client_example.py`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, MIT `LICENSE`, automated test suite (`tests/`), and GitHub Actions CI.

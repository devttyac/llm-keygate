# Changelog

All notable changes to `llm-keygate` are documented in this file.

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

# Changelog

All notable changes to `llm-keygate` are documented in this file.

## [1.0.0] - 2026-12-04

### Added
- **Config-driven route validation (`src/config.py`):** Strict schema validator for `/etc/llm-keygate/routes.json` with bijective route-to-key-filename mapping, non-empty route enforcement, HTTPS-only hostname validation, and 5-header `auth_header` allowlist.
- **Hardened localhost reverse proxy (`src/server.py`):** Stdlib-only Python 3.9+ HTTP-to-HTTPS proxy (`127.0.0.1:4195`) with `/health`, `/v1/canary/status`, `POST`-only routes, safe request header allowlist, client auth-header stripping, Host/Origin checks, smuggling protection, 10 MB / 20 MB caps, 30s client timeout, 16-thread bounded concurrency (`503` on saturation), direct TLS without env proxies or redirects, and response body/header key redaction.
- **macOS lifecycle scripts (`scripts/install.sh`, `scripts/set-key.sh`, `scripts/uninstall.sh`):** Clean-environment installer/reinstaller with `root:wheel` Python symlink-chain verification, fresh-Mac `/usr/local/libexec` `0755` provisioning, `launchctl bootout` wait loop, canary key provisioning, dynamic route lookup in `set-key.sh`, and interactive `uninstall.sh`.
- **Built-in self-check CLI (`src/doctor.py`):** `--intruder`, `--foreign-route`, `--trusted-health`, and `--all` checks with `--port` / `LLM_KEYGATE_PORT` / `routes.json` port resolution.
- **Examples, docs, and CI:** Single-provider and multi-provider example configs, stdlib `client_example.py`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, MIT `LICENSE`, automated test suite (`tests/`), and GitHub Actions CI.

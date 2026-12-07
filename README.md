<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="llm-keygate architecture banner showing an AI coding agent sending keyless requests to 127.0.0.1:4195 while OS kernel DAC blocks direct reads of /etc/llm-keygate/keys/*.key, and the _keygate daemon injects real credentials over direct TLSv1.2+ to allowlisted provider APIs with buffered and SSE redaction." src="assets/hero-light.svg" width="840">
</picture>

# llm-keygate

**A localhost reverse proxy that isolates AI provider API keys from your user account and coding agents. Built for macOS and Linux developers, it locks raw secrets under a dedicated system user (`_keygate`) and injects credentials only on allowlisted `POST` routes.**

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/devttyac/llm-keygate/ci.yml?branch=main)](.github/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/devttyac/llm-keygate)](https://github.com/devttyac/llm-keygate/releases)
[![Python](https://img.shields.io/badge/python-3.9%2B%20stdlib-blue.svg)](#architecture)

[Demo](#above-the-fold-demo) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Threat Model](#threat-model--verification) · [Contributing](#contributing)

</div>

---

## Above-the-Fold Demo

Reproducible terminal recording script: [assets/demo.tape](assets/demo.tape) — proves three isolation boundaries in sequence: kernel DAC blocks direct key reads (`cat /etc/llm-keygate/keys/canary.key` -> `Permission denied`), `doctor.py --all` verifies all four security checks (`RESULT: PASS`), and `GET /health` reports route key presence with zero secret echo.

<details>
<summary>Render the animated terminal recording locally with Charmbracelet VHS</summary>

After installing `llm-keygate` and [vhs](https://github.com/charmbracelet/vhs), generate `assets/demo.gif`:

```bash
vhs assets/demo.tape
```

Commands executed by `assets/demo.tape`:
1. `cat /etc/llm-keygate/keys/canary.key` — expected: `Permission denied` (`EACCES`, mode `0640 root:_keygate`)
2. `/usr/bin/python3 -I -B /usr/local/libexec/llm-keygate/doctor.py --all` — expected: `--intruder BLOCKED: READ-DENIED`, `--foreign-route BLOCKED: refused`, `--trusted-health PASS: present`, `python-chain PASS: root:wheel` (macOS) / `root:root` (Linux), `RESULT: PASS`
3. `curl -sS http://127.0.0.1:4195/health` — expected: HTTP `200` JSON showing `status` (`ok`) and per-route `present`/`absent` status without echoing key material

</details>

---

## Why llm-keygate?

AI coding agents and scripts read secrets from environment variables, `.env` files, and unlocked keychains. Any prompt injection or rogue script under your account can exfiltrate those credentials. `llm-keygate` locks keys in `0640 root:_keygate` storage and exposes only allowlisted HTTPS routes on `127.0.0.1:4195`.

---

## Key Features

| Feature | What It Does | Why It Matters |
|---|---|---|
| **OS Key Isolation** | Stores keys `0640 root:_keygate` in `0750` `/etc/llm-keygate/keys/` | Users and agents receive `EACCES` |
| **Stdlib Daemon** | Runs `/usr/bin/python3 -I -B` under `launchd` or `systemd` | Zero third-party packages; verified `root` chain |
| **Route Allowlist** | Validates `/etc/llm-keygate/routes.json` hosts, auth headers, and queries | Blocks SSRF and unlisted endpoints |
| **Hardened Proxy** | Enforces `127.0.0.1`, single `Host`, no `Origin`, `POST`-only | Prevents CSRF, DNS rebinding, and smuggling |
| **SSE Redaction** | Streams `text/event-stream` with `[REDACTED]` overlap scrubbing | Strips reflected raw keys mid-stream |

---

## Quick Start

Install `llm-keygate` (`v1.2.0`) on macOS or Linux in three verified steps using a clean environment (`env -i`):

```bash
# 1. Clone and install (default: examples/routes.anthropic.json)
git clone https://github.com/devttyac/llm-keygate.git && cd llm-keygate
# macOS (launchd):
/usr/bin/env -i /bin/bash --noprofile --norc ./scripts/install.sh
# Linux (systemd):
# /usr/bin/env -i /bin/bash --noprofile --norc ./scripts/linux/install.sh

# 2. Store your provider API key interactively (never enters shell history or env)
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/set-key.sh anthropic

# 3. Verify isolation and send a proxied request without any client-side secret
/usr/bin/python3 -I /usr/local/libexec/llm-keygate/doctor.py --all
/usr/bin/python3 -I examples/client_example.py
```

Pass `--config ./examples/routes.claude-code.json` or `--config ./examples/routes.multi-provider.json` during installation to load multi-endpoint or multi-provider routes.

Expected `doctor.py --all` output (`root:wheel` on macOS, `root:root` on Linux):

```text
== llm-keygate doctor (--all)
  [1/4] --intruder       BLOCKED: READ-DENIED
  [2/4] --foreign-route  BLOCKED: refused
  [3/4] --trusted-health PASS: present
  [4/4] python-chain     PASS: root:wheel
RESULT: PASS
```

When targeting `/v1/messages` under `examples/routes.claude-code.json` with an SDK or `curl`, pass a non-secret placeholder such as `managed-by-keygate`. The daemon strips the client auth header and injects the stored credential upstream.

---

## Architecture

```mermaid
graph LR
  accDescr: AI coding agent sends keyless HTTP POST requests to 127.0.0.1:4195 while kernel DAC blocks direct reads of /etc/llm-keygate/keys/*.key; the _keygate daemon validates Host, no-Origin, and header/query allowlists, injects credentials from 0640 keys over TLSv1.2+ to allowlisted providers, and returns buffered or cross-chunk SSE redacted responses.
  Agent["AI Coding Agent"] -->|POST /v1/...| Guard["Host + Allowlist Guard"]
  Agent -.->|EACCES Blocked| Keys["0640 Key Files"]
  Guard --> Proxy["_keygate Daemon"]
  Keys -->|Reads Secret| Proxy
  Proxy -->|TLSv1.2+ HTTPSConnection| Upstream["Allowlisted Provider APIs"]
  Upstream -->|Response / SSE| Redact["Buffered + SSE Redaction"]
  Redact -->|"[REDACTED] Output"| Agent
```
*Caption: Keyless requests traverse `127.0.0.1:4195` through the `_keygate` daemon (`Host`, no-`Origin`, and header/query allowlist enforcement) over direct `TLSv1.2+` while OS DAC (`0640 root:_keygate`) blocks direct key reads and buffered/cross-chunk SSE redaction strips accidental secret echoes.*

`llm-keygate` separates configuration validation, HTTP request handling, and privileged OS lifecycle scripts into three zero-dependency layers:

1. **Fail-Closed Route Schema (`src/config.py`):** Before the daemon binds, `config.py` validates `/etc/llm-keygate/routes.json` (`0644 root:wheel` on macOS, `0644 root:root` on Linux). Each route requires a `/v1/...` local path, a lowercase public DNS `upstream_host`, an `upstream_path`, one of five allowlisted `auth_header` names, and an `auth_prefix`. Optional fields let multiple endpoints share a single `key_id`, opt into SSE streaming (`stream: true`), or restrict query strings via exact `allowed_query_params` allowlists.
2. **Hardened Localhost Proxy (`src/server.py`):** The daemon binds exclusively to `127.0.0.1` under `_keygate` using `/usr/bin/python3 -I -B`. It requires a single `Host` header (`127.0.0.1:<port>` or `localhost:<port>`), rejects any `Origin` header (`403`), restricts proxy routes to `POST`, rejects `Transfer-Encoding` (`400`), enforces `Content-Length` bounds (`10 MB` max request), and caps concurrency at 16 threads (`503` on saturation). Clients can pass `X-Keygate-Timeout` (`1..300` seconds, default `60`).
3. **Direct TLS & Overlap Redaction:** For each valid request, `server.py` reads `/etc/llm-keygate/keys/<key_id>.key` on demand, strips client auth and hop-by-hop headers, opens a direct TLS 1.2+ connection to port `443` (ignoring `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` and disabling redirects), and scrubs exact raw key bytes as `[REDACTED]` across buffered responses (`20 MB` max) and cross-chunk SSE streams (`50 MB` max).

Operational health checks remain available without exposing secrets: `GET /health` reports per-route key presence (`present` or `absent`) alongside configured upstream hosts, and `GET /v1/canary/status` confirms `_keygate` can read `canary.key`. Logs record routes, status codes, and byte counts only—never keys or request payloads.

<details>
<summary>Route configuration schemas and example route books</summary>

| Example Config | Included Routes | Notes |
|---|---|---|
| [`examples/routes.anthropic.json`](examples/routes.anthropic.json) | `anthropic` (`POST /v1/anthropic`) | Default installer route book |
| [`examples/routes.multi-provider.json`](examples/routes.multi-provider.json) | `anthropic`, `openai`, `gemini`, `openrouter` | Single-key-per-provider setup |
| [`examples/routes.claude-code.json`](examples/routes.claude-code.json) | `anthropic-messages` (`POST /v1/messages`, `stream: true`, `?beta=true`), `anthropic-count-tokens` (`POST /v1/messages/count_tokens`) | Both routes share `key_id: "anthropic"` |

- **Top-level keys:** `port` (integer `1024..65535`, default `4195`) and non-empty `routes` object.
- **Allowed `auth_header` values:** `x-api-key`, `authorization`, `x-goog-api-key`, `api-key`, `x-auth-token`.
- **Reserved paths:** `/health` and `/v1/canary/status` cannot be overridden by configured routes.

</details>

<details>
<summary>CLI flags (src/config.py and src/doctor.py)</summary>

| Command | Purpose |
|---|---|
| `/usr/bin/python3 -I src/config.py --validate <file>` | Validate schema and print `OK port=... routes=...` |
| `/usr/bin/python3 -I src/config.py --port <file>` | Print configured port |
| `/usr/bin/python3 -I src/config.py --list-routes <file>` | List configured route IDs |
| `/usr/bin/python3 -I src/config.py --list-keys <file>` | List distinct `key_id` targets |
| `/usr/bin/python3 -I src/config.py --key-file <file> <id>` | Resolve route or `key_id` to `<key_id>.key` filename |
| `/usr/bin/python3 -I src/config.py --routes-for-key <file> <id>` | List all routes backed by a `key_id` |
| `/usr/bin/python3 -I /usr/local/libexec/llm-keygate/doctor.py --intruder` | Assert `canary.key` read returns `PermissionError` (exit `1` when blocked) |
| `/usr/bin/python3 -I /usr/local/libexec/llm-keygate/doctor.py --foreign-route` | Assert `POST /v1/unregistered` returns `403` (exit `1` when blocked) |
| `/usr/bin/python3 -I /usr/local/libexec/llm-keygate/doctor.py --trusted-health` | Assert `GET /v1/canary/status` returns `200 {"status": "present"}` |
| `/usr/bin/python3 -I /usr/local/libexec/llm-keygate/doctor.py --all` | Run all three checks plus `root:wheel` / `root:root` Python chain check (`--port`, `--config`, `--canary-path` optional) |

</details>

<details>
<summary>HTTP endpoints, request limits, and headers</summary>

| Endpoint / Control | Behavior |
|---|---|
| `GET /health` | Returns `200` JSON listing each route's `upstream`, key presence (`present` / `absent`), and `canary` status |
| `GET /v1/canary/status` | Returns `200 {"status":"present"}` when `canary.key` is readable by `_keygate`, else `503 {"status":"absent"}` |
| `POST /v1/...` | Proxies configured route only; rejects `GET`, unregistered paths, or disallowed queries (`403`), `Origin` headers (`403`), `Transfer-Encoding` (`400`), or invalid `Content-Length` (`400`) |
| `X-Keygate-Timeout` | Optional integer timeout in seconds (`1..300`, default `60`); out-of-range or non-integer values return `400` |
| Payload & concurrency limits | `10 MB` max request body (`413`), `20 MB` max buffered response (`502`), `50 MB` max SSE stream, `30s` client read timeout, `16` concurrent threads (`503` on saturation) |
| Forwarded request headers | `content-type`, `accept`, `anthropic-version`, `anthropic-beta`, `openai-beta`, `http-referer`, `x-title` (excluding the route's `auth_header`) |

</details>

<details>
<summary>Environment variables</summary>

| Variable | Default | Purpose |
|---|---|---|
| `LLM_KEYGATE_CONFIG` | `/etc/llm-keygate/routes.json` | Override config file path read by `server.py` |
| `LLM_KEYGATE_KEY_DIR` | `/etc/llm-keygate/keys` | Override key directory read by `server.py` |
| `LLM_KEYGATE_PORT` | `4195` (or `routes.json` `port`) | Override port in `doctor.py` (`--port > LLM_KEYGATE_PORT > routes.json > 4195`) and `examples/client_example.py` |

</details>

<details>
<summary>Client and Claude Code integration</summary>

After installing with `--config ./examples/routes.claude-code.json` and storing your key via `set-key.sh anthropic`, launch Claude Code against the localhost proxy:

```bash
ANTHROPIC_BASE_URL=http://127.0.0.1:4195 ANTHROPIC_API_KEY=managed-by-keygate claude
```

Minimal `curl` verification against `examples/routes.claude-code.json`:

```bash
curl -sS -X POST http://127.0.0.1:4195/v1/messages \
  -H "Content-Type: application/json" \
  -H "anthropic-version: 2023-06-01" \
  -d '{"model":"claude-3-5-haiku-latest","max_tokens":64,"messages":[{"role":"user","content":"Reply with OK."}]}'
```

For Python `urllib` clients, bypass ambient `HTTP_PROXY`/`HTTPS_PROXY` variables with `urllib.request.ProxyHandler({})` as demonstrated in [`examples/client_example.py`](examples/client_example.py).

</details>

---

## Threat Model & Verification

`llm-keygate` stops raw credential exfiltration; it does not prevent prompt injection or authorized API quota consumption by local processes under your user account (`L1`), and it targets single-user workstations (`L7`). It enforces kernel discretionary access control (DAC) and hardened lifecycle scripts rather than application-level wrappers. Installers and key scripts require clean-environment invocation (`/usr/bin/env -i /bin/bash --noprofile --norc`), verify an interactive TTY and absence of macOS sandboxing (`sandbox_check`), verify every symlink hop of `/usr/bin/python3` is owned by `root`, display SHA-256 file fingerprints before `sudo`, write keys atomically into `0750`/`0640` storage, and revoke cached `sudo` credentials on exit (`sudo -k`). On Linux, `llm-keygate.service` adds strict `systemd` confinement (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`).

Run `doctor.py --all` after every installation, reinstall, or key rotation to confirm all four operational controls:

| Check | Expected Result | Verified Invariant |
|---|---|---|
| `--intruder` | `BLOCKED: READ-DENIED` | Interactive user receives `PermissionError` on `canary.key` |
| `--foreign-route` | `BLOCKED: refused` | Unregistered route `POST /v1/unregistered` returns HTTP `403` |
| `--trusted-health` | `PASS: present` | `_keygate` daemon reads its canary key via `GET /v1/canary/status` |
| `python-chain` | `PASS: root:wheel` / `PASS: root:root` | Every symlink hop of `/usr/bin/python3` is root-owned and non-writable |

Reinstalls must execute the installed copy (`/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/install.sh [--config ...]`) rather than a repository checkout directly. Review all nine documented accepted limits (`L1`–`L9`) in [`SECURITY.md`](SECURITY.md) before deployment.

<details>
<summary>Summary of documented accepted limits (L1–L9)</summary>

- **L1 (Authorized API usage):** Local processes under your user account can call configured routes and spend API quota; pair with provider spending limits.
- **L2 (Root compromise):** `root` access defeats OS-user isolation; never run AI agents with `sudo`.
- **L3 (`sudo` social engineering):** Verify printed file fingerprints before entering your `sudo` password.
- **L4 (Loopback plaintext):** Client-to-proxy traffic on `127.0.0.1` is plain HTTP without raw keys; `root` sniffing falls under L2.
- **L5 (Bounded streaming & redaction):** Buffered routes cap at `20 MB`; opt-in SSE streams cap at `50 MB` with rolling `len(key_bytes) - 1` overlap redaction.
- **L6 (Transformed key reflection):** Raw-byte redaction does not catch truncated or encoded upstream echoes.
- **L7 (Single-user host):** Designed for single-user developer workstations; any local user on the machine can reach `127.0.0.1:4195`.
- **L8 (Terminal startup files):** `env -i` isolates script execution, and installers display shell startup timestamps for manual verification.
- **L9 (Platform scope):** Supports macOS (`launchd`) and Linux (`systemd`); Windows is unsupported.

</details>

---

## FAQ

<details>
<summary>How do I reinstall or switch route configurations?</summary>

Reinstalls must execute the installed copy so `REPO-SOURCE-PATH` and existing safeguards apply:

```bash
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/install.sh --config ./examples/routes.claude-code.json
```

</details>

<details>
<summary>How do I uninstall llm-keygate cleanly?</summary>

Run the interactive uninstaller in a clean environment to remove the daemon/service, binaries, `/etc/llm-keygate`, and `_keygate`:

```bash
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/uninstall.sh
```

</details>

<details>
<summary>How do I run the automated test suite?</summary>

Runtime modules require zero third-party packages; tests use `pytest==8.3.5` in a virtual environment:

```bash
python3 -m venv .venv && .venv/bin/pip install pytest==8.3.5 && .venv/bin/pytest -q tests/
```

</details>

<details>
<summary>Why is macOS Keychain alone insufficient for ad-hoc CLI tools?</summary>

Keychain ACLs bind secrets to code-signed application identities. Unsigned scripts and Python interpreters either trigger repeated prompts or receive blanket access that lets any agent running under your user extract raw secrets via `security`. See [`SECURITY.md`](SECURITY.md) for the full analysis.

</details>

---

## Contributing

Contributions covering security, reliability, documentation, and macOS/Linux parity are welcome under [`CONTRIBUTING.md`](CONTRIBUTING.md):

1. Fork the repository and create a feature branch (`git checkout -b feat/your-change`).
2. Run the automated verification suite (`python3 -m venv .venv && .venv/bin/pip install pytest==8.3.5 && .venv/bin/pytest -q tests/`), syntax checks, `shellcheck`, and config validation.
3. Open a pull request describing the change, affected threat-model invariants, and observed test results.

## License

Released under the [MIT License](LICENSE).

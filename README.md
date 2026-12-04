# llm-keygate

**OS-user API key isolation proxy for AI coding agents on macOS.**

`llm-keygate` keeps LLM API keys out of your shell environment, dotfiles, and project directories. Keys live in a `root`-owned directory (`/etc/llm-keygate/keys`, mode `0750 root:_keygate`) that neither your interactive login user nor any AI coding agent (Claude Code, Codex CLI, Antigravity, Cursor, Aider, or untrusted scripts) can read, list, or delete. Agents call a hardened localhost proxy (`127.0.0.1:4195`) that injects the provider API key on the wire over direct TLS to explicitly allowlisted HTTPS endpoints.

---

## Why `llm-keygate` Exists

AI coding agents run with your interactive user's filesystem and shell permissions. Storing API keys in `~/.zshrc`, `.env`, or `~/.config/` means any prompt injection, compromised dependency, or over-eager shell command can read and exfiltrate your keys.

Harness-specific deny rules (`permissions.deny`, sandbox profiles) are useful defense-in-depth, but they are per-tool and often do not cover shell subprocesses, MCP servers, or new agents. `llm-keygate` enforces key isolation at **Layer 1 (OS DAC permissions)** so the protection holds across every tool running under your login account.

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Coding Agent / Script\n(interactive macOS user)"] -->|"HTTP POST 127.0.0.1:4195\nno API key in env or request"| Proxy["llm-keygate LaunchDaemon\n(system user _keygate\n/usr/bin/python3 -I -B)"]
    Config["/etc/llm-keygate/routes.json\n0644 root:wheel"] --> Proxy
    Keys["/etc/llm-keygate/keys/*.key\n0750 root:_keygate\n0640 per file"] -->|"read on demand"| Proxy
    Agent -.->|"EACCES (OS-enforced)"| Keys
    Proxy -->|"Direct HTTPS :443\ninjected auth header\nno env proxy, no redirects"| Upstream["Allowlisted LLM Provider\n(Anthropic, OpenAI, Gemini, ...)"]
```

### Core Properties

- **OS-level secret isolation:** Keys live in `/etc/llm-keygate/keys/` (`0750 root:_keygate`, files `0640 root:_keygate`). Your login user cannot read or delete them without `sudo`.
- **Root-owned, zero-dependency runtime:** Runs via macOS `launchd` as dedicated system user `_keygate` (UID/GID `400..499`) using Apple's `root:wheel` `/usr/bin/python3 -I -B` (Python 3.9+ standard library only). No Homebrew interpreter or third-party packages in the trust boundary.
- **Config-file driven routes:** Routes live in `/etc/llm-keygate/routes.json` (`0644 root:wheel`) and are strictly schema-validated at install and startup. Add or change providers without touching Python code.
- **Hardened HTTP reverse proxy:**
  - Binds `127.0.0.1:<port>` only (default `4195`).
  - Single `Host` allowlist (anti-DNS-rebinding) and `Origin` rejection (anti-CSRF).
  - Exact `POST`-only route allowlist (anti-SSRF); foreign paths return `403`.
  - Allowlisted safe request headers only; strips any client-supplied auth header matching the route and all hop-by-hop headers.
  - Rejects `Transfer-Encoding`, missing/duplicate/invalid `Content-Length`, and truncated request bodies (`400`).
  - Enforces 10 MB request cap (`413`), 20 MB response cap (`502`), 30s client socket timeout, and 16-thread bounded concurrency (`503` on saturation).
  - Direct TLS `HTTPSConnection` ignoring `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` with redirects disabled.
  - Redacts exact key bytes from upstream response bodies and headers before returning to the client, recalculating `Content-Length`.

---

## Threat Model Summary

| Threat | Mitigation |
|---|---|
| Agent or script reads key files directly | `/etc/llm-keygate/keys/` is `0750 root:_keygate`; interactive user receives `EACCES`. |
| Agent scrapes keys from environment variables | Keys are never exported to the user's shell or process environment. |
| SSRF to arbitrary hosts via proxy | Exact route allowlist in root-owned `routes.json`; `upstream_host` forbids IPs, `localhost`, ports, and paths; HTTPS 443 only; redirects disabled. |
| Key reflection via upstream error/echo | Exact key bytes are replaced with `[REDACTED]` in response bodies and headers. |
| Browser CSRF or DNS rebinding to localhost | Rejects any request with an `Origin` header; enforces exact single `Host: 127.0.0.1:<port>` or `localhost:<port>`. |
| Request smuggling or resource exhaustion | Rejects `Transfer-Encoding` and malformed `Content-Length`; 10 MB / 20 MB size caps; 30s client timeout; 16-thread concurrency semaphore. |
| Compromised Homebrew Python or PATH hijack | Installer verifies `root:wheel` across `/usr/bin/python3` symlink chain; scripts require clean `env -i` execution. |

See [SECURITY.md](SECURITY.md) for the full threat model, accepted limits (`L1`–`L9`), and why macOS Keychain alone is insufficient for ad-hoc CLI tools.

---

## Platform Support & Roadmap

- **v1.0 (Current):** macOS (`launchd` + `dscl`, Apple `/usr/bin/python3` 3.9+).
- **v1.1 (Planned):** Linux `systemd` support (dedicated system user, `systemd` service unit with `DynamicUser`/`ProtectSystem=strict`, and Linux installer/uninstaller). Linux `systemd` support is intentionally deferred from v1.0 so the macOS architecture ships cleanly and thoroughly verified first.

---

## Quick Start (macOS, ~3 minutes)

### 1. Clone and inspect

```bash
git clone https://github.com/devttyac/llm-keygate.git
cd llm-keygate
```

### 2. Install the LaunchDaemon

Run from an interactive macOS Terminal with a clean environment (`env -i`):

```bash
/usr/bin/env -i /bin/bash --noprofile --norc ./scripts/install.sh
```

To install with the multi-provider example config (Anthropic, OpenAI, Gemini, OpenRouter):

```bash
/usr/bin/env -i /bin/bash --noprofile --norc ./scripts/install.sh --config ./examples/routes.multi-provider.json
```

The installer:
1. Verifies `/usr/bin/python3` is `root:wheel` across its symlink chain and prints SHA-256 fingerprints of all files before requesting `sudo`.
2. Creates system user `_keygate` (UID/GID `400..499`), `/usr/local/libexec/llm-keygate`, `/etc/llm-keygate/routes.json` (`0644`), `/etc/llm-keygate/keys` (`0750 root:_keygate`), and a non-secret `canary.key` (`0640`).
3. Loads and starts `com.devttyac.llm-keygate` on `127.0.0.1:4195` and drops cached `sudo` credentials (`sudo -k`).

### 3. Onboard an API key

```bash
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/set-key.sh anthropic
```

The script prompts silently (`read -rs`), writes `/etc/llm-keygate/keys/anthropic.key` atomically (`0640 root:_keygate`), restarts the daemon, and verifies `/health`.

### 4. Verify isolation with `doctor.py`

```bash
/usr/bin/python3 -I /usr/local/libexec/llm-keygate/doctor.py --all
```

Expected output confirms:
- Direct read of `/etc/llm-keygate/keys/canary.key` is blocked (`PermissionError`).
- Unregistered route `POST /v1/unregistered` is refused (`HTTP 403`).
- Canary health endpoint `GET /v1/canary/status` returns `200 {"status":"present"}`.
- `/usr/bin/python3` symlink chain is `root:wheel` owned.

---

## Configuration (`routes.json`)

Routes are defined in `/etc/llm-keygate/routes.json` (`0644 root:wheel`):

```json
{
  "port": 4195,
  "routes": {
    "anthropic": {
      "path": "/v1/anthropic",
      "upstream_host": "api.anthropic.com",
      "upstream_path": "/v1/messages",
      "auth_header": "x-api-key",
      "auth_prefix": ""
    },
    "openai": {
      "path": "/v1/openai",
      "upstream_host": "api.openai.com",
      "upstream_path": "/v1/chat/completions",
      "auth_header": "authorization",
      "auth_prefix": "Bearer "
    }
  }
}
```

Validation rules enforced fail-closed by `src/config.py`:
- `port`: integer `1024..65535` (default `4195`).
- `routes`: non-empty object. Route IDs match `^[a-z0-9][a-z0-9/_-]{0,63}$` and forbid `__`, `//`, `..`, leading/trailing `/`, and reserved ID `canary`.
- `path`: starts with `/v1/`, unique, cannot be `/health` or `/v1/canary/status`.
- `upstream_host`: strict DNS hostname (no IP literals, no `localhost`, no port/userinfo/path; HTTPS 443 only).
- `upstream_path`: starts with `/`, no `..`, `?`, `#`, or control characters.
- `auth_header`: lowercase allowlist only (`x-api-key`, `authorization`, `x-goog-api-key`, `api-key`, `x-auth-token`).
- `auth_prefix`: printable ASCII string, max 32 characters.
- Unknown top-level or per-route keys are rejected.

To update routes after install, re-run `install.sh --config /path/to/your-routes.json`.

---

## Client Usage Examples

### `curl`

```bash
curl --noproxy '*' -sS http://127.0.0.1:4195/health
```

```bash
curl --noproxy '*' -sS -X POST http://127.0.0.1:4195/v1/anthropic \
  -H 'Content-Type: application/json' \
  -H 'anthropic-version: 2023-06-01' \
  -d '{"model":"claude-3-5-haiku-latest","max_tokens":64,"messages":[{"role":"user","content":"Hello"}]}'
```

### Python (`urllib`, zero dependencies)

See [examples/client_example.py](examples/client_example.py). Always pass `urllib.request.ProxyHandler({})` so ambient `HTTP_PROXY`/`HTTPS_PROXY` variables cannot intercept localhost calls.

### Anthropic / OpenAI SDKs

Because `llm-keygate` maps exact fixed paths (`/v1/anthropic` -> `/v1/messages`, `/v1/openai` -> `/v1/chat/completions`), you can either:
- Configure a route whose `path` matches the SDK's endpoint path (for example `"path": "/v1/messages"` with `base_url="http://127.0.0.1:4195"` and a placeholder `api_key="managed-by-keygate"` — `llm-keygate` strips the placeholder and injects the real key), or
- Call `http://127.0.0.1:4195/v1/<route>` directly via HTTP/urllib.

---

## Uninstall

```bash
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/uninstall.sh
```

`uninstall.sh` stops the LaunchDaemon and removes the plist, binaries, and log file. It prompts explicitly before deleting `/etc/llm-keygate` (your routes and keys) or the `_keygate` system user.

---

## Running Tests

```bash
pytest -q tests/
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for local development checks and security PR guidelines.

## License

[MIT](LICENSE)

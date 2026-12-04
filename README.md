# llm-keygate

**OS-user API key isolation proxy for AI coding agents on macOS and Linux.**

`llm-keygate` keeps LLM API keys out of your shell environment, dotfiles, and project directories. Keys live in a `root`-owned directory (`/etc/llm-keygate/keys`, mode `0750 root:_keygate`) that neither your interactive login user nor any AI coding agent (Claude Code, Codex CLI, Antigravity, Cursor, Aider, or untrusted scripts) can read, list, or delete. Agents call a hardened localhost proxy (`127.0.0.1:4195`) that injects the provider API key on the wire over direct TLS to explicitly allowlisted HTTPS endpoints.

---

## Why `llm-keygate` Exists

AI coding agents run with your interactive user's filesystem and shell permissions. Storing API keys in `~/.zshrc`, `.env`, or `~/.config/` means any prompt injection, compromised dependency, or over-eager shell command can read and exfiltrate your keys.

Harness-specific deny rules (`permissions.deny`, sandbox profiles) are useful defense-in-depth, but they are per-tool and often do not cover shell subprocesses, MCP servers, or new agents. `llm-keygate` enforces key isolation at **Layer 1 (OS DAC permissions)** so the protection holds across every tool running under your login account.

---

## How It Works

Think of `llm-keygate` as a **locked safe paired with a selective local rerouter**:

1. **Your keys are locked in a room your Mac account cannot enter.** `llm-keygate` runs in the background as its own macOS system account (`_keygate`) and stores keys in `/etc/llm-keygate/keys/`. Your normal Mac login—and every AI agent, terminal, or script running under it—gets `Permission Denied` from macOS itself if it tries to read, list, or delete those files.
2. **`routes.json` acts as an administrator-locked address book.** You preset the exact provider endpoints allowed to use each key (for example, `anthropic.key` can only ever be sent to `https://api.anthropic.com/v1/messages`). Because `/etc/llm-keygate/routes.json` is owned by `root`, an AI agent cannot edit it to add an attacker's URL. Any request to an unlisted path is dropped immediately (`403 Forbidden`).
3. **Your apps send keyless requests to `127.0.0.1:4195`.** `llm-keygate` does **not** intercept general internet traffic on your Mac—it is opt-in per app. When an app you point to `127.0.0.1:4195` sends a request, `llm-keygate` checks `routes.json`, attaches the matching API key from the locked folder, forwards the request over HTTPS to the provider, and redacts (`[REDACTED]`) the key if the provider's response ever echoes it back.

### Connecting Any App in 3 Steps

You do not need custom `llm-keygate` code inside your app—only a configurable API Base URL (which standard SDKs already support):

1. **Declare the provider endpoint in `routes.json`** (installed via `install.sh --config`), mapping a local path to the real upstream host and path.
2. **Store the real key once** in Terminal.app via `set-key.sh <route-id>`.
3. **Point your app's Base URL to `http://127.0.0.1:4195`** and leave the API key blank (or use a dummy placeholder such as `managed-by-keygate`, which `llm-keygate` strips before injecting the real key).

| Setting | Without `llm-keygate` | With `llm-keygate` (local dev) |
|---|---|---|
| **App Base URL** | `https://api.openai.com` | `http://127.0.0.1:4195` |
| **App API Key** | Real secret in `.env` / shell | None or placeholder (`managed-by-keygate`) |
| **Can AI agents read the key?** | Yes (same macOS user) | No (`EACCES` enforced by macOS) |

When deploying the same app to production, leave the Base URL at the provider's normal default and supply the key from your cloud secret manager—zero code changes required.

### What About AI CLIs and IDEs?

- **Protecting your keys *from* CLIs and IDEs (works for all tools today):** Even when Claude Code, Codex CLI, Antigravity, or Cursor use their own subscription/OAuth login, keeping your personal API keys in `llm-keygate` prevents any of them from reading or exfiltrating your keys while they edit code or run shell commands.
- **Routing a CLI or IDE's own BYOK traffic through `llm-keygate`:** Supported in `v1.1` for interactive streaming CLIs (including **Claude Code CLI** in API-key mode) via opt-in SSE streaming (`"stream": true`), per-route query-parameter allowlists (`"allowed_query_params"`), and shared `key_id` across multiple endpoints of one provider. See [Claude Code CLI](#claude-code-cli-anthropic-api-key-mode-non-oauth) below.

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

- **v1.2 (Current):** macOS (`launchd` + `dscl`) **and** Linux (`systemd` + `useradd`), Python 3.9+ standard library only, with opt-in SSE streaming passthrough (cross-chunk key redaction), per-route query-parameter allowlists, shared `key_id` across provider endpoints, and turnkey Claude Code CLI (API-key mode) support.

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

**Why the command looks like that:**
- `/usr/bin/env -i` wipes all shell environment variables so nothing in your terminal (such as a modified `PATH` or `HTTP_PROXY`) can interfere before `sudo`.
- `/bin/bash --noprofile --norc` runs Apple's built-in Bash without loading `~/.zshrc`, `~/.bashrc`, or startup scripts.
- `--config <file>` chooses which route address book to install into `/etc/llm-keygate/routes.json` (without `--config`, fresh installs default to `examples/routes.anthropic.json`). You do **not** need to onboard keys for every route immediately — any route without a key simply reports `"absent"` in `/health` and returns `503` until you run `set-key.sh <route-id>`.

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
- `/usr/bin/python3` symlink chain is `root:wheel` (macOS) / `root:root` (Linux) owned.

---

## Quick Start (Linux `systemd`, ~3 minutes)

On Linux (Ubuntu/Debian/Fedora/Arch with `systemd` and `/usr/bin/python3` 3.9+):

1. **Install the hardened `systemd` service** (`llm-keygate.service`, running as `_keygate` with `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, and `journald` logging):

```bash
/usr/bin/env -i /bin/bash --noprofile --norc ./scripts/linux/install.sh
```

*(Pass `--config ./examples/routes.claude-code.json` or `./examples/routes.multi-provider.json` to select a provider config.)*

2. **Onboard an API key:**

```bash
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/set-key.sh anthropic
```

3. **Verify isolation with `doctor.py`:**

```bash
/usr/bin/python3 -I /usr/local/libexec/llm-keygate/doctor.py --all
```

4. **Check service logs (`journald`) or uninstall:**

```bash
journalctl -u llm-keygate -n 50
```

```bash
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/uninstall.sh
```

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
- `key_id` *(optional, default: route ID)*: share one locked key file across multiple endpoints of the same provider (same strict ID validation as route IDs).
- `stream` *(optional, boolean, default: `false`)*: enable HTTP/1.1 chunked SSE streaming passthrough with rolling overlap-buffer key redaction and a 50 MB stream cap.
- `allowed_query_params` *(optional, object, default: `{}`)*: exact allowlist of query-parameter names and allowed values (e.g., `{"beta": ["true"]}`); any unlisted, duplicate, or malformed query parameter is rejected with `403`.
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

### Claude Code CLI (Anthropic API Key Mode, Non-OAuth)

If you use Claude Code with an Anthropic API key (rather than OAuth) and want to keep your real `ANTHROPIC_API_KEY` out of your shell environment, `v1.1` includes a ready-to-use config ([examples/routes.claude-code.json](examples/routes.claude-code.json)) with SSE streaming, `?beta=true` allowlisting, and shared `key_id: "anthropic"` across `/v1/messages` and `/v1/messages/count_tokens`:

1. **Install with the Claude Code route config:**

```bash
/usr/bin/env -i /bin/bash --noprofile --norc ./scripts/install.sh --config ./examples/routes.claude-code.json
```

2. **Store your real Anthropic API key once** in Terminal.app (shared by both `/v1/messages` and `/v1/messages/count_tokens`):

```bash
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/set-key.sh anthropic
```

3. **Launch Claude Code with a placeholder key and local Base URL** (`llm-keygate` strips the placeholder `x-api-key` header and injects the real key from `/etc/llm-keygate/keys/anthropic.key`):

```bash
ANTHROPIC_BASE_URL=http://127.0.0.1:4195 ANTHROPIC_API_KEY=managed-by-keygate NO_PROXY=127.0.0.1,localhost claude
```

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

# llm-keygate

Isolate LLM API keys under a dedicated OS system account so local AI agents and scripts send keyless requests without accessing raw credentials.

[![CI](https://img.shields.io/github/actions/workflow/status/devttyac/llm-keygate/ci.yml?branch=main&style=flat-square)](.github/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE) [![Python 3.9+ stdlib](https://img.shields.io/badge/python-3.9%2B%20stdlib-blue.svg?style=flat-square)](#quick-start)

[Quick Start](#quick-start) · [Architecture](#architecture) · [Threat Model](#threat-model) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

> [!IMPORTANT]
> **Trust Boundary:** `llm-keygate` runs under the unprivileged `_keygate` OS account (macOS/Linux) or `NT SERVICE\llm-keygate` virtual service account (Windows) and binds exclusively to `127.0.0.1:4195`. Provider keys reside in `/etc/llm-keygate/keys/<key_id>.key` (`0640 root:_keygate`, returning `EACCES`) on macOS/Linux or `%ProgramData%\llm-keygate\keys\<key_id>.key` (locked via `icacls /inheritance:r`, returning `PermissionError`) on Windows.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img alt="Three-zone trust boundary architecture showing untrusted user UID sending keyless local requests while direct reads to /etc/llm-keygate/keys fail with EACCES, OS UID _keygate enforcing request hygiene, on-demand key injection, and response redaction, and verified HTTPS port 443 egress" src="assets/architecture-light.svg" width="840">
</picture>

## Why llm-keygate?

Storing provider API keys in shell profiles, `.env` files, or broad macOS Keychain ACLs leaves raw credentials readable by any prompt-injected coding agent, rogue dependency, or script running under your user account. Instead of trusting every local tool to guard secrets, `llm-keygate` locks keys behind a separate `_keygate` OS account and proxies keyless requests on `127.0.0.1:4195`, keeping raw API secrets unreadable from user space even if a local tool is compromised.

## Security & Operational Guarantees

<table>
  <tr>
    <td width="50%"><strong>OS UID Isolation</strong><br>Removes raw keys from shell profiles, project directories, and broad Keychain ACLs behind kernel DAC permissions.</td>
    <td width="50%"><strong>Loopback Fail-Closed Proxy</strong><br>Runs on Python 3.9+ stdlib with zero dependencies, forwarding only configured <code>POST</code> routes and canonicalized queries.</td>
  </tr>
  <tr>
    <td width="50%"><strong>SSRF &amp; Smuggling Defense</strong><br>Pins local <code>Host</code>, rejects browser <code>Origin</code> and <code>Transfer-Encoding</code>, and opens direct TLS 1.2+ connections without redirects.</td>
    <td width="50%"><strong>Buffered &amp; SSE Redaction</strong><br>Replaces echoed key bytes with <code>[REDACTED]</code> across response headers, buffered bodies, and streaming chunks.</td>
  </tr>
</table>

## Quick Start

Install the service, store a provider credential, and verify isolation boundaries in three steps:

```bash
# 1. Install on macOS (use ./scripts/linux/install.sh on Linux; add --config ./examples/routes.claude-code.json for Claude Code)
/usr/bin/env -i /bin/bash --noprofile --norc ./scripts/install.sh

# 2. Store a provider key interactively via hidden prompt
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/set-key.sh anthropic

# 3. Verify OS isolation and runtime integrity
/usr/bin/python3 -I -B /usr/local/libexec/llm-keygate/doctor.py --all
```

Send a keyless verification request using `/usr/bin/python3 -I -B examples/client_example.py`, or remove the daemon, keys, and `_keygate` user with `/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/uninstall.sh`.

Optional per-caller hardening on **macOS/Linux**:

```bash
# Provision a 256-bit Bearer token (0440 _keygate:my-group in a traverse-only 0711 dir)
sudo ./scripts/enroll-caller.sh --caller my-service --group my-group
```

Add `"caller_token_file": "my-service.token"` to the target route in `/etc/llm-keygate/routes.json` and restart or reload `llm-keygate`. See [Two Defense Layers](SECURITY.md#two-defense-layers-loopback-binding-vs-same-host-caller-isolation) for the full trust model.

On **Windows** (elevated Administrator PowerShell):

```powershell
# 1. Install Windows Service (add -Config .\examples\routes.claude-code.json for Claude Code)
.\scripts\windows\install.ps1

# 2. Store a provider key interactively via hidden SecureString prompt
& "C:\Program Files\llm-keygate\set-key.ps1" anthropic

# 3. Verify NTFS ACL isolation and trusted Python chain
python.exe -I -B "C:\Program Files\llm-keygate\doctor.py" --all
```

Optional per-caller hardening on **Windows** (elevated Administrator PowerShell):

```powershell
# Provision a 256-bit Bearer token locked to SYSTEM, Administrators, NT SERVICE\llm-keygate:R, and <DOMAIN\User>:R
.\scripts\windows\enroll-caller.ps1 -Caller my-service -Account "DOMAIN\User"
```

Pass `-CallerDir <path>` to override the default `%ProgramData%\llm-keygate\callers` directory or `-Rotate` to replace an existing token atomically. Add `"caller_token_file": "my-service.token"` to the target route in `%ProgramData%\llm-keygate\routes.json` and restart the `llm-keygate` service.

Remove the Windows Service and `C:\Program Files\llm-keygate\` with `& "C:\Program Files\llm-keygate\uninstall.ps1"` (add `-RemoveData` to delete `%ProgramData%\llm-keygate\` without prompting).

Expected `doctor.py --all` output (`root:wheel` on macOS; `root:root` on Linux; `PASS: trusted Windows Python chain` on Windows):

```text
== llm-keygate doctor (--all)
  [1/4] --intruder       BLOCKED: READ-DENIED
  [2/4] --foreign-route  BLOCKED: refused
  [3/4] --trusted-health PASS: present
  [4/4] python-chain     PASS: root:wheel
RESULT: PASS
```

![Terminal verification showing blocked key access and doctor.py isolation checks](assets/demo.gif)

*Reproduce locally with [assets/demo.tape](assets/demo.tape).*

## Architecture

```mermaid
sequenceDiagram
  accDescr: Local client sends a keyless request to the _keygate proxy, which validates host and route rules, loads the 0640 key file as _keygate, forwards over TLS 1.2+ port 443, and scrubs any echoed key bytes before replying.
  participant Client as Local Agent
  participant Proxy as Keygate Proxy
  participant Vault as Key Store Vault
  participant API as LLM API
  Client->>Proxy: POST 127.0.0.1:4195/v1/* (keyless)
  Proxy->>Proxy: Validate Host, Origin, route
  Proxy->>Vault: Read key (0640 root:_keygate)
  Vault-->>Proxy: Scoped API credential
  Proxy->>API: HTTPS :443 + injected auth
  API-->>Proxy: Buffered or SSE response
  Proxy->>Proxy: Scrub key bytes ([REDACTED])
  Proxy-->>Client: Redacted response
```

*Keyless local requests pass route validation and on-demand credential injection inside `_keygate`, and upstream replies are scrubbed before reaching the caller.*

1. **Isolated daemon launch:** `launchd` (`com.devttyac.llm-keygate`) on macOS and `systemd` (`llm-keygate.service`) on Linux start `/usr/bin/python3 -I -B /usr/local/libexec/llm-keygate/server.py` as `_keygate`. On Windows, the `llm-keygate` Windows Service executes `python.exe -I -B "C:\Program Files\llm-keygate\win_service.py"` as `NT SERVICE\llm-keygate` via the pure-stdlib `ctypes` SCM shim (`src/win_service.py`), running `server.py` via `build_server()`.
2. **Allowlisted request validation:** `server.py` verifies a single `Host` header (`127.0.0.1:<port>` or `localhost:<port>`), rejects `Origin` (`403`), matches `POST` paths and `allowed_query_params` against `/etc/llm-keygate/routes.json` (`0644`), and strips client auth and hop-by-hop headers.
3. **On-demand key injection:** For matched routes, `server.py` loads `/etc/llm-keygate/keys/<key_id>.key` (`0640 root:_keygate`), sets the configured `auth_header` and `auth_prefix`, and connects directly over TLS 1.2+ to port `443` while ignoring redirects and proxy environment variables.
4. **Bounded redaction:** Buffered routes (`20 MB` cap) and opt-in SSE routes (`50 MB` cap) scrub exact UTF-8 key bytes to `[REDACTED]` before writing headers or body chunks back to the caller.

### Optional Inner Wall: Per-Caller Bearer Auth (v1.4.0)

- **Outer Wall (default):** `127.0.0.1` loopback binding plus root-owned `/etc/llm-keygate/keys/` (`0640 root:_keygate`) blocks network exposure and prevents interactive processes from reading raw API keys.
- **Inner Wall (opt-in):** Adding `caller_token_file` to a route requires a matching `Authorization: Bearer <token>` header validated in constant time (`hmac.compare_digest`), failing closed with `401`, `403`, or `503`. Provision tokens with `scripts/enroll-caller.sh` on macOS/Linux (`0440 _keygate:<group>` inside a traverse-only `0711` directory) or `scripts/windows/enroll-caller.ps1` on Windows (elevated Administrator PowerShell, traverse-only `(X)` directory ACE and read-only `:R` token ACE under `%ProgramData%\llm-keygate\callers`) to isolate scheduled runners from interactive AI shells and browser-to-localhost requests.

![Local AI Proxy Security: Loopback + Caller Isolation](assets/loopback-caller-isolation.jpg)

*Caller token files are provisioned at `0440 _keygate:<group>` inside a traverse-only `0711` directory, while provider API keys in `keys/` use `0640 root:_keygate`; `llm-keygate` proxies HTTP LLM routes only.*

See [Two Defense Layers: Loopback Binding vs. Same-Host Caller Isolation](SECURITY.md#two-defense-layers-loopback-binding-vs-same-host-caller-isolation) and [References & Whitepapers](SECURITY.md#references--whitepapers) for residual bounds and primary-source references.

<details id="threat-model">
<summary>Route schema, CLI flags, environment variables, limits, and service hardening</summary>

### Route Schema (`/etc/llm-keygate/routes.json`; `%ProgramData%\llm-keygate\routes.json` on Windows)

| Field | Required | Default | Purpose |
|---|---|---|---|
| `port` | No | `4195` | Loopback listen port (`1024`–`65535`). |
| `routes.<id>.path` | Yes | — | Local `POST` path starting with `/v1/`. |
| `routes.<id>.upstream_host` | Yes | — | Lowercase HTTPS port `443` DNS host (rejects IP literals and `localhost`). |
| `routes.<id>.upstream_path` | Yes | — | Upstream request path starting with `/`. |
| `routes.<id>.auth_header` | Yes | — | `x-api-key`, `authorization`, `x-goog-api-key`, `api-key`, or `x-auth-token`. |
| `routes.<id>.auth_prefix` | Yes | — | Optional prefix before the credential (`""` or `"Bearer "`). |
| `routes.<id>.key_id` | No | `<route_id>` | Shared key file identifier across multiple routes. |
| `routes.<id>.stream` | No | `false` | Enables HTTP/1.1 chunked `text/event-stream` passthrough. |
| `routes.<id>.allowed_query_params` | No | `{}` | Exact parameter-to-value allowlist canonicalized via `urlencode`. |
| `routes.<id>.caller_token_file` | No | `none` | Safe `<name>.token` filename in `CALLER_DIR` or normalized absolute `.token` path (no `..` or control chars). |

Built-in presets in `examples/`: `routes.anthropic.json` (`/v1/anthropic`), `routes.multi-provider.json` (`/v1/anthropic`, `/v1/openai`, `/v1/gemini`, `/v1/openrouter`), `routes.claude-code.json` (`/v1/messages` with `stream: true` and `?beta=true`, plus `/v1/messages/count_tokens` sharing `key_id: "anthropic"`), and `routes.caller-auth.json` (`/v1/anthropic` protected by `caller_token_file: "my-service.token"`).

### CLI Flags, Environment Variables, and Headers

| Interface | Flag / Variable | Default | Behavior |
|---|---|---|---|
| `install.sh` | `--config <path>`, `--preflight-only` | `examples/routes.anthropic.json` | Installs custom `routes.json` (macOS or Linux) or runs clean-env preflight checks. |
| `set-key.sh` | `<key-id-or-route-id>` | Required | Prompts without echo and writes `<key_id>.key` (`0640 root:_keygate`). |
| `doctor.py` | `--all` \| `--intruder` \| `--foreign-route` \| `--trusted-health` \| `--python-chain` | Required | Runs `EACCES`/`PermissionError`, `403`, canary `/v1/canary/status`, and trusted Python chain checks. |
| `doctor.py` | `--port <n>`, `--config <path>`, `--canary-path <path>` | `/etc/llm-keygate/routes.json` | Overrides target port, config file, or canary file path. |
| `src/config.py` | `--validate` \| `--port` \| `--list-routes` \| `--list-keys` \| `--key-file` \| `--routes-for-key` | — | Validates `routes.json` and resolves deterministic key mappings. |
| `scripts/enroll-caller.sh` | `--caller`, `--group`, `--rotate`, `--caller-dir`, `--help` | `/etc/llm-keygate/callers` | Provisions or rotates 256-bit caller tokens (`0440 _keygate:<group>` in a `0711` dir) on macOS/Linux. |
| `scripts/windows/enroll-caller.ps1` | `-Caller <name> -Account <DOMAIN\User> [-CallerDir <path>] [-Rotate]` | `%ProgramData%\llm-keygate\callers` | Requires Administrator PowerShell; provisions or rotates 256-bit caller tokens locked with locale-independent SID `icacls /inheritance:r` (traverse-only `(X)` dir, read-only `:R` token file) on Windows. |
| `server.py` | `LLM_KEYGATE_CONFIG`, `LLM_KEYGATE_KEY_DIR` | `/etc/llm-keygate/...` (`%ProgramData%\llm-keygate\...` on Windows) | Overrides route configuration path or key directory. |
| `server.py` | `LLM_KEYGATE_CALLER_DIR` | `/etc/llm-keygate/callers` (`%ProgramData%\llm-keygate\callers` on Windows) | Overrides caller token directory for relative `caller_token_file` entries. |
| `doctor.py` / Client | `LLM_KEYGATE_PORT` | `4195` | Overrides target proxy port when `--port` is omitted. |
| Request Header | `X-Keygate-Timeout` | `60` | Sets upstream socket timeout in seconds (`1`–`300`). |

### Smuggling Guards, Operational Caps, and Service Hardening

- **Request and concurrency limits:** Rejects `Transfer-Encoding` (`400`), missing, duplicate, or non-integer `Content-Length` (`400`), and truncated bodies (`400`). Caps request bodies at `10 MB` (`413`), buffered responses at `20 MB` (`502`), SSE streams at `50 MB`, client socket reads at `30s`, and concurrency at `16` threads (`503`).
- **Cross-chunk SSE redaction:** Streaming routes hold a rolling `len(key_bytes) - 1` overlap buffer so keys split across chunks are replaced with `[REDACTED]`. Stream caps or timeouts abort immediately without flushing held tail bytes.
- **macOS (`launchd`) hardening:** `com.devttyac.llm-keygate` runs `/usr/bin/python3 -I -B /usr/local/libexec/llm-keygate/server.py` as `_keygate:_keygate` with `RunAtLoad` and `KeepAlive`, after clean-env (`env -i bash --noprofile --norc`), symlink refusal, `root:wheel` Python chain verification, and `sudo -k` cleanup.
- **Linux (`systemd`) hardening:** `llm-keygate.service` enforces `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `UMask=0077`, `ReadOnlyPaths=/etc/llm-keygate /usr/local/libexec/llm-keygate`, and `journald` logging.
- **Windows Service hardening (`NT SERVICE\llm-keygate`):** `src/win_service.py` wraps `advapi32.dll` via pure-stdlib `ctypes` (no `pywin32` or NSSM) with monotonic `SERVICE_STOP_PENDING` checkpoints, console-less `sys.stdout is None` safety, and `--check-types`. PowerShell scripts enforce `#Requires -RunAsAdministrator`, lock directories and files with locale-independent SID `icacls /inheritance:r` (`*S-1-5-18`, `*S-1-5-32-544`, read-only `NT SERVICE\llm-keygate`), reject `%LOCALAPPDATA%` / `WindowsApps` interpreters and verify full reparse-point, owner SID, and DACL write-denial chains (`Assert-SafePythonInterpreter`, mirrored by `doctor.py --python-chain`), and validate/reset destination ownership (`Assert-DestinationSafe`). `read_key()` refuses symlinks, non-regular files, and NTFS reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`), using `O_NOFOLLOW` on POSIX while relying on locked `%ProgramData%\llm-keygate\keys\` NTFS ACLs on Windows. Native Windows behavior is verified on GitHub Actions `windows-latest` CI; live physical Windows workstation smoke-testing remains pending (`W2`).
- **Per-caller Bearer auth (`caller_token_file`, `v1.4.0`):** When configured on a route, `server.py` enforces regular-file and non-reparse-point checks (`O_NOFOLLOW | O_NONBLOCK` on POSIX; locked `%ProgramData%\llm-keygate\callers\` NTFS ACLs on Windows where stdlib lacks `O_NOFOLLOW`), requires at least `32` printable ASCII characters, and fails closed with `503 caller_auth_unavailable` if missing, unreadable, or invalid. Missing or malformed `Authorization` headers return `401` (`WWW-Authenticate: Bearer`), token mismatches fail `hmac.compare_digest` with `403`, and the caller's `Authorization` header is never forwarded upstream. Routes omitting `caller_token_file` remain backwards-compatible.
- **Accepted limits (`L1`–`L9`, `W1`–`W2`):** Prevents raw credential theft by default, not authorized local route consumption when `caller_token_file` is omitted (`L1`), `root`/Administrator compromise (`L2`), or malicious `sudo`/UAC elevation approval (`L3`). Per-client localhost auth is opt-in via `caller_token_file` and isolates distinct OS accounts/groups rather than processes sharing the same UID/group (`L7`). On Windows, DPAPI encryption is deferred (`W1`) and live physical workstation smoke-testing remains pending (`W2`). See [SECURITY.md](SECURITY.md) for the full list.

</details>

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and run the full CI verification suite (`verify`, `verify-linux`, `verify-linux-e2e`, and `verify-windows` in [.github/workflows/ci.yml](.github/workflows/ci.yml)) before opening a pull request:

```bash
/usr/bin/python3 -I -m py_compile src/config.py src/server.py src/doctor.py src/win_service.py examples/client_example.py
/usr/bin/python3 -I -B src/win_service.py --check-types
/usr/bin/python3 -I src/config.py --validate examples/routes.anthropic.json
/usr/bin/python3 -I src/config.py --validate examples/routes.multi-provider.json
/usr/bin/python3 -I src/config.py --validate examples/routes.claude-code.json
/usr/bin/python3 -I src/config.py --validate examples/routes.caller-auth.json
/bin/bash -n scripts/install.sh scripts/set-key.sh scripts/uninstall.sh scripts/enroll-caller.sh scripts/linux/install.sh scripts/linux/set-key.sh scripts/linux/uninstall.sh
shellcheck scripts/install.sh scripts/set-key.sh scripts/uninstall.sh scripts/linux/install.sh scripts/linux/set-key.sh scripts/linux/uninstall.sh
python3 -m venv .venv && .venv/bin/pip install pytest==8.3.5 && .venv/bin/pytest -q tests/
```

## License

Released under the [MIT License](LICENSE).

## Security

Read [SECURITY.md](SECURITY.md) for the complete threat model, accepted limits (`L1`–`L9`, `W1`–`W2`), and private vulnerability reporting instructions. For `v1.4.0` caller-isolation guidance and background reading, see [Two Defense Layers: Loopback Binding vs. Same-Host Caller Isolation](SECURITY.md#two-defense-layers-loopback-binding-vs-same-host-caller-isolation), [References & Whitepapers](SECURITY.md#references--whitepapers), and [CHANGELOG.md](CHANGELOG.md).

<!-- readme-craft:style=blueprint-spec palette=fintech-navy-slate layout=left-aligned diagram=3-zone-architecture -->

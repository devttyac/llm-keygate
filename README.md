<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="llm-keygate overview showing local AI agents sending keyless requests through an isolated local proxy that injects real API keys over encrypted HTTPS and scrubs secrets from replies" src="assets/hero-light.svg" width="840">
</picture>

# llm-keygate

**Protect LLM API keys from prompt injections and rogue scripts—let local AI agents send keyless model requests while raw credentials stay locked outside your user session.**

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/devttyac/llm-keygate/ci.yml?branch=main)](.github/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/devttyac/llm-keygate)](https://github.com/devttyac/llm-keygate/releases)
[![Python](https://img.shields.io/badge/python-3.9%2B%20stdlib-blue.svg)](#quick-start)

[Demo](#above-the-fold-demo) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Security](SECURITY.md) · [Contributing](#contributing)

</div>

---

## Above-the-Fold Demo

![Terminal demo showing blocked direct key reads, passing local isolation self-checks, and keyless status verification](assets/demo.gif)

*Caption: Blocked direct key file reads, passing local isolation self-checks (`doctor.py --all`), and keyless canary status verification — reproduce with [assets/demo.tape](assets/demo.tape).*

---

## Why llm-keygate?

Workstation developers commonly store LLM provider API keys in shell environment variables, local configuration files, or broad desktop keychains. Any prompt injection, compromised dependency, or rogue script executing inside your interactive session can read and exfiltrate those raw credentials silently.

`llm-keygate` removes live API keys from your user workspace and locks them behind a separate, unprivileged operating-system account. Local coding agents and scripts send keyless requests through a local gateway that attaches credentials only on approved routes and strips any echoed keys from returned responses. You keep full local workflow speed while preventing raw credential theft.

---

## Key Features

| Feature | What It Does | Why It Matters |
|---|---|---|
| **OS-Account Key Isolation** | Stores provider credentials under an unprivileged system account that your interactive user session cannot read, list, or modify. | Blocks local AI agents, untrusted packages, and injected shell commands from reading raw secrets. |
| **Keyless Local Gateway** | Accepts unauthenticated local requests, injects the matching credential in flight, and forwards traffic only to pre-approved providers. | Eliminates API keys from environment variables, shell profiles, and project directories. |
| **Response Secret Redaction** | Scans both standard and streaming responses and replaces any echoed key text before output reaches the caller. | Prevents upstream error payloads or reflected headers from leaking credentials into agent logs. |
| **Built-In Isolation Audit** | Tests that your user account cannot read stored keys, unregistered routes fail closed, and the system runtime remains untampered. | Gives operators an immediate pass-or-fail verification of security boundaries after installation. |
| **Zero-Dependency Runtime** | Runs entirely on the standard system Python runtime across macOS and Linux with no third-party packages. | Minimizes supply-chain attack surface and simplifies workstation audits. |

---

## Quick Start

Deploy and verify `llm-keygate` on macOS or Linux in three steps:

```bash
# 1. Install the service and route config (macOS; use ./scripts/linux/install.sh on Linux)
/usr/bin/env -i /bin/bash --noprofile --norc ./scripts/install.sh

# 2. Store a provider API key interactively via hidden prompt
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/set-key.sh anthropic

# 3. Verify isolation boundaries and send a keyless sample request
/usr/bin/python3 -I /usr/local/libexec/llm-keygate/doctor.py --all
/usr/bin/python3 -I examples/client_example.py
```

- **Linux:** Substitute `./scripts/linux/install.sh` in step 1.
- **Claude Code preset:** Pass `--config ./examples/routes.claude-code.json` to expose `/v1/messages` (`?beta=true`, streaming) and `/v1/messages/count_tokens` sharing `key_id: "anthropic"`. `examples/client_example.py` targets `http://127.0.0.1:4195/v1/anthropic` (default `examples/routes.anthropic.json`) and ignores ambient proxy variables via `ProxyHandler({})`.
- **Rotation and removal:** Re-run `set-key.sh` to rotate keys, or run `/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/uninstall.sh` to remove the service, keys, and `_keygate` account.

Expected `doctor.py --all` output (`root:wheel` on macOS; `root:root` on Linux):

```text
== llm-keygate doctor (--all)
  [1/4] --intruder       BLOCKED: READ-DENIED
  [2/4] --foreign-route  BLOCKED: refused
  [3/4] --trusted-health PASS: present
  [4/4] python-chain     PASS: root:wheel
RESULT: PASS
```

---

## Architecture

```mermaid
graph LR
  accDescr: Local agent or script sends keyless requests to the localhost proxy in src/server.py as _keygate, which enforces route validation in src/config.py and reads 0640 key files from the key store before calling the upstream LLM provider and returning replies through the response secret scrubber.
  Agent["Local Agent / Script"] -->|"Keyless request"| Proxy["Localhost Proxy (src/server.py)"]
  Proxy --> RouteCheck["Route Validation (src/config.py)"]
  Proxy --> KeyStore["0640 Key Store (_keygate)"]
  RouteCheck --> Upstream["Upstream LLM Provider"]
  KeyStore --> Upstream
  Upstream --> Scrubber["Response Secret Scrubber"]
  Scrubber -->|"Redacted reply"| Agent
```

*Keyless local requests pass route validation and OS-isolated key injection in transit, and replies return through the response secret scrubber.*

1. **OS boundary:** The installer provisions `_keygate` and runs `/usr/bin/python3 -I -B /usr/local/libexec/llm-keygate/server.py` under `launchd` (`com.devttyac.llm-keygate`) or hardened `systemd` (`llm-keygate.service`).
2. **Locked key store:** `set-key.sh` writes keys to `/etc/llm-keygate/keys/<key_id>.key` (`0640 root:_keygate`) inside `0750 root:_keygate`, returning `EACCES` to interactive user processes.
3. **Allowlisted routing:** `server.py` binds `127.0.0.1:4195`, pins `Host`, rejects `Origin`, matches `POST` paths and `allowed_query_params` against `/etc/llm-keygate/routes.json` (`0644`), and strips client auth and hop-by-hop headers.
4. **Direct TLS and redaction:** `server.py` loads keys on demand, opens direct TLS 1.2+ connections to port `443` (ignoring redirects and proxy env vars), and replaces key bytes with `[REDACTED]`.

<details>
<summary>Configuration, routes, CLI flags, and environment variables</summary>

### Route Schema (`/etc/llm-keygate/routes.json`)

| Field | Required | Default | Purpose |
|---|---|---|---|
| `port` | No | `4195` | Localhost listen port (`1024`–`65535`). |
| `routes.<id>.path` | Yes | — | Local `POST` path starting with `/v1/`. |
| `routes.<id>.upstream_host` | Yes | — | Lowercase HTTPS `443` DNS host (rejects IPs and `localhost`). |
| `routes.<id>.upstream_path` | Yes | — | Upstream path starting with `/`. |
| `routes.<id>.auth_header` | Yes | — | `x-api-key`, `authorization`, `x-goog-api-key`, `api-key`, or `x-auth-token`. |
| `routes.<id>.auth_prefix` | Yes | — | Prefix prepended to the key (`""` or `"Bearer "`). |
| `routes.<id>.key_id` | No | `<route_id>` | Shared key file identifier across routes. |
| `routes.<id>.stream` | No | `false` | Enables SSE chunked streaming (`text/event-stream`). |
| `routes.<id>.allowed_query_params` | No | `{}` | Exact query parameter allowlist, sorted and canonicalized. |

### Example Presets (`examples/`)

| File | Local Paths | Purpose |
|---|---|---|
| `examples/routes.anthropic.json` | `/v1/anthropic` | Default Anthropic route matching `examples/client_example.py`. |
| `examples/routes.multi-provider.json` | `/v1/anthropic`, `/v1/openai`, `/v1/gemini`, `/v1/openrouter` | Multi-provider routing preset. |
| `examples/routes.claude-code.json` | `/v1/messages`, `/v1/messages/count_tokens` | Claude Code preset (`stream: true`, `?beta=true`, `key_id: "anthropic"`). |

### CLI Flags and Environment Variables

| Interface | Flag / Variable | Default | Behavior |
|---|---|---|---|
| `install.sh` | `--config <path>`, `--preflight-only` | `examples/routes.anthropic.json` | Installs custom `routes.json` (macOS/Linux) or runs dry preflight checks. |
| `set-key.sh` | `<key-id-or-route-id>` | Required | Prompts without echo and writes `<key_id>.key` (`0640 root:_keygate`). |
| `doctor.py` | `--all` \| `--intruder` \| `--foreign-route` \| `--trusted-health` | Required | Tests key `EACCES`, `403` on unknown routes, canary, and root Python chain. |
| `doctor.py` | `--port <n>`, `--config <path>`, `--canary-path <path>` | `/etc/llm-keygate/routes.json` | Overrides target port, route config, or canary file path. |
| `src/config.py` | `--validate <file>` \| `--port <file>` \| `--list-routes <file>` \| `--list-keys <file>` \| `--key-file <file> <id>` \| `--routes-for-key <file> <id>` | — | Validates configs and resolves route-to-key mappings. |
| `server.py` | `LLM_KEYGATE_CONFIG`, `LLM_KEYGATE_KEY_DIR` | `/etc/llm-keygate/...` | Overrides route config path or key directory. |
| `doctor.py` / Client | `LLM_KEYGATE_PORT` | `4195` | Overrides proxy port when `--port` is omitted. |
| Request Header | `X-Keygate-Timeout` | `60` | Upstream timeout in seconds (`1`–`300`). |

</details>

<details>
<summary>Threat model and engineering safeguards</summary>

1. **OS DAC isolation:** `0750 root:_keygate` key directory and `0640` key files block interactive users without env exports or broad Keychain ACLs.
2. **SSRF and browser guards:** Enforces lowercase DNS hostnames on port `443`, strips client auth headers, forwards safe allowlisted headers only, rejects `Origin` (`403`), pins `Host`, and disables redirects and proxy env vars.
3. **Smuggling and caps:** Rejects `Transfer-Encoding` (`400`) and invalid `Content-Length` (`400`); caps requests at `10 MB`, buffered replies at `20 MB`, SSE streams at `50 MB`, reads at `30s`, and concurrency at `16` (`503`).
4. **Streaming redaction:** SSE routes (`stream: true`) redact keys across chunk boundaries with a rolling `len(key_bytes) - 1` buffer and abort without flushing held tail bytes on cap or timeout.
5. **Hardened lifecycle:** Scripts require `env -i bash --noprofile --norc`, refuse symlinks, verify `root:wheel`/`root:root` Python chains, call `sudo -k`, and apply strict Linux `systemd` sandboxing (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `MemoryDenyWriteExecute=yes`).
6. **Accepted limits (`L1`–`L9`):** Prevents raw key theft, not authorized local quota use (`L1`), `root` compromise (`L2`), or malicious `sudo` approval (`L3`). See [SECURITY.md](SECURITY.md).

</details>

---

## FAQ

<details>
<summary>Why is macOS Keychain alone insufficient for ad-hoc CLI scripts?</summary>

Keychain ACLs bind to signed apps. Unsigned scripts using `/usr/bin/python3` trigger repeated prompts unless granted blanket access, letting any session process extract the secret. Isolating keys under `_keygate` removes credentials from user processes.

</details>

<details>
<summary>How do multiple endpoints share one provider key?</summary>

Set a shared `"key_id"` in `routes.json`, as in `examples/routes.claude-code.json` (`key_id: "anthropic"`).

</details>

<details>
<summary>What threats remain out of scope?</summary>

Local processes can still call configured routes (`L1`), and `root` or approved `sudo` compromises bypass isolation (`L2`, `L3`). See [SECURITY.md](SECURITY.md).

</details>

---

## Contributing

1. Fork the repository and create a feature branch (`git checkout -b feat/your-change`).
2. Run Python compilation, route validation, shell linting, and the test suite:

```bash
/usr/bin/python3 -I -m py_compile src/config.py src/server.py src/doctor.py examples/client_example.py
/usr/bin/python3 -I src/config.py --validate examples/routes.anthropic.json
/usr/bin/python3 -I src/config.py --validate examples/routes.multi-provider.json
/usr/bin/python3 -I src/config.py --validate examples/routes.claude-code.json
/bin/bash -n scripts/install.sh scripts/set-key.sh scripts/uninstall.sh scripts/linux/install.sh scripts/linux/set-key.sh scripts/linux/uninstall.sh
shellcheck scripts/install.sh scripts/set-key.sh scripts/uninstall.sh scripts/linux/install.sh scripts/linux/set-key.sh scripts/linux/uninstall.sh
python3 -m venv .venv && .venv/bin/pip install pytest==8.3.5 && .venv/bin/pytest -q tests/
```

3. Open a pull request describing the change, preserved security invariants, and observed test results (see [CONTRIBUTING.md](CONTRIBUTING.md)).

---

## License

Released under the [MIT License](LICENSE).

---

## Security

`llm-keygate` enforces `_keygate` OS-user isolation, localhost HTTP-to-HTTPS allowlisting, and response redaction on macOS and Linux within documented limits (`L1`–`L9`). Read [SECURITY.md](SECURITY.md) for the full threat model and private vulnerability reporting.

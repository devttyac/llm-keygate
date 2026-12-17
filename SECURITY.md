# Security Policy & Threat Model

## Security Objective

`llm-keygate` isolates LLM provider API keys from the interactive macOS or Linux user account (and all AI coding agents, CLI tools, and scripts running under that account) using Layer 1 OS discretionary access control (DAC) and a hardened localhost reverse proxy running under a dedicated unprivileged system user (`_keygate`).

---

## Threat Model

### In Scope (Defended)

1. **Direct key exfiltration by interactive user or AI agents:** `/etc/llm-keygate/keys` is `0750 root:_keygate` and each key file is `0640 root:_keygate`. Processes running as the interactive user receive `EACCES` on read, directory listing, modification, or deletion.
2. **Environment variable scraping:** API keys are never exported into shell profiles, `.env` files, or child process environments.
3. **SSRF and arbitrary credential forwarding:** `routes.json` is `root:wheel 0644`. Only exact configured `POST` paths are forwarded, and only to strictly validated HTTPS port 443 hostnames (no IP literals, no `localhost`, no redirects, no env proxy).
4. **Header injection and auth override:** Only an explicit allowlist of safe request headers is forwarded. Any client-supplied header matching the route's `auth_header` and all hop-by-hop headers are stripped before injecting the real key.
5. **Browser CSRF and DNS rebinding:** Requests containing an `Origin` header are rejected (`403`). Only a single `Host` header matching `127.0.0.1:<port>` or `localhost:<port>` is accepted.
6. **HTTP request smuggling and DoS:** `Transfer-Encoding` is rejected (`400`); missing, duplicate, negative, or non-integer `Content-Length` is rejected (`400`); truncated bodies are rejected (`400`); request bodies are capped at 10 MB (`413`), response bodies at 20 MB (`502`), client sockets time out after 30s, and concurrent handler threads are capped at 16 (`503` on saturation).
7. **Key reflection in responses or logs:** Exact key bytes are replaced with `[REDACTED]` in upstream response bodies and headers (with `Content-Length` recalculated). Logs record route, status, and byte counts only — never keys or request/response bodies.
8. **Interpreter and installer tampering:** The LaunchDaemon executes Apple's `root:wheel` `/usr/bin/python3 -I -B`. Lifecycle scripts require clean-environment invocation (`env -i bash --noprofile --norc`), refuse symlinks, verify `root:wheel` across `/usr/bin/python3`'s symlink chain, stage files in `root`-owned `0700` temp directories, and revoke cached `sudo` credentials on exit (`sudo -k`).

---

## Accepted Limits (`L1`–`L9`)

`llm-keygate` intentionally does not claim to solve every threat class. Understand these nine accepted limits before deploying:

- **L1 — Authorized API usage (confused deputy):** Any local process under your user account can call `127.0.0.1:4195` on configured routes and spend API quota. `llm-keygate` prevents *key theft* (exfiltrating the raw secret for off-machine or arbitrary-endpoint abuse), not *authorized proxy consumption*. Pair with provider spending limits.
- **L2 — Root compromise:** If an attacker obtains `root` on the host, OS user isolation is defeated. Never run AI agents with `sudo` or passwordless `sudo`.
- **L3 — Same-host `sudo` social engineering:** If a user approves a malicious `sudo` prompt, the attacker can read `/etc/llm-keygate/keys`. Always verify file fingerprints before entering your `sudo` password.
- **L4 — Unencrypted loopback traffic:** Client-to-proxy traffic on `127.0.0.1` is plain HTTP (containing prompts and responses, never API keys) and never leaves the host's loopback interface. Passive loopback sniffing requires `root` (already covered by L2). Two non-root local risks remain on plaintext loopback TCP: (1) third-party clients that honor ambient `HTTP_PROXY`/`ALL_PROXY` variables can have prompts redirected to another local/remote proxy unless `NO_PROXY=127.0.0.1,localhost` is set (or proxy lookup is disabled, as in `examples/client_example.py`), and (2) if the daemon is stopped, an unprivileged local process can bind the unprivileged port (`4195`) and impersonate the proxy without TLS server authentication.
- **L5 — Bounded streaming & response redaction:** Buffered routes (`stream: false`, default) cap responses at 20 MB. Opt-in SSE routes (`stream: true`) stream via HTTP/1.1 chunked encoding with a rolling overlap buffer (`len(key_bytes) - 1`) to redact keys even across chunk boundaries, capped at 50 MB (`MAX_STREAM_BYTES`) and per-read timeouts; mid-stream cap or timeout aborts the connection without emitting the held overlap tail or terminating chunk.
- **L6 — Partial/encoded key reflection:** Redaction strips the exact raw key string. If an upstream API transforms or partially truncates a key before echoing it back, raw byte matching will not catch the transformed substring.
- **L7 — No per-client authentication on localhost:** Any local user on the same macOS machine can reach `127.0.0.1:4195`. `llm-keygate` is designed for single-user developer workstations, not multi-tenant shared hosts.
- **L8 — Interactive Terminal startup files:** Running `install.sh` or `set-key.sh` via `env -i bash --noprofile --norc` avoids shell profile injection, but the scripts still display parent process info and `~/.zshrc`/`~/.zprofile` timestamps so the operator can verify the Terminal session itself was not tampered with.
- **L9 — Platform scope (`v1.2`):** Supports macOS (`launchd` + `dscl`) and Linux (`systemd` + `useradd`). On Linux, `llm-keygate.service` adds defense-in-depth `systemd` sandboxing (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `UMask=0077`, `journald` logging); Windows is not supported.

---

## Why macOS Keychain Alone Is Insufficient for Ad-Hoc CLI Tools

macOS Keychain ACLs bind secret access to code-signed application identities (Team ID / CDHash). For ad-hoc Python scripts, shell pipelines, and unsigned developer binaries:

1. **Per-binary prompt fatigue or overly broad ACLs:** Either the user gets prompted repeatedly for every script/interpreter invocation, or they grant `/usr/bin/security` or `/usr/bin/python3` blanket "Always Allow" access — at which point *any* AI agent or script running `security find-generic-password` can extract the raw key silently.
2. **Same-user process boundary:** Keychain items unlocked in the login session are accessible to any authorized binary running as the interactive user. Once extracted into a variable or pipe, the secret lives in user-owned memory and environment.

By placing keys under a separate OS user (`_keygate`) behind a narrow localhost HTTP interface, `llm-keygate` avoids both blanket Keychain ACLs and raw secret exposure to user-space processes.

---

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories on `https://github.com/devttyac/llm-keygate/security/advisories/new`. Include:
- Affected file(s) and commit SHA or release tag.
- Minimal reproduction steps or proof of concept.
- Impact assessment relative to the threat model above.

You can expect an acknowledgement within 72 hours.

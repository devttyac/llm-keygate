# Security Policy & Threat Model

## Security Objective

`llm-keygate` isolates LLM provider API keys from interactive macOS, Linux, or Windows user accounts (and all AI coding agents, CLI tools, and scripts running under those accounts) using Layer 1 OS discretionary access control (DAC) and a hardened localhost reverse proxy running under a dedicated unprivileged system identity (`_keygate` on macOS/Linux, `NT SERVICE\llm-keygate` on Windows).

---

## Threat Model

### In Scope (Defended)

1. **Direct key exfiltration by interactive user or AI agents:** On macOS/Linux, `/etc/llm-keygate/keys` is `0750 root:_keygate` and each key file is `0640 root:_keygate`, so interactive users receive `EACCES` on read, directory listing, modification, or deletion. On Windows, `%ProgramData%\llm-keygate\keys` and each `<key_id>.key` file are owned by `Administrators` (`*S-1-5-32-544`) and locked via `icacls /inheritance:r` to `SYSTEM` (`*S-1-5-18`), `Administrators` (`*S-1-5-32-544`), and read-only `NT SERVICE\llm-keygate`, so interactive users receive `PermissionError` (Access Denied) on read, directory listing, modification, or deletion. `read_key()` also refuses symlinks (`O_NOFOLLOW` on POSIX), non-regular files, and NTFS reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
2. **Environment variable scraping:** API keys are never exported into shell profiles, `.env` files, or child process environments.
3. **SSRF and arbitrary credential forwarding:** `routes.json` is `root:wheel 0644` (macOS) or `root:root 0644` (Linux). On Windows, `%ProgramData%\llm-keygate\routes.json` (and its parent `%ProgramData%\llm-keygate\`) are owned by `Administrators` (`*S-1-5-32-544`) and locked via `icacls /inheritance:r` (read-only to `NT SERVICE\llm-keygate`). Only exact configured `POST` paths are forwarded, and only to strictly validated HTTPS port 443 hostnames (no IP literals, no `localhost`, no redirects, no env proxy).
4. **Header injection and auth override:** Only an explicit allowlist of safe request headers is forwarded. Any client-supplied header matching the route's `auth_header` and all hop-by-hop headers are stripped before injecting the real key.
5. **Browser CSRF and DNS rebinding:** Requests containing an `Origin` header are rejected (`403`). Only a single `Host` header matching `127.0.0.1:<port>` or `localhost:<port>` is accepted.
6. **HTTP request smuggling and DoS:** `Transfer-Encoding` is rejected (`400`); missing, duplicate, negative, or non-integer `Content-Length` is rejected (`400`); truncated bodies are rejected (`400`); request bodies are capped at 10 MB (`413`), response bodies at 20 MB (`502`), client sockets time out after 30s, and concurrent handler threads are capped at 16 (`503` on saturation).
7. **Key reflection in responses or logs:** Exact key bytes are replaced with `[REDACTED]` in upstream response bodies and headers (with `Content-Length` recalculated). Logs record route, status, and byte counts only — never keys or request/response bodies.
8. **Interpreter and installer tampering:** On macOS/Linux, the service executes OS-owned `/usr/bin/python3 -I -B`; lifecycle scripts require clean-environment invocation (`env -i bash --noprofile --norc`), refuse symlinks, verify `root:wheel` (macOS) or `root:root` (Linux) across `/usr/bin/python3`'s symlink chain, stage files in `root`-owned `0700` temp directories, and revoke cached `sudo` credentials on exit (`sudo -k`). On Windows, the service executes a validated system-wide `python.exe -I -B` via a quoted `binPath=` from read-only `C:\Program Files\llm-keygate\`; `scripts/windows/*.ps1` enforce `#Requires -RunAsAdministrator`; `install.ps1` and `set-key.ps1` reject `%LOCALAPPDATA%` and `WindowsApps` interpreters and verify reparse-point chains across every path component plus trusted owner SIDs (`Administrators`/`SYSTEM`/`TrustedInstaller`) and absence of untrusted write ACEs across every non-root path component (`Assert-SafePythonInterpreter`); `install.ps1` also verifies and resets destination ownership (`Assert-DestinationSafe` with `/setowner *S-1-5-32-544`) and displays SHA-256 fingerprints (`Get-FileHash`) before installing; and `set-key.ps1` resolves the active service interpreter via `sc.exe qc`.

---

## Accepted Limits (`L1`–`L9`)

`llm-keygate` intentionally does not claim to solve every threat class. Understand these nine accepted limits before deploying:

- **L1 — Authorized API usage (confused deputy):** Without opt-in `caller_token_file`, any local process under your user account can call `127.0.0.1:4195` on configured routes and spend API quota. `llm-keygate` prevents *key theft* (exfiltrating the raw secret for off-machine or arbitrary-endpoint abuse) by default, not *authorized proxy consumption*. Starting in `v1.4.0`, setting `caller_token_file` per route adds an inner caller-authentication wall (`401`/`403` on missing or invalid Bearer tokens, `503` fail-closed if the token file is unavailable). Always pair with provider spending limits.
- **L2 — Root or Administrator/SYSTEM compromise:** If an attacker obtains `root` (macOS/Linux) or `Administrator`/`SYSTEM` (Windows) on the host, OS identity isolation is defeated. Never run AI agents with `sudo`, passwordless `sudo`, or an elevated Windows Administrator shell.
- **L3 — Same-host `sudo` or Administrator elevation social engineering:** Installs and upgrades trust reviewed code approved at `sudo` or Windows UAC Administrator elevation. Always verify reported SHA-256 fingerprints before approving `install.sh` or `install.ps1`.
- **L4 — Unencrypted loopback traffic:** Client-to-proxy traffic on `127.0.0.1` is plain HTTP (containing prompts and responses, never API keys) and never leaves the host's loopback interface. Passive loopback sniffing requires `root` (already covered by L2). Two non-root local risks remain on plaintext loopback TCP: (1) third-party clients that honor ambient `HTTP_PROXY`/`ALL_PROXY` variables can have prompts redirected to another local/remote proxy unless `NO_PROXY=127.0.0.1,localhost` is set (or proxy lookup is disabled, as in `examples/client_example.py`), and (2) if the daemon is stopped, an unprivileged local process can bind the unprivileged port (`4195`) and impersonate the proxy without TLS server authentication — which can also capture opt-in caller Bearer tokens sent by clients (never send caller tokens to `/health`).
- **L5 — Bounded streaming & response redaction:** Buffered routes (`stream: false`, default) cap responses at 20 MB. Opt-in SSE routes (`stream: true`) stream via HTTP/1.1 chunked encoding with a rolling overlap buffer (`len(key_bytes) - 1`) to redact keys even across chunk boundaries, capped at 50 MB (`MAX_STREAM_BYTES`) and per-read timeouts; mid-stream cap or timeout aborts the connection without emitting the held overlap tail or terminating chunk.
- **L6 — Partial/encoded key reflection:** Redaction strips the exact raw key string. If an upstream API transforms or partially truncates a key before echoing it back, raw byte matching will not catch the transformed substring.
- **L7 — Per-client authentication on localhost is opt-in:** By default, any local user on the same machine can reach `127.0.0.1:4195`, because `llm-keygate` targets single-user developer workstations (`_keygate` DAC on macOS/Linux, locked `NT SERVICE\llm-keygate` NTFS ACLs on Windows). Starting in `v1.4.0`, routes that configure `caller_token_file` require a valid `Authorization: Bearer <token>` scoped by OS group permissions (`0440 _keygate:<group>` in a `0711` directory). Interactive sessions sharing the same UID/group as an enrolled caller cannot be separated without a dedicated OS account/group.
- **L8 — Interactive elevation session hygiene:** On macOS/Linux, running `install.sh` or `set-key.sh` via `env -i bash --noprofile --norc` avoids shell profile injection while displaying parent process info and `~/.zshrc`/`~/.zprofile` timestamps so the operator can verify the Terminal session itself was not tampered with. On Windows, `scripts/windows/*.ps1` enforce `#Requires -RunAsAdministrator`, reject `%LOCALAPPDATA%` / `WindowsApps` Python interpreters, read secrets via `Read-Host -AsSecureString`, zero and free the unmanaged buffer via `Marshal::ZeroFreeBSTR`, and call `$secureInput.Dispose()` in `finally`.
- **L9 — Platform scope (`v1.3`):** Supports macOS (`launchd` + `dscl`), Linux (`systemd` + `useradd`), and Windows (`NT SERVICE\llm-keygate` + NTFS ACLs). On Linux, `llm-keygate.service` adds defense-in-depth `systemd` sandboxing (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `UMask=0077`, `journald` logging).

---

## Two Defense Layers: Loopback Binding vs. Same-Host Caller Isolation

![Local AI Proxy Security: Loopback + Caller Isolation](assets/loopback-caller-isolation.jpg)

1. **Outer Wall (default, already enforced):** `llm-keygate` binds strictly to `127.0.0.1` and stores provider credentials in root/Administrator-owned key storage (`/etc/llm-keygate/keys/`, `0750`/`0640 root:_keygate` on POSIX; locked NTFS ACLs on Windows). This prevents beyond-loopback exposure (`0.0.0.0`/LAN/internet) and blocks interactive processes from reading raw API keys.
2. **Inner Wall (opt-in, `v1.4.0`):** Adding `"caller_token_file": "<name>.token"` to a route enables fail-closed, per-caller Bearer authentication. Provision tokens with `scripts/enroll-caller.sh` on macOS/Linux (`0440 _keygate:<group>` inside a traverse-only `0711` directory) or `scripts/windows/enroll-caller.ps1` on Windows (locked NTFS ACLs granting traverse-only `(X)` on `%ProgramData%\llm-keygate\callers\` and read-only `:R` on `<name>.token` to `NT SERVICE\llm-keygate` and the enrolled caller SID). The server reads tokens with safe non-symlink opens (`O_NOFOLLOW | O_NONBLOCK`, minimum 32 printable ASCII characters), rejects missing or malformed `Authorization` headers with `401` (`WWW-Authenticate: Bearer`), rejects mismatches via constant-time `hmac.compare_digest` with `403`, fails closed with `503` if the token file is unreadable/invalid, and never forwards the caller's `Authorization` header upstream.

**Residual bounds:** Loopback traffic remains plain HTTP unless TLS or a Unix domain socket is added (`L4`). In addition, `caller_token_file` isolates distinct OS accounts/groups; interactive AI coding sessions or scripts sharing the same UID/group as the enrolled caller can still read that caller's token file unless the caller runs under its own dedicated OS identity. On Windows, the lack of stdlib `O_NOFOLLOW` applies to `caller_token_file` as well (relying on locked NTFS ACLs to prevent symlink/reparse swaps between `lstat` and `open`), and on POSIX, assigning token ownership to the daemon UID (`0440 _keygate:<group>`) trades strict root-only ownership for unprivileged daemon readability (a compromised daemon could modify caller tokens as well as read keys).

### References & Whitepapers

- Norm Hardy (1988), *"The Confused Deputy (or why capabilities might have been invented)"*, *ACM SIGOPS Operating Systems Review* 22(4), pp. 36–38 — https://doi.org/10.1145/54289.871709
- MITRE `CWE-441` — Unintended Proxy or Intermediary / "Confused Deputy" — https://cwe.mitre.org/data/definitions/441.html
- MITRE `CWE-306` — Missing Authentication for Critical Function — https://cwe.mitre.org/data/definitions/306.html
- Debenedetti et al. (2025), *"Defeating Prompt Injections by Design (CaMeL)"* — https://arxiv.org/abs/2503.18813
- OWASP GenAI Security Project — Top 10 for Agentic Applications (`ASI03`: Identity and Privilege Abuse) — https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/

---

## Windows Isolation & Accepted Limits (`W1`–`W2`)

On Windows, `llm-keygate` runs as a native Windows Service under the virtual service account `NT SERVICE\llm-keygate` via a pure-stdlib `ctypes` Service Control Manager shim (`src/win_service.py`). Runtime binaries in `C:\Program Files\llm-keygate\` are read-only to non-administrators and the service account. `%ProgramData%\llm-keygate\`, `routes.json`, and `keys\` are locked with `icacls /inheritance:r` granting access exclusively to `SYSTEM` (`*S-1-5-18`), `Administrators` (`*S-1-5-32-544`), and read-only access to `NT SERVICE\llm-keygate`. `read_key()` in `src/server.py` refuses NTFS reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) alongside symlinks and non-regular files; because Python stdlib on `win32` lacks `O_NOFOLLOW`, this `lstat`-to-open check relies on locked `%ProgramData%\llm-keygate\keys\` NTFS ACLs to prevent symlink or reparse swaps between check and open. `src/doctor.py --python-chain` verifies the registered service `binPath`, owner SID (`Administrators`/`SYSTEM`/`TrustedInstaller`) on every non-root chain component, reparse-point chain, and DACL `ACCESS_ALLOWED_ACE` entries via `GetNamedSecurityInfoW` + `GetAce` (denying write/modify/full/delete/delete-child/DAC/owner masks to `Users`, `Authenticated Users`, `Everyone`, and `INTERACTIVE`, freeing buffers via `LocalFree`).

- **W1 — DPAPI encryption deferred:** Stored API keys on Windows are protected by locked NTFS ACLs (`icacls /inheritance:r`) rather than DPAPI encryption. An administrator with offline disk access to an unencrypted volume can read key bytes. Enable BitLocker on production hosts; DPAPI (`CryptProtectData` scoped to the service account) is deferred as optional future hardening.
- **W2 — Verification scope (CI vs live Windows host):** Native Windows behavior is verified via GitHub Actions `windows-latest` CI (compilation, `PSScriptAnalyzer`, `win_service.py --check-types`, and `pytest`). Live physical Windows workstation smoke-testing (antivirus, AppLocker, Group Policy interactions) remains pending.

---

## Why macOS Keychain and Windows Credential Manager Alone Are Insufficient for Ad-Hoc CLI Tools

OS credential stores such as macOS Keychain (binding access to code-signed Team ID / CDHash identities) and Windows Credential Manager (scoped to the interactive logon session) fall short for ad-hoc Python scripts, shell pipelines, and unsigned developer binaries:

1. **Per-binary prompt fatigue or overly broad ACLs:** Either the user gets prompted repeatedly for every script/interpreter invocation, or they grant `/usr/bin/security`, `/usr/bin/python3`, or `python.exe` blanket access — at which point *any* AI agent or script running under the same account can extract the raw key silently.
2. **Same-user process boundary:** Credentials unlocked in the interactive login session are accessible to any authorized binary running as that user. Once extracted into a variable or pipe, the secret lives in user-owned memory and environment.

By placing keys under a separate OS identity (`_keygate` on macOS/Linux, `NT SERVICE\llm-keygate` on Windows) behind a narrow localhost HTTP interface, `llm-keygate` avoids both blanket credential-store ACLs and raw secret exposure to user-space processes.

---

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories on `https://github.com/devttyac/llm-keygate/security/advisories/new`. Include:
- Affected file(s) and commit SHA or release tag.
- Minimal reproduction steps or proof of concept.
- Impact assessment relative to the threat model above.

You can expect an acknowledgement within 72 hours.

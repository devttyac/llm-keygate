# Contributing to `llm-keygate`

Contributions that improve security, reliability, documentation, or cross-platform support (macOS `launchd` and Linux `systemd`) are welcome.

## Development Setup

`llm-keygate` has zero runtime dependencies outside the Python 3.9+ standard library. Tests require `pytest`:

```bash
python3 -m venv .venv
.venv/bin/pip install pytest
```

## Local Verification Checklist

Run all checks before opening a pull request:

```bash
/usr/bin/python3 -I -m py_compile src/config.py src/server.py src/doctor.py examples/client_example.py
/bin/bash -n scripts/install.sh scripts/set-key.sh scripts/uninstall.sh scripts/linux/install.sh scripts/linux/set-key.sh scripts/linux/uninstall.sh
shellcheck scripts/install.sh scripts/set-key.sh scripts/uninstall.sh scripts/linux/install.sh scripts/linux/set-key.sh scripts/linux/uninstall.sh
pytest -q tests/
```

Validate all example route configs:

```bash
/usr/bin/python3 -I src/config.py --validate examples/routes.anthropic.json
/usr/bin/python3 -I src/config.py --validate examples/routes.multi-provider.json
/usr/bin/python3 -I src/config.py --validate examples/routes.claude-code.json
```

## Security PR Rules

1. **Zero third-party runtime dependencies:** `src/config.py`, `src/server.py`, and `src/doctor.py` must run on Apple's `/usr/bin/python3` (Python 3.9+) using only the standard library.
2. **Fail closed on validation:** Any new configuration field or header handling must reject unknown or malformed inputs explicitly.
3. **Never weaken OS boundaries:** Changes to `scripts/` must preserve clean-env checks, `root:wheel` Python verification, `0750`/`0640` key permissions, symlink refusal, and `sudo -k` cleanup.
4. **Tests for every security invariant:** Any fix or feature touching request parsing, header filtering, redaction, config validation, or script preflight must include a regression test in `tests/`.

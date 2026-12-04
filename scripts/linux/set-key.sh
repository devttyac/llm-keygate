#!/bin/bash
# Hardened Linux key onboarding / rotation helper for llm-keygate (systemd).
# Reads allowed routes and key filenames dynamically from root-owned /etc/llm-keygate/routes.json.
# Run in an interactive terminal ONLY with:
#   /usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/llm-keygate/set-key.sh <key-id-or-route-id>

set -u
set -o pipefail
umask 077

fail() { echo "STOP: $1" >&2; exit 2; }

# 1. Clean environment check (before setting PATH)
for v in $(compgen -e); do
  case "$v" in
    PWD|SHLVL|_|OLDPWD) ;;
    *) fail "environment variable $v is set: run with /usr/bin/env -i /bin/bash --noprofile --norc $0 <key-id-or-route-id>" ;;
  esac
done
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DIR="/usr/local/libexec/llm-keygate"
ROUTES_FILE="/etc/llm-keygate/routes.json"
KEYS_DIR="/etc/llm-keygate/keys"
UNIT_NAME="llm-keygate.service"
USER_NAME="_keygate"
PYTHON_BIN="/usr/bin/python3"

if [ $# -ne 1 ]; then
  echo "usage: set-key.sh <key-id-or-route-id>" >&2
  if [ -r "$ROUTES_FILE" ] && [ -r "$DIR/config.py" ]; then
    echo "configured key IDs:" >&2
    "$PYTHON_BIN" -I -B "$DIR/config.py" --list-keys "$ROUTES_FILE" >&2 || true
  fi
  exit 2
fi

ROUTE="$1"
[ -r "$DIR/config.py" ] || fail "llm-keygate is not installed ($DIR/config.py missing)"
[ -r "$ROUTES_FILE" ] || fail "missing routes config: $ROUTES_FILE"

KEY_FILE=$("$PYTHON_BIN" -I -B "$DIR/config.py" --key-file "$ROUTES_FILE" "$ROUTE") \
  || fail "unknown route or key_id '$ROUTE' in $ROUTES_FILE"
BACKING_ROUTES_RAW=$("$PYTHON_BIN" -I -B "$DIR/config.py" --routes-for-key "$ROUTES_FILE" "$ROUTE") \
  || fail "could not resolve backing routes for '$ROUTE' in $ROUTES_FILE"
PORT=$("$PYTHON_BIN" -I -B "$DIR/config.py" --port "$ROUTES_FILE") \
  || fail "could not read port from $ROUTES_FILE"

# 2. Require an interactive terminal (refuse piped stdin; macOS sandbox_check is N/A on Linux)
if [ ! -t 0 ] || ! tty >/dev/null 2>&1; then
  fail "run this interactively in a terminal (stdin must be a terminal)"
fi

# 3. Pre-sudo environment visibility
USER_ME=$(id -un)
HOME_DIR=$(getent passwd "$USER_ME" | awk -F: '{print $6}')
[ -n "$HOME_DIR" ] || fail "could not determine home directory"

echo "Parent processes (nearest first):"
p=$$
while [ "$p" -gt 1 ]; do
  line=$(ps -p "$p" -o ppid=,comm= 2>/dev/null) || break
  ppid=$(echo "$line" | awk '{print $1}')
  comm=$(echo "$line" | awk '{$1=""; sub(/^ +/, ""); print}')
  echo "  $comm"
  if [ -z "$ppid" ] || [ "$ppid" = "$p" ]; then
    break
  fi
  p="$ppid"
done

echo "Shell startup files, newest first:"
"$PYTHON_BIN" -I -c 'import os, sys, time
h = sys.argv[1]
paths = [
    ".zshrc", ".zprofile", ".zshenv", ".zlogin",
    ".bash_profile", ".bashrc", ".profile",
]
rows = []
for rel in paths:
    full = os.path.join(h, rel)
    if os.path.exists(full):
        st = os.stat(full)
        rows.append((st.st_mtime, rel))
for mt, rel in sorted(rows, reverse=True):
    ts = time.strftime("%Y-%m-%d %H:%M", time.localtime(mt))
    print(f"{ts}  ~/{rel}")' "$HOME_DIR" || fail "startup-file check failed"

# 4. Read key hidden (never echoed, never in argv or shell history)
printf 'Paste API key for %s (input hidden): ' "$ROUTE"
IFS= read -rs RAW_KEY || fail "aborted"
echo

# Trim leading/trailing spaces and validate length >= 16 and no control chars
CLEAN_KEY=$(printf '%s' "$RAW_KEY" | "$PYTHON_BIN" -I -c 'import sys
s = sys.stdin.read().strip()
if len(s) < 16 or any(c in s for c in ("\r", "\n", "\x00")):
    sys.exit(1)
sys.stdout.write(s)') || fail "key must be at least 16 characters with no CR/LF/NUL"
unset RAW_KEY

TMP_FILE=""
# shellcheck disable=SC2329
cleanup() {
  if [ -n "$TMP_FILE" ] && sudo -n true 2>/dev/null; then
    sudo -n rm -f "$TMP_FILE" 2>/dev/null || true
  fi
  unset CLEAN_KEY
  sudo -k 2>/dev/null || true
}
trap cleanup EXIT

# 5. Atomic write into /etc/llm-keygate/keys/ (0640 root:_keygate)
sudo -v || fail "administrator approval failed"
TMP_FILE=$(sudo mktemp "$KEYS_DIR/.tmp.XXXXXX") || fail "mktemp in $KEYS_DIR failed"
printf '%s\n' "$CLEAN_KEY" | sudo tee "$TMP_FILE" >/dev/null || fail "write key failed"
unset CLEAN_KEY
sudo chown "root:$USER_NAME" "$TMP_FILE" || fail "chown failed"
sudo chmod 640 "$TMP_FILE" || fail "chmod failed"
sudo mv -f "$TMP_FILE" "$KEYS_DIR/$KEY_FILE" || fail "atomic install failed"
TMP_FILE=""

# 6. Restart systemd service and drop sudo immediately
sudo systemctl restart "$UNIT_NAME" || fail "systemctl restart failed"
sudo -k

# 7. Verify via GET /health (up to 5s, bypassing proxy env vars)
STATUS=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  STATUS=$("$PYTHON_BIN" -I -c 'import json, sys, urllib.request
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
targets = [t for t in sys.argv[2].splitlines() if t]
try:
    with op.open(f"http://127.0.0.1:{sys.argv[1]}/health", timeout=2) as r:
        routes = json.loads(r.read().decode("utf-8")).get("routes", {})
        if targets and all(routes.get(t, {}).get("status") == "present" for t in targets):
            print("present")
        else:
            print("absent")
except Exception:
    pass' "$PORT" "$BACKING_ROUTES_RAW")
  if [ "$STATUS" = "present" ]; then
    echo "Stored $ROUTE ($KEYS_DIR/$KEY_FILE) — /health reports: present"
    exit 0
  fi
  sleep 0.5
done

fail "key written, but /health did not report '$ROUTE: present' within 5s (got: '${STATUS:-unreachable}')"

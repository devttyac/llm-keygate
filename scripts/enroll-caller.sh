#!/bin/bash
# Provision or rotate a per-caller Bearer token file for llm-keygate.
# Companion to scripts/install.sh (macOS and Linux).
# Run as root (e.g., sudo ./scripts/enroll-caller.sh --caller <name> --group <group>).

set -euo pipefail
umask 077

export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

SERVICE_USER="_keygate"
DEFAULT_CALLER_DIR="/etc/llm-keygate/callers"
PYTHON_BIN="/usr/bin/python3"

CALLER_NAME=""
GROUP_NAME=""
CALLER_DIR="$DEFAULT_CALLER_DIR"
ROTATE=0
TMP_FILE=""

fail() {
  echo "STOP: $1" >&2
  exit 1
}

cleanup() {
  if [ -n "$TMP_FILE" ] && [ -e "$TMP_FILE" ]; then
    rm -f "$TMP_FILE" 2>/dev/null || true
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: enroll-caller.sh --caller <name> --group <group> [--rotate] [--caller-dir <dir>]

Options:
  --caller <name>      Caller identifier matching ^[a-z0-9][a-z0-9._-]{0,63}$ (no '..')
  --group <group>      Existing dedicated OS group granted read-only (0440) access to the token
  --rotate             Replace an existing <name>.token file atomically
  --caller-dir <dir>   Caller token directory (default: /etc/llm-keygate/callers)
  -h, --help           Show this help and exit
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --caller)
      [ $# -ge 2 ] || fail "--caller requires a name"
      CALLER_NAME="$2"
      shift 2
      ;;
    --group)
      [ $# -ge 2 ] || fail "--group requires a group name"
      GROUP_NAME="$2"
      shift 2
      ;;
    --rotate)
      ROTATE=1
      shift
      ;;
    --caller-dir)
      [ $# -ge 2 ] || fail "--caller-dir requires a directory path"
      CALLER_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown argument: $1 (use --help for usage)"
      ;;
  esac
done

[ -n "$CALLER_NAME" ] || fail "missing required --caller <name>"
[ -n "$GROUP_NAME" ] || fail "missing required --group <group>"

if [[ ! "$CALLER_NAME" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] || [[ "$CALLER_NAME" == *".."* ]]; then
  fail "invalid --caller name: must match ^[a-z0-9][a-z0-9._-]{0,63}$ without '..'"
fi

if [[ ! "$GROUP_NAME" =~ ^[a-zA-Z0-9._][a-zA-Z0-9._-]{0,63}$ ]] || [[ "$GROUP_NAME" == *".."* ]]; then
  fail "invalid --group name: $GROUP_NAME"
fi

if [[ "$GROUP_NAME" =~ ^[0-9]+$ ]]; then
  fail "refusing numeric --group value: $GROUP_NAME (use a named dedicated caller group)"
fi

GROUP_LOWER="$(printf '%s' "$GROUP_NAME" | tr '[:upper:]' '[:lower:]')"
case "$GROUP_LOWER" in
  staff|wheel|users|admin|sudo|everyone|root)
    fail "refusing broad shared OS group: $GROUP_NAME (use a dedicated caller group)"
    ;;
esac

if [[ "$CALLER_DIR" =~ ^[[:space:]] ]] || [[ "$CALLER_DIR" =~ [[:space:]]$ ]]; then
  fail "--caller-dir must not have leading or trailing whitespace"
fi

if [[ "$CALLER_DIR" != /* ]]; then
  fail "--caller-dir must be an absolute path"
fi

if [[ "$CALLER_DIR" =~ [[:cntrl:]] ]] \
  || [[ "$CALLER_DIR" == *".."* ]] \
  || [[ "$CALLER_DIR" == *"//"* ]] \
  || [[ "$CALLER_DIR" == *"\\"* ]] \
  || printf '%s' "$CALLER_DIR" | LC_ALL=C grep -q '[^[:print:]]'; then
  fail "--caller-dir must be a clean printable ASCII absolute path without '..', '//', backslashes, or control characters"
fi

if ! "$PYTHON_BIN" -I -c 'import os, sys; v = sys.argv[1]; sys.exit(0 if os.path.normpath(v) == v else 1)' "$CALLER_DIR"; then
  fail "--caller-dir must be normalized (no trailing slash or '.' segments): $CALLER_DIR"
fi

CALLER_DIR_NORM="$CALLER_DIR"

case "$CALLER_DIR_NORM" in
  /|/etc|/tmp|/usr|/var|/bin|/sbin|/opt|/home|/Users|/root|/private|/private/etc|/private/tmp|/private/var|/private/var/tmp)
    fail "refusing system directory for --caller-dir: $CALLER_DIR_NORM"
    ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  fail "must be run as root (use sudo)"
fi

OS_NAME="$(uname -s)"
if [ "$OS_NAME" = "Darwin" ]; then
  ROOT_GROUP="wheel"
else
  ROOT_GROUP="root"
fi

"$PYTHON_BIN" -I -c 'import grp, sys
name = sys.argv[1]
blocked = {"staff", "wheel", "users", "admin", "sudo", "everyone", "root"}
try:
    gr = grp.getgrnam(name)
except KeyError:
    sys.exit(f"OS group does not exist: {name}")
if gr.gr_gid == 0:
    sys.exit(f"refusing gid 0 group: {name}")
if gr.gr_name.lower() in blocked:
    sys.exit(f"refusing broad shared OS group: {gr.gr_name}")' "$GROUP_NAME" \
  || fail "group rejected or missing: $GROUP_NAME"

if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  fail "service user $SERVICE_USER does not exist (run install.sh first)"
fi

if ! command -v openssl >/dev/null 2>&1; then
  fail "openssl is required to generate random tokens"
fi

# Walk existing parent directory components: reject symlinks (except strict macOS root aliases),
# non-root ownership, and group/world-writable directories.
check_parent_chain() {
  local target_dir="$1"
  "$PYTHON_BIN" -I -c 'import os, stat, sys
cur = sys.argv[1]
is_darwin = sys.argv[2] == "Darwin"
imm = os.path.dirname(cur)
if not imm:
    sys.exit("empty parent directory")
try:
    imm_st = os.lstat(imm)
except OSError:
    imm_st = None
if imm_st is not None and stat.S_ISLNK(imm_st.st_mode):
    sys.exit(f"refusing symlink parent directory: {imm}")

seen = set()
while cur and cur not in seen:
    seen.add(cur)
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
        continue
    except OSError as exc:
        sys.exit(f"cannot lstat directory {cur}: {exc}")
    if stat.S_ISLNK(st.st_mode):
        if is_darwin and cur in ("/etc", "/var", "/tmp"):
            expected = "private/" + cur.lstrip("/")
            try:
                pst = os.lstat("/private" + cur)
                if (
                    os.readlink(cur) == expected
                    and stat.S_ISDIR(pst.st_mode)
                    and pst.st_uid == 0
                    and (pst.st_mode & 0o022) == 0
                ):
                    cur = os.path.dirname("/private" + cur)
                    continue
            except OSError:
                pass
        sys.exit(f"refusing symlink directory in path: {cur}")
    if not stat.S_ISDIR(st.st_mode):
        sys.exit(f"path component exists and is not a directory: {cur}")
    if st.st_uid != 0:
        sys.exit(f"refusing non-root ancestor directory: {cur} (uid={st.st_uid})")
    if st.st_mode & 0o022:
        sys.exit(f"refusing group/world-writable ancestor directory: {cur} (mode={oct(st.st_mode & 0o777)})")
    parent = os.path.dirname(cur)
    if parent == cur:
        break
    cur = parent' "$target_dir" "$OS_NAME" || fail "unsafe caller directory chain: $target_dir"
}

check_parent_chain "$CALLER_DIR_NORM"

install -d -o root -g "$ROOT_GROUP" -m 0711 "$CALLER_DIR_NORM"

TOKEN_FILE="${CALLER_NAME}.token"
TOKEN_PATH="${CALLER_DIR_NORM}/${TOKEN_FILE}"

if [ -L "$TOKEN_PATH" ]; then
  fail "refusing symlink token path: $TOKEN_PATH"
fi

if [ -d "$TOKEN_PATH" ]; then
  fail "token path exists and is a directory: $TOKEN_PATH"
fi

if [ -e "$TOKEN_PATH" ] && [ "$ROTATE" -ne 1 ]; then
  fail "token already exists at $TOKEN_PATH (pass --rotate to replace)"
fi

TMP_FILE="$(mktemp "${CALLER_DIR_NORM}/.${CALLER_NAME}.XXXXXX")"
openssl rand -hex 32 > "$TMP_FILE"
chmod 0440 "$TMP_FILE"
chown "${SERVICE_USER}:${GROUP_NAME}" "$TMP_FILE"
if [ -d "$TOKEN_PATH" ]; then
  fail "token path exists and is a directory: $TOKEN_PATH"
fi
mv -f "$TMP_FILE" "$TOKEN_PATH"
TMP_FILE=""

if [ "$CALLER_DIR_NORM" = "$DEFAULT_CALLER_DIR" ]; then
  ROUTE_TOKEN_REF="$TOKEN_FILE"
else
  ROUTE_TOKEN_REF="$TOKEN_PATH"
fi

echo "Provisioned caller token: $TOKEN_PATH (0440 ${SERVICE_USER}:${GROUP_NAME})"
echo "Add this field to the target route in /etc/llm-keygate/routes.json:"
echo "  \"caller_token_file\": \"${ROUTE_TOKEN_REF}\""
echo "Restart or reload llm-keygate to apply routes.json changes."

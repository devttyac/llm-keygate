#!/usr/bin/python3
"""Strict schema validator and single-source route/key-filename resolver for llm-keygate.

Zero third-party dependencies (Python 3.9+ stdlib only).
Used by server.py, doctor.py, install.sh, and set-key.sh.
"""

import ipaddress
import json
import os
import re
import sys

DEFAULT_PORT = 4195
DEFAULT_CONFIG_PATH = "/etc/llm-keygate/routes.json"
DEFAULT_KEY_DIR = "/etc/llm-keygate/keys"
CANARY_KEY_FILE = "canary.key"

ALLOWED_TOP_KEYS = frozenset({"port", "routes"})
REQUIRED_ROUTE_KEYS = frozenset({
    "path",
    "upstream_host",
    "upstream_path",
    "auth_header",
    "auth_prefix",
})
ALLOWED_AUTH_HEADERS = frozenset({
    "x-api-key",
    "authorization",
    "x-goog-api-key",
    "api-key",
    "x-auth-token",
})
RESERVED_PATHS = frozenset({"/health", "/v1/canary/status"})

ROUTE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9/_-]{0,63}$")
HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ConfigError(ValueError):
    """Raised when routes.json fails strict schema validation."""


def _has_control_chars(val: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) >= 127 for ch in val)


def route_key_filename(route_id: str) -> str:
    """Validate route_id and return its deterministic key filename (<id>.key).

    Forbids '__', '//', '_/', '/_', leading/trailing '/', '..', and 'canary'
    so '/' -> '__' is strictly collision-free.
    """
    if not isinstance(route_id, str) or not ROUTE_ID_RE.match(route_id):
        raise ConfigError(f"invalid route id: {route_id!r}")
    if (
        route_id == "canary"
        or route_id.endswith("/")
        or "__" in route_id
        or "//" in route_id
        or "_/" in route_id
        or "/_" in route_id
        or ".." in route_id
    ):
        raise ConfigError(f"forbidden pattern in route id: {route_id!r}")
    return route_id.replace("/", "__") + ".key"


def _validate_hostname(host: str) -> str:
    if not isinstance(host, str) or not host or len(host) > 253:
        raise ConfigError(f"invalid upstream_host: {host!r}")
    low = host.lower()
    if low != host:
        raise ConfigError(f"upstream_host must be lowercase: {host!r}")
    if low in ("localhost", "localhost.localdomain") or low.endswith(".localhost"):
        raise ConfigError(f"local upstream_host not allowed: {host!r}")
    if any(ch in host for ch in ("/", ":", "@", "?", "#", " ", "\r", "\n", "\x00")):
        raise ConfigError(f"invalid characters in upstream_host: {host!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ConfigError(f"IP literal upstream_host not allowed: {host!r}")
    labels = host.split(".")
    if len(labels) < 2 or any(not HOST_LABEL_RE.match(lbl) for lbl in labels):
        raise ConfigError(f"invalid DNS hostname in upstream_host: {host!r}")
    if not re.match(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$", labels[-1]):
        raise ConfigError(f"invalid TLD in upstream_host: {host!r}")
    return host


def _validate_path(path: str, *, require_v1: bool, field: str) -> str:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ConfigError(f"{field} must start with '/': {path!r}")
    if require_v1 and not path.startswith("/v1/"):
        raise ConfigError(f"{field} must start with '/v1/': {path!r}")
    if require_v1 and path == "/v1/":
        raise ConfigError(f"{field} must include a route segment after '/v1/': {path!r}")
    if (
        ".." in path
        or "?" in path
        or "#" in path
        or "//" in path
        or " " in path
        or _has_control_chars(path)
    ):
        raise ConfigError(f"forbidden characters in {field}: {path!r}")
    if require_v1 and path in RESERVED_PATHS:
        raise ConfigError(f"{field} collides with reserved path: {path!r}")
    return path


def validate_config(data: object) -> dict:
    """Validate parsed routes.json dict and return normalized config."""
    if not isinstance(data, dict):
        raise ConfigError("config root must be a JSON object")
    extra_top = set(data.keys()) - ALLOWED_TOP_KEYS
    if extra_top:
        raise ConfigError(f"unknown top-level config keys: {sorted(extra_top)}")

    port = data.get("port", DEFAULT_PORT)
    if isinstance(port, bool) or not isinstance(port, int) or port < 1024 or port > 65535:
        raise ConfigError(f"port must be an integer in 1024..65535, got: {port!r}")

    raw_routes = data.get("routes")
    if not isinstance(raw_routes, dict) or not raw_routes:
        raise ConfigError("routes must be a non-empty JSON object")

    norm_routes = {}
    seen_paths = set()
    seen_key_files = set()

    for route_id, entry in raw_routes.items():
        key_file = route_key_filename(route_id)
        if key_file in seen_key_files:
            raise ConfigError(f"duplicate derived key filename {key_file!r} for route {route_id!r}")
        seen_key_files.add(key_file)

        if not isinstance(entry, dict):
            raise ConfigError(f"route {route_id!r} must be a JSON object")
        keys = set(entry.keys())
        missing = REQUIRED_ROUTE_KEYS - keys
        extra = keys - REQUIRED_ROUTE_KEYS
        if missing:
            raise ConfigError(f"route {route_id!r} missing required keys: {sorted(missing)}")
        if extra:
            raise ConfigError(f"route {route_id!r} has unknown keys: {sorted(extra)}")

        path = _validate_path(entry["path"], require_v1=True, field=f"route {route_id!r} path")
        if path in seen_paths:
            raise ConfigError(f"duplicate route path: {path!r}")
        seen_paths.add(path)

        upstream_host = _validate_hostname(entry["upstream_host"])
        upstream_path = _validate_path(
            entry["upstream_path"], require_v1=False, field=f"route {route_id!r} upstream_path"
        )

        auth_header = entry["auth_header"]
        if not isinstance(auth_header, str) or auth_header not in ALLOWED_AUTH_HEADERS:
            raise ConfigError(
                f"route {route_id!r} auth_header {auth_header!r} not in allowlist "
                f"{sorted(ALLOWED_AUTH_HEADERS)}"
            )

        auth_prefix = entry["auth_prefix"]
        if (
            not isinstance(auth_prefix, str)
            or len(auth_prefix) > 32
            or _has_control_chars(auth_prefix)
        ):
            raise ConfigError(f"route {route_id!r} invalid auth_prefix")

        norm_routes[route_id] = {
            "path": path,
            "key_file": key_file,
            "upstream_host": upstream_host,
            "upstream_path": upstream_path,
            "auth_header": auth_header,
            "auth_prefix": auth_prefix,
        }

    return {"port": port, "routes": norm_routes}


def load_config(path: str = DEFAULT_CONFIG_PATH) -> dict:
    """Read and strictly validate a routes.json file."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {path}: {exc}") from exc
    return validate_config(raw)


def resolve_port(config_path: str = DEFAULT_CONFIG_PATH, cli_port=None) -> int:
    """Resolve port with precedence: --port > LLM_KEYGATE_PORT > routes.json > 4195."""
    if cli_port is not None:
        if isinstance(cli_port, bool) or not isinstance(cli_port, int) or cli_port < 1024 or cli_port > 65535:
            raise ConfigError(f"invalid port: {cli_port!r}")
        return cli_port
    env_port = os.environ.get("LLM_KEYGATE_PORT")
    if env_port is not None and env_port.strip() != "":
        try:
            p = int(env_port.strip())
        except ValueError as exc:
            raise ConfigError(f"invalid LLM_KEYGATE_PORT: {env_port!r}") from exc
        if p < 1024 or p > 65535:
            raise ConfigError(f"LLM_KEYGATE_PORT out of range: {p}")
        return p
    if os.path.isfile(config_path):
        return load_config(config_path)["port"]
    return DEFAULT_PORT


def _cli(argv: list) -> int:
    if len(argv) == 3 and argv[1] == "--validate":
        cfg = load_config(argv[2])
        print(f"OK port={cfg['port']} routes={len(cfg['routes'])}")
        return 0
    if len(argv) == 3 and argv[1] == "--port":
        print(load_config(argv[2])["port"])
        return 0
    if len(argv) == 3 and argv[1] == "--list-routes":
        cfg = load_config(argv[2])
        for name in sorted(cfg["routes"]):
            print(name)
        return 0
    if len(argv) == 4 and argv[1] == "--key-file":
        cfg = load_config(argv[2])
        route_id = argv[3]
        if route_id not in cfg["routes"]:
            print(f"unknown route: {route_id}", file=sys.stderr)
            return 2
        print(cfg["routes"][route_id]["key_file"])
        return 0
    print(
        "usage: config.py --validate <file> | --port <file> | --list-routes <file> | --key-file <file> <route-id>",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(_cli(sys.argv))
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)

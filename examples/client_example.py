#!/usr/bin/env python3
"""Minimal stdlib client demonstrating a request through llm-keygate.

Uses urllib.request.ProxyHandler({}) so ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY
variables cannot hijack localhost traffic.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request


def build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def main() -> int:
    port = int(os.environ.get("LLM_KEYGATE_PORT", "4195"))
    url = f"http://127.0.0.1:{port}/v1/anthropic"
    payload = {
        "model": "claude-3-5-haiku-latest",
        "max_tokens": 64,
        "messages": [
            {"role": "user", "content": "Reply with one sentence confirming the proxy works."}
        ],
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "anthropic-version": "2023-06-01",
        },
    )
    opener = build_opener()
    try:
        with opener.open(req, timeout=30) as resp:
            print(resp.read().decode("utf-8", errors="replace"))
            return 0
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        print(f"HTTP {exc.code}: {detail}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Connection failed: {exc.reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

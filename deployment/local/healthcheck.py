"""Phase 32/33 health check: stdlib only, usable locally, on staging, and in service monitors.

    python deployment/local/healthcheck.py [--url http://127.0.0.1:8000] [--retries 10]

Exit code 0 when /health/live and /health/ready both report healthy, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request


def fetch(url: str, timeout: float) -> tuple[int, dict]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - operator-supplied URL
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read() or b"{}")
        except ValueError:
            body = {}
        return exc.code, body


def check(base: str, timeout: float) -> bool:
    base = base.rstrip("/")
    ok = True
    for path in ("/health/live", "/health/ready"):
        try:
            status, body = fetch(base + path, timeout)
        except (urllib.error.URLError, OSError) as exc:
            print(f"FAIL {path}: {exc}")
            return False
        healthy = status == 200
        ok &= healthy
        detail = body.get("status", "")
        print(f"{'OK  ' if healthy else 'FAIL'} {path}: HTTP {status} {detail}")
        for dep in body.get("checks", []) or []:
            print(f"      {dep.get('name')}: {dep.get('status')} {dep.get('detail') or ''}".rstrip())
    return ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--retries", type=int, default=10)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args(argv)
    for attempt in range(1, max(1, args.retries) + 1):
        if check(args.url, args.timeout):
            return 0
        if attempt < args.retries:
            time.sleep(2)
    return 1


if __name__ == "__main__":
    sys.exit(main())

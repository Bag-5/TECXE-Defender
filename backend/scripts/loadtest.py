"""Phase 36: simple load test. Run it in CI or on a bigger machine, not on a 4 GB laptop.

    python scripts/loadtest.py --url http://127.0.0.1:8000 --concurrency 50 --requests 5000

Uses httpx (already a dev dependency) with asyncio; no Locust/k6 install.
Reports throughput, p50/p95/p99 latency, and status-code counts. It only calls
read-only health endpoints unless --path is given.
"""

from __future__ import annotations

import argparse
import asyncio
import statistics
import time
from collections import Counter

import httpx


async def worker(client: httpx.AsyncClient, path: str, n: int, lat: list[float], codes: Counter) -> None:
    for _ in range(n):
        start = time.perf_counter()
        try:
            resp = await client.get(path)
            codes[resp.status_code] += 1
        except httpx.HTTPError as exc:
            codes[type(exc).__name__] += 1
        lat.append(time.perf_counter() - start)


async def run(url: str, path: str, concurrency: int, total: int) -> int:
    lat: list[float] = []
    codes: Counter = Counter()
    per = max(1, total // concurrency)
    limits = httpx.Limits(max_connections=concurrency)
    async with httpx.AsyncClient(base_url=url, timeout=30, limits=limits) as client:
        started = time.perf_counter()
        await asyncio.gather(*(worker(client, path, per, lat, codes) for _ in range(concurrency)))
        elapsed = time.perf_counter() - started
    lat.sort()
    q = statistics.quantiles(lat, n=100) if len(lat) >= 2 else [lat[0]] * 99
    print(f"requests={len(lat)} elapsed={elapsed:.1f}s rps={len(lat) / elapsed:.0f}")
    print(f"p50={q[49] * 1000:.1f}ms p95={q[94] * 1000:.1f}ms p99={q[98] * 1000:.1f}ms")
    print("status:", dict(codes))
    return 0 if all(isinstance(c, int) and c < 500 for c in codes) else 1


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:8000")
    p.add_argument("--path", default="/health/live")
    p.add_argument("--concurrency", type=int, default=50)
    p.add_argument("--requests", type=int, default=5000)
    a = p.parse_args()
    return asyncio.run(run(a.url, a.path, a.concurrency, a.requests))


if __name__ == "__main__":
    raise SystemExit(main())

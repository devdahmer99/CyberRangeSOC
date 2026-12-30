#!/usr/bin/env python3
"""
Benchmark real de carga (EPS) do CorpSIEM Engine.
Envia lotes de eventos syslog em paralelo e mede EPS, latencia e RSS do servidor.
"""

import argparse
import concurrent.futures
import time
import urllib.request


def send_batch(url: str, api_key: str, lines: int) -> float:
    payload = "\n".join(
        f"<134>Dec 30 03:00:00 bench-host sshd[1234]: Accepted publickey for ops from 10.0.0.{(i % 250) + 1} port 54321 ssh2"
        for i in range(lines)
    ).encode("utf-8")
    headers = {"Content-Type": "text/plain"}
    if api_key:
        headers["X-Api-Key"] = api_key
    req = urllib.request.Request(f"{url.rstrip('/')}/api/v1/ingest?source=syslog&host=BENCH-01", data=payload, headers=headers, method="POST")
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()
    return (time.perf_counter() - t0) * 1000.0


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:9201")
    p.add_argument("--api-key", default="")
    p.add_argument("--batches", type=int, default=40)
    p.add_argument("--lines-per-batch", type=int, default=500)
    p.add_argument("--workers", type=int, default=4)
    args = p.parse_args()

    total_events = args.batches * args.lines_per_batch
    t0 = time.perf_counter()
    latencies = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(send_batch, args.url, args.api_key, args.lines_per_batch) for _ in range(args.batches)]
        for f in concurrent.futures.as_completed(futs):
            latencies.append(f.result())
    elapsed = time.perf_counter() - t0
    latencies.sort()
    eps = total_events / elapsed if elapsed > 0 else 0
    p50 = latencies[len(latencies) // 2]
    p95 = latencies[int(len(latencies) * 0.95)]
    print(f"Total eventos: {total_events}")
    print(f"Tempo total:   {elapsed:.2f} s")
    print(f"Throughput:    {eps:,.0f} EPS")
    print(f"Latência lote: p50={p50:.1f} ms | p95={p95:.1f} ms")


if __name__ == "__main__":
    main()

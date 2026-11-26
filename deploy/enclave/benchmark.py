#!/usr/bin/env python3
"""Measure paired local and enclave workflows from explicit argv arrays."""
import argparse
import json
import math
from pathlib import Path
import subprocess
import threading
import time


def percentile(samples, percent):
    return sorted(samples)[math.ceil(len(samples) * percent) - 1]


def measure(argv, count, warmup, timeout):
    if not isinstance(argv, list) or not argv or not all(isinstance(arg, str) for arg in argv):
        raise ValueError("a scenario must be an executable and argument array")
    values = []
    for index in range(count + warmup):
        start = time.perf_counter_ns()
        with subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as process:
            timed_out = threading.Event()

            def expire():
                if process.poll() is None:
                    timed_out.set()
                    process.kill()

            # Popen.wait(timeout=...) polls with exponential backoff on POSIX,
            # which can dominate the time of a short-lived command.
            deadline = threading.Timer(timeout, expire)
            deadline.start()
            try:
                exit_code = process.wait()
                elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
            finally:
                deadline.cancel()
                deadline.join()
            if timed_out.is_set():
                raise subprocess.TimeoutExpired(argv, timeout)
        if exit_code:
            raise RuntimeError(f"benchmark iteration {index + 1} exited with {exit_code}")
        if index >= warmup:
            values.append(elapsed_ms)
    return {"samples": len(values), "p50_ms": percentile(values, 0.50),
            "p95_ms": percentile(values, 0.95)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenarios", type=Path, help="JSON map with baseline and enclave argv")
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=240)
    args = parser.parse_args()
    if not 1 <= args.samples <= 1000 or not 0 <= args.warmup <= 100 or args.timeout <= 0:
        parser.error("samples, warmup, or timeout outside supported range")
    cases = json.loads(args.scenarios.read_text(encoding="utf8"))
    if not isinstance(cases, dict) or set(cases) != {"baseline", "enclave"}:
        parser.error("scenarios must contain baseline and enclave")
    print(json.dumps({name: measure(argv, args.samples, args.warmup, args.timeout)
                      for name, argv in cases.items()}, indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Measure paired local and enclave workflows from explicit argv arrays."""
import argparse
import json
import math
from pathlib import Path
import subprocess
import time


def percentile(samples, percent):
    return sorted(samples)[math.ceil(len(samples) * percent) - 1]


def measure(argv, count, warmup, timeout):
    if not isinstance(argv, list) or not argv or not all(isinstance(arg, str) for arg in argv):
        raise ValueError("a scenario must be an executable and argument array")
    values = []
    for index in range(count + warmup):
        start = time.perf_counter_ns()
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        if completed.returncode:
            raise RuntimeError(f"benchmark iteration {index + 1} exited with {completed.returncode}")
        if index >= warmup:
            values.append((time.perf_counter_ns() - start) / 1_000_000)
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

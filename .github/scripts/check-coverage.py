"""Enforce separate line coverage floors for the core and enclave components."""

import argparse
import json
from pathlib import Path, PurePosixPath


def is_enclave(filename):
    parts = PurePosixPath(filename).parts
    return (
        ("application", "enclave") == parts[-3:-1]
        or parts[-2:] in (
            ("bin", "supply-enclave-guest.rs"),
            ("bin", "supply-enclave-host.rs"),
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("coverage", type=Path)
    parser.add_argument("--core-minimum", type=float, required=True)
    parser.add_argument("--enclave-minimum", type=float, required=True)
    args = parser.parse_args()
    totals = {False: [0, 0], True: [0, 0]}
    files = json.loads(args.coverage.read_text())["data"][0]["files"]
    for file in files:
        lines = file["summary"]["lines"]
        total = totals[is_enclave(file["filename"])]
        total[0] += lines["covered"]
        total[1] += lines["count"]
    failed = False
    for name, enclave, minimum in (
        ("Core", False, args.core_minimum),
        ("Enclave", True, args.enclave_minimum),
    ):
        covered, count = totals[enclave]
        if count == 0:
            print(f"{name} coverage is missing.")
            failed = True
            continue
        percent = covered * 100 / count
        print(f"{name} line coverage {percent:.2f}% ({covered}/{count}); minimum {minimum:g}%")
        failed |= percent < minimum
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Create an unsigned descriptor on a trusted build machine."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

PROBE_POLICY = b"supply-core health probe v1"


def file_digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def tcb_floor(value):
    try:
        components = tuple(int(part) for part in value.split(","))
        if len(components) == 4 and all(0 <= part <= 255 for part in components):
            return dict(zip(("bootloader", "tee", "snp", "microcode"), components))
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected four comma-separated TCB bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("measure-tool", "qemu", "firmware", "kernel", "initramfs", "root-digest", "vcek"):
        parser.add_argument(f"--{flag}", required=True, type=Path)
    parser.add_argument("--group-policy", type=Path)
    parser.add_argument("--minimum-tcb", required=True, type=tcb_floor)
    parser.add_argument("--guest-policy", required=True, type=lambda value: int(value, 0))
    parser.add_argument("--lifetime-hours", default=24, type=int, choices=range(1, 169),
                        metavar="[1-168]")
    args = parser.parse_args()
    if not 0 <= args.guest_policy < 2**64 or args.guest_policy & 0xC0000:
        parser.error("guest policy must fit u64 with migration and debugging disabled")

    root_digest = args.root_digest.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", root_digest):
        parser.error("expected a SHA-256 dm-verity root digest")

    measurement = subprocess.run(
        [
            str(args.measure_tool.resolve(strict=True)),
            "--mode", "snp", "--vcpus=1", "--vcpu-type=EPYC-v4",
            f"--ovmf={args.firmware}", f"--kernel={args.kernel}",
            f"--initrd={args.initramfs}", "--append=rdinit=/init panic=-1",
        ],
        stdout=subprocess.PIPE,
        check=True,
        text=True,
    ).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{96}", measurement):
        parser.error("measurement tool must return the raw SNP launch digest as hex")

    issued_at = int(time.time())
    descriptor = {
        "version": 1,
        "issued_at": issued_at,
        "expires_at": issued_at + args.lifetime_hours * 3600,
        "measurement": measurement,
        "guest_policy": args.guest_policy,
        "minimum_tcb": args.minimum_tcb,
        "root_digest": root_digest,
        "group_policy_sha256": (
            file_digest(args.group_policy)
            if args.group_policy is not None
            else hashlib.sha256(PROBE_POLICY).hexdigest()
        ),
    }
    for field in ("qemu", "firmware", "kernel", "initramfs", "vcek"):
        descriptor[f"{field}_sha256"] = file_digest(getattr(args, field))
    print(json.dumps(descriptor, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

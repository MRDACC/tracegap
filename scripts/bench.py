#!/usr/bin/env python3
# TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
# Copyright (C) 2026 David Cordeiro
# SPDX-License-Identifier: GPL-3.0-only
"""Reproducible parser benchmark: builds a large Tetragon log from a committed capture and times
`tracegap correlate` on it (wall time and peak memory).

  scripts/bench.py                       # 300 MB, best of 5
  scripts/bench.py --mb 50 --max-seconds 1 --max-rss-mb 200    # fail on a regression
"""

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def build_log(path, megabytes):
    lines = (ROOT / "testdata/hardened_policy_tetragon.jsonl").read_bytes().splitlines(True)[1:]
    block = b"".join(lines)
    target = megabytes * 1024 * 1024
    with open(path, "wb") as out:
        for _ in range(max(1, target // len(block))):
            out.write(block)
    return os.path.getsize(path)


def measure(command):
    start = time.perf_counter()
    child = subprocess.Popen(command, stdout=subprocess.DEVNULL)
    _, status, usage = os.wait4(child.pid, 0)
    elapsed = time.perf_counter() - start
    child.returncode = os.waitstatus_to_exitcode(status)
    if child.returncode != 0:
        sys.exit(f"{command[0]} exited with {child.returncode}")
    return elapsed, usage.ru_maxrss / 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mb", type=int, default=300)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--binary", help="benchmark this binary instead of building the release one")
    parser.add_argument("--max-seconds", type=float)
    parser.add_argument("--max-rss-mb", type=float)
    args = parser.parse_args()

    binary = args.binary
    if not binary:
        subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ROOT, check=True)
        binary = str(ROOT / "target/release/tracegap")
    with tempfile.TemporaryDirectory(prefix="tracegap-bench-") as tmp:
        log = os.path.join(tmp, "events.log")
        size = build_log(log, args.mb)
        results = [measure([binary, "correlate", "--input", log, "--format", "json"]) for _ in range(args.runs)]
    seconds, rss = min(r[0] for r in results), max(r[1] for r in results)
    print(f"{size / 1048576:.0f} MB log: best {seconds:.3f} s ({size / 1048576 / seconds:.0f} MB/s), peak RSS {rss:.0f} MB")
    if args.max_seconds and seconds > args.max_seconds:
        sys.exit(f"regression: {seconds:.3f} s > {args.max_seconds} s")
    if args.max_rss_mb and rss > args.max_rss_mb:
        sys.exit(f"regression: {rss:.0f} MB > {args.max_rss_mb} MB")


if __name__ == "__main__":
    main()

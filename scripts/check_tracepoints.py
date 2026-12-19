#!/usr/bin/env python3
# TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
# Copyright (C) 2026 David Cordeiro
# SPDX-License-Identifier: GPL-3.0-only
"""Check (or fix) the tracepoint argument indexes of TracingPolicy files against a kernel.

Tetragon addresses tracepoint arguments by their position in the tracepoint format, counting the
common_* header, so the right index depends on the kernel. Policies name the field they expect in
a comment (`- index: 5 # fd`); this script looks that field up in the running kernel's format.

  sudo scripts/check_tracepoints.py policies/*/*.yaml            # read /sys/kernel/tracing
  scripts/check_tracepoints.py --docker tracegap-tetragon ...    # read through a lab container
  sudo scripts/check_tracepoints.py --fix policies/*/*.yaml      # rewrite wrong indexes

Exit status: 0 all correct (or fixed), 1 mismatches found, 2 a format could not be read.
"""

import argparse
import os
import re
import subprocess
import sys

DEFAULT_TRACEFS = "/sys/kernel/tracing"
SUBSYSTEM = re.compile(r"""^\s*-\s*subsystem:\s*["']?(\w+)""")
EVENT = re.compile(r"""^\s*event:\s*["']?(\w+)""")
LEAVE_TRACEPOINT = re.compile(
    r"^\s*(?:(?:kprobes|lsmhooks|uprobes|usdt):\s*(?:#.*)?$|-\s*(?:call|hook):|---\s*$)"
)
INDEX = re.compile(r"^(\s*-\s*index:\s*)(\d+)(\s*#\s*(\w+).*)$")
SELECTOR_INDEX = re.compile(r"^(\s*-\s*index:\s*)(\d+)\s*$")


def field_names(format_text):
    """Field names of a tracepoint `format` file, in order."""
    names = []
    for line in format_text.splitlines():
        match = re.match(r"\s*field:(.*?);", line)
        if match:
            declaration = re.sub(r"\[[^\]]*\]\s*$", "", match.group(1)).strip()
            names.append(re.split(r"[\s*]+", declaration)[-1])
    return names


def check_policy(text, read_format):
    """Returns (fixed_text, problems). `read_format(subsystem, event)` returns the format file."""
    subsystem = event = None
    names = []
    moved = {}  # old -> right index of the current event, to keep its selectors consistent
    problems, out = [], []
    for number, line in enumerate(text.split("\n"), 1):
        if LEAVE_TRACEPOINT.match(line):
            subsystem, event, names, moved = None, None, [], {}
        elif match := SUBSYSTEM.match(line):
            subsystem, event, names, moved = match.group(1), None, [], {}
        elif subsystem and (match := EVENT.match(line)):
            event = match.group(1)
            names = field_names(read_format(subsystem, event))
        elif event and (match := INDEX.match(line)):
            index, field = int(match.group(2)), match.group(4)
            if field not in names:
                problems.append((number, f"{subsystem}:{event} has no field {field!r}", False))
            elif names.index(field) != index:
                right = names.index(field)
                problems.append((number, f"{subsystem}:{event} {field!r} is index {right}, not {index}", True))
                moved[index] = right
                line = f"{match.group(1)}{right}{match.group(3)}"
        elif event and (match := SELECTOR_INDEX.match(line)) and int(match.group(2)) in moved:
            line = f"{match.group(1)}{moved[int(match.group(2))]}"
        out.append(line)
    return "\n".join(out), problems


def reader(tracefs, container):
    def read(subsystem, event):
        path = f"{tracefs}/events/{subsystem}/{event}/format"
        if container:
            return subprocess.run(
                ["docker", "exec", container, "cat", path], check=True, capture_output=True, text=True
            ).stdout
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    return read


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("policies", nargs="+")
    parser.add_argument("--tracefs", default=DEFAULT_TRACEFS)
    parser.add_argument("--docker", metavar="CONTAINER")
    parser.add_argument("--fix", action="store_true")
    args = parser.parse_args(argv)

    read = reader(args.tracefs, args.docker)
    status = 0
    for path in args.policies:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        try:
            fixed, problems = check_policy(text, read)
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"{path}: cannot read tracepoint format: {error}", file=sys.stderr)
            return 2
        for number, message, fixable in problems:
            done = args.fix and fixable
            print(f"{path}:{number}: {message}{' (fixed)' if done else ''}")
            if not done:
                status = 1
        if args.fix and fixed != text:
            temporary = f"{path}.tmp"
            with open(temporary, "w", encoding="utf-8") as handle:
                handle.write(fixed)
            os.replace(temporary, path)
        elif not problems:
            print(f"{path}: ok")
    return status


if __name__ == "__main__":
    sys.exit(main())

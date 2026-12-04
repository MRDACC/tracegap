#!/usr/bin/env python3
# TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
# Copyright (C) 2026 David Cordeiro
# SPDX-License-Identifier: GPL-3.0-only
"""Anonymize a Tetragon `tracegap run --save-capture` file before sharing or committing it.

Captures hold raw sensor events, which include host metadata: hostname (also base64-encoded inside
Tetragon exec IDs), home and working directories, the arguments of the shell that launched
TraceGap, and cgroup paths. This script:

  * drops `parent` / `ancestors` process objects and `node_name`-like host fields,
  * blanks the arguments and cwd of every process that is not TraceGap or its canary,
  * rewrites hostnames (including inside exec IDs) and applies OLD=NEW string replacements,
  * collapses cgroup paths, and
  * fails if any `--forbid` token is still present in the output.

Example:
  scripts/anonymize_capture.py in.jsonl out.jsonl --hostname myhost=lab-node \\
      --replace /home/me/src/tracegap=/opt/tracegap --replace /home/me=/home/user \\
      --forbid myhost --forbid /home/me
"""

import argparse
import base64
import json
import re
import sys

KEEP_ARGS = re.compile(r"(^|/)tracegap(-canary)?$|^/dev/fd/\d+$|memfd:")
CGROUP = re.compile(r"/sys/fs/cgroup/[^\s\"]*")
HOST_KEYS = {"node_name", "pod", "docker", "kube"}


def rewrite_exec_id(value, hosts):
    try:
        decoded = base64.b64decode(value, validate=True).decode()
    except Exception:
        return value
    for old, new in hosts:
        decoded = decoded.replace(old, new)
    return base64.b64encode(decoded.encode()).decode()


def scrub_string(text, replacements, hosts):
    for old, new in replacements + hosts:
        text = text.replace(old, new)
    return CGROUP.sub("/sys/fs/cgroup/tracegap.slice/cpu.max", text)


def scrub(node, replacements, hosts):
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if key in ("parent", "ancestors") or key in HOST_KEYS:
                continue
            if key in ("exec_id", "parent_exec_id") and isinstance(value, str):
                out[key] = rewrite_exec_id(value, hosts)
                continue
            out[key] = scrub(value, replacements, hosts)
        if "binary" in out and "pid" in out:  # a process object
            if not KEEP_ARGS.search(str(out.get("binary", ""))):
                out["arguments"] = ""
            out["cwd"] = "/opt/tracegap"
        return out
    if isinstance(node, list):
        return [scrub(v, replacements, hosts) for v in node]
    if isinstance(node, str):
        return scrub_string(node, replacements, hosts)
    return node


def pairs(values):
    result = []
    for item in values:
        if "=" not in item:
            sys.exit(f"expected OLD=NEW, got {item!r}")
        old, new = item.split("=", 1)
        result.append((old, new))
    # Longest first so nested paths are replaced before their parents.
    return sorted(result, key=lambda p: -len(p[0]))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument("--replace", action="append", default=[], metavar="OLD=NEW")
    parser.add_argument("--hostname", action="append", default=[], metavar="OLD=NEW")
    parser.add_argument("--forbid", action="append", default=[], metavar="TOKEN")
    args = parser.parse_args()

    replacements, hosts = pairs(args.replace), pairs(args.hostname)
    lines = []
    with open(args.input, encoding="utf-8") as src:
        for raw in src:
            raw = raw.strip()
            if raw:
                try:
                    event = json.loads(raw)
                except json.JSONDecodeError:
                    sys.exit(f"{args.input} is not a JSON capture (only Tetragon captures are supported)")
                if "output_fields" in event:
                    sys.exit(f"{args.input} is a Falco capture (only Tetragon captures are supported)")
                lines.append(json.dumps(scrub(event, replacements, hosts), separators=(",", ":")))
    text = "\n".join(lines) + "\n"

    leaked = [t for t in args.forbid if t.lower() in text.lower()]
    for line in lines:  # also check inside base64 exec IDs
        for value in re.findall(r'"(?:parent_)?exec_id":"([^"]+)"', line):
            try:
                decoded = base64.b64decode(value).decode(errors="ignore").lower()
            except Exception:
                continue
            leaked += [t for t in args.forbid if t.lower() in decoded]
    if leaked:
        sys.exit(f"refusing to write {args.output}: forbidden tokens still present: {sorted(set(leaked))}")
    with open(args.output, "w", encoding="utf-8") as dst:
        dst.write(text)
    print(f"wrote {args.output} ({len(lines)} lines)")


if __name__ == "__main__":
    main()

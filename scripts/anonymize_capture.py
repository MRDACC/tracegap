#!/usr/bin/env python3
# TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
# Copyright (C) 2026 David Cordeiro
# SPDX-License-Identifier: GPL-3.0-only
"""Anonymize a `tracegap run --save-capture` file (Tetragon, Falco, or auditd) before sharing.

Captures hold raw sensor events, which include host metadata: hostname (also base64-encoded inside
Tetragon exec IDs), home and working directories, usernames, the arguments of unrelated processes,
and cgroup paths. This script:

  * Tetragon: drops `parent`/`ancestors` and host keys, rewrites base64 hostnames in exec IDs,
    blanks unrelated process arguments, and normalizes `cwd`,
  * Falco: drops `hostname`, `output`, and container/k8s/user/parent fields, and blanks
    `proc.args` for non-TraceGap processes,
  * auditd: drops `PROCTITLE`, normalizes enriched user/group names, and scrubs both plain and
    hex-encoded audit string fields,
  * applies `--hostname` / `--replace` substitutions and collapses cgroup paths everywhere, and
  * fails if any `--forbid` token is still present (including in base64 exec IDs or audit hex).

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
FALCO_DROP_TOP = {"hostname", "output"}
FALCO_DROP_FIELD_PREFIXES = (
    "container.",
    "k8s.",
    "user.",
    "proc.pname",
    "proc.pcmdline",
    "proc.aname",
    "proc.acmdline",
)
AUDIT_RECORD = re.compile(r"^(?:node=\S+\s+)?type=(\w+)\s+msg=audit\(")
AUDIT_HEX_FIELD = re.compile(r"\b(exe|cwd|name|comm|key)=([0-9A-Fa-f]{2,})(?=\s|$|\x1d)")
AUDIT_EXECVE_HEX_ARG = re.compile(r"\b(a\d+(?:\[\d+\])?)=([0-9A-Fa-f]{2,})(?=\s|$|\x1d)")
AUDIT_ENRICHED_USER = re.compile(r'\b((?:A|E|S|FS|O|OA)?[UG]ID)="([^"]*)"')
AUDIT_KEEP_USERS = {"root", "unset", ""}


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


def scrub_falco_fields(fields, replacements, hosts):
    out = {}
    for key, value in fields.items():
        if any(key == p or key.startswith(p) for p in FALCO_DROP_FIELD_PREFIXES):
            continue
        out[key] = scrub(value, replacements, hosts)
    exe = str(out.get("proc.exepath") or "")
    if "proc.args" in out and not KEEP_ARGS.search(exe):
        out["proc.args"] = ""
    return out


def scrub(node, replacements, hosts):
    if isinstance(node, dict):
        if "output_fields" in node and isinstance(node["output_fields"], dict):
            out = {}
            for key, value in node.items():
                if key in FALCO_DROP_TOP:
                    continue
                if key == "output_fields":
                    out[key] = scrub_falco_fields(value, replacements, hosts)
                else:
                    out[key] = scrub(value, replacements, hosts)
            return out
        out = {}
        for key, value in node.items():
            if key in ("parent", "ancestors") or key in HOST_KEYS:
                continue
            if key in ("exec_id", "parent_exec_id") and isinstance(value, str):
                out[key] = rewrite_exec_id(value, hosts)
                continue
            out[key] = scrub(value, replacements, hosts)
        if "binary" in out and "pid" in out:  # a Tetragon process object
            if not KEEP_ARGS.search(str(out.get("binary", ""))):
                out["arguments"] = ""
            out["cwd"] = "/opt/tracegap"
        return out
    if isinstance(node, list):
        return [scrub(v, replacements, hosts) for v in node]
    if isinstance(node, str):
        return scrub_string(node, replacements, hosts)
    return node


def decode_hex(value):
    if len(value) % 2 != 0:
        return None
    try:
        return bytes.fromhex(value).decode("utf-8", errors="ignore")
    except ValueError:
        return None


def scrub_audit_line(line, kind, replacements, hosts):
    if kind == "PROCTITLE":
        return None

    def rewrite_hex(match):
        key, raw_hex = match.group(1), match.group(2)
        decoded = decode_hex(raw_hex)
        if decoded is None:
            return match.group(0)
        scrubbed = scrub_string(decoded, replacements, hosts)
        if scrubbed == decoded:
            return match.group(0)
        return f"{key}={scrubbed.encode().hex().upper()}"

    line = AUDIT_HEX_FIELD.sub(rewrite_hex, line)
    if kind == "EXECVE":
        line = AUDIT_EXECVE_HEX_ARG.sub(rewrite_hex, line)
    line = AUDIT_ENRICHED_USER.sub(
        lambda m: m.group(0) if m.group(2) in AUDIT_KEEP_USERS else f'{m.group(1)}="user"',
        line,
    )
    return scrub_string(line, replacements, hosts)


def audit_hex_strings(line):
    match = AUDIT_RECORD.match(line)
    if not match:
        return []
    patterns = [AUDIT_HEX_FIELD]
    if match.group(1) == "EXECVE":
        patterns.append(AUDIT_EXECVE_HEX_ARG)
    decoded = []
    for pattern in patterns:
        for field_match in pattern.finditer(line):
            text = decode_hex(field_match.group(2))
            if text is not None:
                decoded.append(text)
    return decoded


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
        for number, raw in enumerate(src, 1):
            raw = raw.strip()
            if not raw:
                continue
            audit_match = AUDIT_RECORD.match(raw)
            if audit_match:
                cleaned = scrub_audit_line(raw, audit_match.group(1), replacements, hosts)
                if cleaned is not None:
                    lines.append(cleaned)
                continue
            try:
                event = json.loads(raw)
            except json.JSONDecodeError:
                sys.exit(f"{args.input}:{number}: unsupported capture line (expected JSON object or auditd record)")
            if not isinstance(event, dict):
                sys.exit(f"{args.input}:{number}: expected a JSON object capture line")
            lines.append(json.dumps(scrub(event, replacements, hosts), separators=(",", ":")))
    text = "\n".join(lines) + ("\n" if lines else "")

    leaked = [t for t in args.forbid if t.lower() in text.lower()]
    for line in lines:  # also check inside base64 exec IDs and auditd hex strings
        for value in re.findall(r'"(?:parent_)?exec_id":"([^"]+)"', line):
            try:
                decoded = base64.b64decode(value).decode(errors="ignore").lower()
            except Exception:
                continue
            leaked += [t for t in args.forbid if t.lower() in decoded]
        for decoded in audit_hex_strings(line):
            lower = decoded.lower()
            leaked += [t for t in args.forbid if t.lower() in lower]
    if leaked:
        sys.exit(f"refusing to write {args.output}: forbidden tokens still present: {sorted(set(leaked))}")
    with open(args.output, "w", encoding="utf-8") as dst:
        dst.write(text)
    print(f"wrote {args.output} ({len(lines)} lines)")


if __name__ == "__main__":
    main()

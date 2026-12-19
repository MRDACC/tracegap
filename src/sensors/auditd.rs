// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

//! Linux audit (`auditd`) log reader.
//!
//! One audit event spans several lines (`SYSCALL`, `EXECVE`, `PATH`, `SOCKADDR`, `URINGOP`, ...)
//! sharing the same `msg=audit(<time>:<serial>)` stamp. Each syscall — and each io_uring operation
//! — becomes one [`TelemetryEvent`] with a `sys_<name>` or `io_uring:<op>` function name.
//!
//! `PROCTITLE` is deliberately ignored: the kernel caches it per task, so after `execve` it can
//! still show the command line of the parent.

use super::{EventKind, TelemetryEvent, TelemetrySensor, collect_canaries, is_synthetic};
use std::collections::HashMap;
use std::path::Path;

pub struct AuditdSensor;

impl TelemetrySensor for AuditdSensor {
    fn name(&self) -> &'static str {
        "auditd"
    }

    fn read_jsonl_file(&self, path: &Path) -> Result<Vec<TelemetryEvent>, String> {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("failed to read audit log {}: {e}", path.display()))?;
        self.parse_jsonl_str(&String::from_utf8_lossy(&bytes))
    }

    fn parse_jsonl_str(&self, content: &str) -> Result<Vec<TelemetryEvent>, String> {
        let mut events = Vec::new();
        for group in group_records(content)? {
            events_of(&group, &mut events);
        }
        Ok(events)
    }

    /// One record per audit event. `PROCTITLE` lines are left out of captures: they are not used
    /// and may hold an unrelated command line (e.g. of the shell that launched TraceGap).
    fn records(&self, raw: &str) -> Vec<String> {
        group_records(raw)
            .unwrap_or_default()
            .iter()
            .map(|g| {
                g.iter()
                    .filter(|r| r.kind != "PROCTITLE")
                    .map(|r| r.line)
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .filter(|record| !record.is_empty())
            .collect()
    }

    fn parse_live_chunk(
        &self,
        chunk: &str,
        pending: &mut String,
    ) -> Result<Vec<TelemetryEvent>, String> {
        let pending_stamp = pending
            .lines()
            .find_map(|line| parse_record(line.trim_end()).map(|r| r.stamp));
        let continues_pending = pending_stamp.is_some_and(|stamp| {
            chunk
                .lines()
                .filter_map(|line| parse_record(line.trim_end()))
                .any(|r| r.stamp == stamp)
        });
        let combined: std::borrow::Cow<'_, str> = if continues_pending {
            let mut merged = String::with_capacity(pending.len() + chunk.len());
            merged.push_str(pending);
            merged.push_str(chunk);
            std::borrow::Cow::Owned(merged)
        } else {
            pending.clear();
            std::borrow::Cow::Borrowed(chunk)
        };
        let groups = match group_records(&combined) {
            Ok(groups) => groups,
            Err(err) => {
                pending.clear();
                return Err(err);
            }
        };
        let mut events = Vec::new();
        for group in &groups {
            events_of(group, &mut events);
        }
        let trailing = combined
            .lines()
            .rev()
            .find_map(|line| parse_record(line.trim_end()))
            .filter(|last| last.kind != "EOE")
            .map(|last| last.stamp);
        *pending = match trailing {
            Some(stamp) => groups
                .iter()
                .find(|g| g.first().is_some_and(|r| r.stamp == stamp))
                .map(|g| {
                    let mut buf = String::new();
                    for r in g {
                        buf.push_str(r.line);
                        buf.push('\n');
                    }
                    buf
                })
                .unwrap_or_default(),
            None => String::new(),
        };
        Ok(events)
    }
}

struct Record<'a> {
    line: &'a str,
    kind: &'a str,
    stamp: &'a str,
    /// Raw `key=value` fields.
    body: &'a str,
    /// Interpreted fields appended after a group separator by `log_format = ENRICHED`.
    enriched: &'a str,
}

fn parse_record(line: &str) -> Option<Record<'_>> {
    let start = line.find("type=")?;
    // Only an optional `node=<host>` prefix may precede the record type.
    if start != 0 && !line.starts_with("node=") {
        return None;
    }
    let rest = &line[start + "type=".len()..];
    let (kind, rest) = rest.split_once(" msg=audit(")?;
    let (stamp, body) = rest.split_once("):")?;
    let (body, enriched) = body.split_once('\u{1d}').unwrap_or((body, ""));
    Some(Record {
        line,
        kind,
        stamp,
        body: body.trim_start(),
        enriched,
    })
}

/// Groups lines into events by their stamp, in order of first appearance (records of concurrent
/// events may interleave).
fn group_records(content: &str) -> Result<Vec<Vec<Record<'_>>>, String> {
    let mut groups: Vec<Vec<Record<'_>>> = Vec::new();
    let mut index: HashMap<&str, usize> = HashMap::new();
    for (number, line) in content.lines().enumerate() {
        let line = line.trim_end();
        // A TraceGap capture starts with a JSON header line.
        if line.is_empty() || line.starts_with("{\"tracegap_capture\"") {
            continue;
        }
        let record = parse_record(line)
            .ok_or_else(|| format!("invalid audit record on line {}", number + 1))?;
        let slot = *index.entry(record.stamp).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[slot].push(record);
    }
    Ok(groups)
}

/// Iterates `key=value` pairs; a quoted value is returned with its quotes.
fn fields(mut body: &str) -> impl Iterator<Item = (&str, &str)> {
    std::iter::from_fn(move || {
        loop {
            body = body.trim_start();
            if body.is_empty() {
                return None;
            }
            let end_of_token = body.find(' ').unwrap_or(body.len());
            let Some(eq) = body[..end_of_token].find('=') else {
                body = &body[end_of_token..];
                continue;
            };
            let key = &body[..eq];
            let value = &body[eq + 1..];
            let length = match value.strip_prefix('"') {
                Some(inner) => inner.find('"').map_or(value.len(), |p| p + 2),
                None => value.find(' ').unwrap_or(value.len()),
            };
            body = &value[length..];
            return Some((key, &value[..length]));
        }
    })
}

fn field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    fields(body).find(|(k, _)| *k == key).map(|(_, v)| v)
}

/// Decodes an audit string: quoted literal, or hex when it holds bytes that need escaping.
fn text(value: &str) -> Option<String> {
    if let Some(inner) = value.strip_prefix('"') {
        return Some(inner.strip_suffix('"').unwrap_or(inner).to_string());
    }
    if value == "(null)" || value == "?" {
        return None;
    }
    match hex_bytes(value) {
        Some(bytes) => Some(String::from_utf8_lossy(&bytes).into_owned()),
        None => Some(value.to_string()),
    }
}

fn hex_bytes(value: &str) -> Option<Vec<u8>> {
    if value.is_empty()
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).ok())
        .collect()
}

/// Names of the syscalls the probes use, for logs without interpreted fields.
fn syscall_name(arch: &str, number: u32) -> Option<&'static str> {
    Some(match (arch, number) {
        ("c000003e", 1) => "write",
        ("c000003e", 2) => "open",
        ("c000003e", 9) => "mmap",
        ("c000003e", 10) => "mprotect",
        ("c000003e", 42) => "connect",
        ("c000003e", 44) => "sendto",
        ("c000003e", 56) => "clone",
        ("c000003e", 57) => "fork",
        ("c000003e", 58) => "vfork",
        ("c000003e", 59) => "execve",
        ("c000003e", 101) => "ptrace",
        ("c000003e", 257) => "openat",
        ("c000003e", 275) => "splice",
        ("c000003e", 311) => "process_vm_writev",
        ("c000003e", 322) => "execveat",
        ("c000003e", 323) => "userfaultfd",
        ("c00000b7", 56) => "openat",
        ("c00000b7", 64) => "write",
        ("c00000b7", 76) => "splice",
        ("c00000b7", 117) => "ptrace",
        ("c00000b7", 203) => "connect",
        ("c00000b7", 206) => "sendto",
        ("c00000b7", 220) => "clone",
        ("c00000b7", 221) => "execve",
        ("c00000b7", 222) => "mmap",
        ("c00000b7", 226) => "mprotect",
        ("c00000b7", 271) => "process_vm_writev",
        ("c00000b7", 281) => "execveat",
        ("c00000b7", 282) => "userfaultfd",
        ("c000003e" | "c00000b7", 426) => "io_uring_enter",
        ("c000003e" | "c00000b7", 435) => "clone3",
        ("c000003e" | "c00000b7", 437) => "openat2",
        ("c000003e" | "c00000b7", 438) => "pidfd_getfd",
        _ => return None,
    })
}

fn uring_op_name(op: u32) -> Option<&'static str> {
    Some(match op {
        16 => "connect",
        18 => "openat",
        26 => "send",
        28 => "openat2",
        _ => return None,
    })
}

/// The numeric arguments that identify a call, most distinctive first (see
/// `ProbeExecution::syscall_arg`). Pointer arguments are left out.
fn int_args(syscall: &str, body: &str) -> Vec<i64> {
    let keys: &[&str] = match syscall {
        "connect" | "sendto" | "write" | "userfaultfd" | "process_vm_writev" | "pidfd_getfd" => {
            &["a0"]
        }
        "ptrace" => &["a0", "a1"],
        "mprotect" => &["a1"],
        // The protection of a mapping, and the destination of a splice.
        "mmap" | "splice" => &["a2"],
        // The return value of a process-creation call is the child PID.
        "clone" | "clone3" | "fork" | "vfork" => {
            return field(body, "exit")
                .and_then(|v| v.parse().ok())
                .into_iter()
                .collect();
        }
        _ => &[],
    };
    keys.iter()
        .filter_map(|key| field(body, key))
        .filter_map(|v| u64::from_str_radix(v, 16).ok())
        .map(|v| v as i64)
        .collect()
}

fn destination(saddr: &str) -> Option<String> {
    let bytes = hex_bytes(saddr)?;
    // `sa_family` is in host (little-endian) order, the port in network order.
    let family = u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]);
    let port = u16::from_be_bytes([*bytes.get(2)?, *bytes.get(3)?]);
    match family {
        2 => {
            let ip: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
            Some(format!("{}:{port}", std::net::Ipv4Addr::from(ip)))
        }
        10 => {
            let ip: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            Some(format!("{}:{port}", std::net::Ipv6Addr::from(ip)))
        }
        _ => None,
    }
}

/// `argv[1..]` of an `execve`; long arguments arrive split as `a1[0]`, `a1[1]`, ...
fn exec_arguments(group: &[Record<'_>]) -> Option<String> {
    let mut args: Vec<(usize, String)> = Vec::new();
    for record in group.iter().filter(|r| r.kind == "EXECVE") {
        for (key, value) in fields(record.body) {
            let Some(rest) = key.strip_prefix('a') else {
                continue;
            };
            let position = rest.split('[').next().unwrap_or(rest);
            let (Ok(position), false) = (position.parse::<usize>(), rest.ends_with("_len")) else {
                continue;
            };
            let part = text(value).unwrap_or_default();
            match args.iter_mut().find(|(p, _)| *p == position) {
                Some((_, whole)) => whole.push_str(&part),
                None => args.push((position, part)),
            }
        }
    }
    args.sort_by_key(|(p, _)| *p);
    let joined: Vec<String> = args
        .into_iter()
        .filter(|(p, _)| *p > 0)
        .map(|(_, a)| a)
        .collect();
    (!joined.is_empty()).then(|| joined.join(" "))
}

fn events_of(group: &[Record<'_>], out: &mut Vec<TelemetryEvent>) {
    let cwd = group
        .iter()
        .find(|r| r.kind == "CWD")
        .and_then(|r| field(r.body, "cwd"))
        .and_then(text);
    let paths: Vec<String> = group
        .iter()
        .filter(|r| r.kind == "PATH" && field(r.body, "nametype") != Some("PARENT"))
        .filter_map(|r| field(r.body, "name").and_then(text))
        .filter(|p| !p.is_empty())
        .map(|p| match &cwd {
            Some(dir) if !p.starts_with('/') => format!("{}/{p}", dir.trim_end_matches('/')),
            _ => p,
        })
        .collect();
    let destinations: Vec<String> = group
        .iter()
        .filter(|r| r.kind == "SOCKADDR")
        .filter_map(|r| field(r.body, "saddr").and_then(destination))
        .collect();
    let has_uring = group.iter().any(|r| r.kind == "URINGOP");

    for record in group {
        let number = |key: &str| field(record.body, key).and_then(|v| v.parse::<u32>().ok());
        let (function, kind, ints, carries_objects) = match record.kind {
            "SYSCALL" => {
                let name = field(record.enriched, "SYSCALL")
                    .map(str::to_string)
                    .or_else(|| {
                        let arch = field(record.body, "arch")?;
                        let nr = number("syscall")?;
                        Some(syscall_name(arch, nr).map_or_else(|| nr.to_string(), str::to_string))
                    });
                let Some(name) = name else { continue };
                let kind = if name.starts_with("execve") {
                    EventKind::Exec
                } else {
                    EventKind::Tracepoint
                };
                let ints = int_args(&name, record.body);
                // Next to io_uring operations, paths and addresses belong to those operations.
                (format!("sys_{name}"), kind, ints, !has_uring)
            }
            "URINGOP" => {
                let name = field(record.enriched, "URING_OP")
                    .map(str::to_string)
                    .or_else(|| {
                        let op = number("uring_op")?;
                        Some(uring_op_name(op).map_or_else(|| op.to_string(), str::to_string))
                    });
                let Some(name) = name else { continue };
                (
                    format!("io_uring:{name}"),
                    EventKind::Tracepoint,
                    Vec::new(),
                    true,
                )
            }
            _ => continue,
        };
        let binary = field(record.body, "exe").and_then(text);
        let arguments = if kind == EventKind::Exec {
            exec_arguments(group)
        } else {
            None
        };
        // A connect operation owns the address; other operations of the same group do not.
        let takes_address = carries_objects
            && (record.kind == "SYSCALL"
                || function.ends_with("connect")
                || function.ends_with("send"));
        let event_paths = if carries_objects && !function.ends_with("connect") {
            paths.clone()
        } else {
            Vec::new()
        };
        let event_destinations = if takes_address {
            destinations.clone()
        } else {
            Vec::new()
        };
        let canaries = collect_canaries(
            binary.as_deref(),
            arguments.as_deref(),
            &event_paths,
            &[],
            None,
        );
        let synthetic_path = is_synthetic(binary.as_deref(), &event_paths);
        out.push(TelemetryEvent {
            sensor: "auditd".to_string(),
            kind,
            timestamp: record.stamp.split(':').next().map(str::to_string),
            function_name: Some(function),
            policy_name: field(record.body, "key").and_then(text),
            pid: number("pid"),
            binary,
            arguments,
            paths: event_paths,
            destinations: event_destinations,
            canaries,
            synthetic_path,
            int_args: ints,
            user_ns: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Vec<TelemetryEvent> {
        AuditdSensor.parse_jsonl_str(text).unwrap()
    }

    const OPEN: &str = "type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=5 items=2 pid=7 comm=\"tracegap\" exe=\"/opt/tracegap\" key=\"tg\"\u{1d}ARCH=x86_64 SYSCALL=openat\ntype=CWD msg=audit(1.0:1): cwd=\"/tmp\"\ntype=PATH msg=audit(1.0:1): item=0 name=\"/tmp/\" nametype=PARENT\ntype=PATH msg=audit(1.0:1): item=1 name=\"tg-io-classic-abc.canary\" nametype=CREATE";

    #[test]
    fn open_event_joins_its_records() {
        let events = parse(OPEN);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.function_name.as_deref(), Some("sys_openat"));
        assert_eq!(ev.pid, Some(7));
        assert_eq!(ev.paths, vec!["/tmp/tg-io-classic-abc.canary"]);
        assert_eq!(ev.canaries, vec!["tg-io-classic-abc"]);
        assert_eq!(ev.policy_name.as_deref(), Some("tg"));
    }

    #[test]
    fn raw_logs_without_interpreted_fields_and_hex_values() {
        // exe="/memfd:x (deleted)" in hex; syscall resolved from the number.
        let events = parse(
            "node=h type=SYSCALL msg=audit(1.0:2): arch=c000003e syscall=322 pid=9 exe=2F6D656D66643A78202864656C6574656429\ntype=EXECVE msg=audit(1.0:2): argc=3 a0=\"x\" a1=\"--canary\" a2=\"tg-exec-modern-abc\"\ntype=PROCTITLE msg=audit(1.0:2): proctitle=62617368",
        );
        assert_eq!(events[0].function_name.as_deref(), Some("sys_execveat"));
        assert_eq!(events[0].kind, EventKind::Exec);
        assert_eq!(events[0].binary.as_deref(), Some("/memfd:x (deleted)"));
        assert_eq!(
            events[0].arguments.as_deref(),
            Some("--canary tg-exec-modern-abc")
        );
        assert!(events[0].synthetic_path);
    }

    #[test]
    fn io_uring_operations_and_socket_addresses() {
        let events = parse(
            "type=URINGOP msg=audit(1.0:3): uring_op=16 success=yes pid=5\ntype=SYSCALL msg=audit(1.0:3): arch=c000003e syscall=426 a0=4 pid=5\ntype=SOCKADDR msg=audit(1.0:3): saddr=0200884D7F0000010000000000000000\ntype=URINGOP msg=audit(1.0:4): uring_op=18 pid=5\ntype=PATH msg=audit(1.0:4): item=0 name=(null) nametype=CREATE",
        );
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].function_name.as_deref(), Some("io_uring:connect"));
        assert_eq!(events[0].destinations, vec!["127.0.0.1:34893"]);
        assert!(
            events[1].destinations.is_empty(),
            "io_uring_enter owns no address"
        );
        assert_eq!(events[2].function_name.as_deref(), Some("io_uring:openat"));
        assert!(events[2].paths.is_empty());
    }

    #[test]
    fn identifying_arguments_per_syscall() {
        let line = |nr: u32, rest: &str| {
            format!("type=SYSCALL msg=audit(1.0:{nr}): arch=c000003e syscall={nr} pid=1 {rest}")
        };
        let ints = |nr, rest| parse(&line(nr, rest))[0].int_args.clone();
        assert_eq!(ints(1, "a0=2da a1=ff"), vec![730]);
        assert_eq!(ints(275, "a0=4 a1=0 a2=2db"), vec![731]);
        assert_eq!(ints(101, "a0=4 a1=365f a2=7ffc"), vec![4, 0x365f]);
        assert_eq!(ints(435, "exit=13922 a0=7ffc"), vec![13922]);
        assert!(ints(257, "a0=ffffff9c a1=5").is_empty());
    }

    #[test]
    fn interleaved_events_and_errors() {
        let mixed = "type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=42 a0=3 pid=1\ntype=SYSCALL msg=audit(1.0:2): arch=c000003e syscall=42 a0=4 pid=2\ntype=SOCKADDR msg=audit(1.0:1): saddr=020000507F0000010000000000000000";
        let events = parse(mixed);
        assert_eq!(events[0].destinations, vec!["127.0.0.1:80"]);
        assert!(events[1].destinations.is_empty());
        assert_eq!(AuditdSensor.records(mixed).len(), 2);
        let titled = format!("{mixed}\ntype=PROCTITLE msg=audit(1.0:1): proctitle=736563726574");
        assert!(!AuditdSensor.records(&titled).concat().contains("PROCTITLE"));
        assert_eq!(
            AuditdSensor
                .parse_jsonl_str("type=SYSCALL msg=audit(1.0:1): a=1\n{oops")
                .unwrap_err(),
            "invalid audit record on line 2"
        );
        // Truncated or hostile input must not panic.
        for odd in [
            "type=SYSCALL msg=audit(",
            "type=X msg=audit(1:1): k=\"",
            "type=SOCKADDR msg=audit(1:1): saddr=0200",
            "type=SYSCALL msg=audit(1:1): é=\"é pid=",
        ] {
            let _ = AuditdSensor.parse_jsonl_str(odd);
        }
    }

    #[test]
    fn live_chunk_rejoins_split_group_and_clears_on_eoe_or_new_stamp() {
        let mut pending = String::new();
        let first = AuditdSensor
            .parse_live_chunk(
                "type=SYSCALL msg=audit(1.0:10): arch=c000003e syscall=59 pid=9 exe=\"/bin/c\"\n",
                &mut pending,
            )
            .unwrap();
        assert_eq!(first.len(), 1);
        assert!(!first[0].contains_canary("tg-sentinel-flush-abc"));
        assert!(!pending.is_empty());

        let second = AuditdSensor
            .parse_live_chunk(
                "type=EXECVE msg=audit(1.0:10): argc=3 a0=\"c\" a1=\"--canary\" a2=\"tg-sentinel-flush-abc\"\n",
                &mut pending,
            )
            .unwrap();
        assert_eq!(second.len(), 1);
        assert!(second[0].contains_canary("tg-sentinel-flush-abc"));

        // A subsequent unrelated stamp drops the old pending group instead of re-emitting it.
        let third = AuditdSensor
            .parse_live_chunk(
                "type=SYSCALL msg=audit(1.0:11): arch=c000003e syscall=257 pid=1 exe=\"/bin/x\"\n",
                &mut pending,
            )
            .unwrap();
        assert_eq!(third.len(), 1);
        assert_eq!(third[0].pid, Some(1));
        assert!(pending.contains("1.0:11"));

        // An EOE record explicitly completes the group and clears `pending`.
        let fourth = AuditdSensor
            .parse_live_chunk("type=EOE msg=audit(1.0:11):\n", &mut pending)
            .unwrap();
        assert_eq!(fourth.len(), 1);
        assert!(pending.is_empty());
    }
}

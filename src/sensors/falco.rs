// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

//! Falco JSON output reader.
//!
//! Only `output_fields` is read, so the rules must list the fields TraceGap needs (see
//! `policies/falco/`): `evt.type`, `proc.pid`, `proc.exepath`, `proc.args`, `fd.name`, `fd.num`,
//! `evt.rawres` and, per syscall, a few `evt.rawarg.*` values. Each line becomes one event with a
//! `sys_<evt.type>` function name. Falco reports a successful `execveat` as `execve`.

use super::{
    EventKind, TelemetryEvent, TelemetrySensor, collect_canaries, is_path_like, is_synthetic,
};
use serde_json::{Map, Value};
use std::path::Path;

pub struct FalcoSensor;

impl TelemetrySensor for FalcoSensor {
    fn name(&self) -> &'static str {
        "falco"
    }

    fn read_jsonl_file(&self, path: &Path) -> Result<Vec<TelemetryEvent>, String> {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("failed to read Falco log {}: {e}", path.display()))?;
        self.parse_jsonl_str(&String::from_utf8_lossy(&bytes))
    }

    fn parse_jsonl_str(&self, content: &str) -> Result<Vec<TelemetryEvent>, String> {
        let mut events = Vec::new();
        for (number, line) in content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let root: Value = serde_json::from_str(line)
                .map_err(|e| format!("invalid JSON on line {} of Falco stream: {e}", number + 1))?;
            events.extend(normalize(&root));
        }
        Ok(events)
    }
}

fn normalize(root: &Value) -> Option<TelemetryEvent> {
    let fields = root.get("output_fields")?.as_object()?;
    let text = |key: &str| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != "<NA>")
    };
    let syscall = text("evt.type")?;
    let binary = text("proc.exepath").map(str::to_string);
    let arguments = text("proc.args").map(str::to_string);

    let mut paths = Vec::new();
    let mut destinations = Vec::new();
    if let Some(name) = text("fd.name") {
        // Sockets are named `local->remote`.
        match name.split_once("->") {
            Some((_, remote)) if !is_path_like(name) => destinations.push(remote.to_string()),
            _ => paths.push(name.to_string()),
        }
    }

    let kind = if syscall.starts_with("execve") {
        // The fd of an exec event is meaningless; the executable is `proc.exepath`.
        paths.clear();
        destinations.clear();
        EventKind::Exec
    } else {
        EventKind::Tracepoint
    };
    let int_args = int_args(syscall, fields);
    let canaries = collect_canaries(binary.as_deref(), arguments.as_deref(), &paths, &[], None);
    let synthetic_path = is_synthetic(binary.as_deref(), &paths);

    Some(TelemetryEvent {
        sensor: "falco".to_string(),
        kind,
        timestamp: root.get("time").and_then(Value::as_str).map(str::to_string),
        function_name: Some(format!("sys_{syscall}")),
        policy_name: root.get("rule").and_then(Value::as_str).map(str::to_string),
        pid: fields
            .get("proc.pid")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok()),
        binary,
        arguments,
        paths,
        destinations,
        canaries,
        synthetic_path,
        int_args,
        user_ns: None,
    })
}

/// The numeric arguments that identify a call, most distinctive first (see
/// `ProbeExecution::syscall_arg`).
fn int_args(syscall: &str, fields: &Map<String, Value>) -> Vec<i64> {
    let keys: &[&str] = match syscall {
        "connect" | "sendto" | "write" => &["fd.num"],
        "ptrace" => &["evt.rawarg.request", "evt.rawarg.pid"],
        "process_vm_writev" => &["evt.rawarg.pid"],
        "splice" => &["evt.rawarg.fd_out"],
        "pidfd_getfd" => &["evt.rawarg.pid_fd"],
        "mmap" => &["evt.rawarg.prot"],
        "mprotect" => &["evt.rawarg.length"],
        "userfaultfd" => &["evt.rawarg.flags"],
        // The parent's return value of a process-creation call is the child PID (0 in the child).
        "clone" | "clone3" | "fork" | "vfork" => {
            return fields
                .get("evt.rawres")
                .and_then(Value::as_i64)
                .filter(|&pid| pid > 0)
                .into_iter()
                .collect();
        }
        _ => &[],
    };
    keys.iter()
        .filter_map(|key| match fields.get(*key)? {
            Value::Number(n) => n.as_i64(),
            // Falco renders raw flag sets as bare hexadecimal strings.
            Value::String(s) => i64::from_str_radix(s, 16).ok(),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(fields: &str) -> TelemetryEvent {
        let line = format!(r#"{{"rule":"r","time":"t","output_fields":{{{fields}}}}}"#);
        FalcoSensor.parse_jsonl_str(&line).unwrap().remove(0)
    }

    #[test]
    fn sockets_files_and_identifying_arguments() {
        let ev = one(
            r#""evt.type":"connect","proc.pid":5,"fd.num":700,"fd.name":"127.0.0.1:1->127.0.0.1:2""#,
        );
        assert_eq!(ev.destinations, vec!["127.0.0.1:2"]);
        assert!(ev.paths.is_empty());
        assert_eq!(ev.int_args, vec![700]);
        assert_eq!(ev.function_name.as_deref(), Some("sys_connect"));

        let ev = one(r#""evt.type":"openat","fd.name":"/tmp/tg-io-classic-abc.canary","fd.num":3"#);
        assert_eq!(ev.paths, vec!["/tmp/tg-io-classic-abc.canary"]);
        assert_eq!(ev.canaries, vec!["tg-io-classic-abc"]);

        let ev = one(r#""evt.type":"userfaultfd","evt.rawarg.flags":"80801""#);
        assert_eq!(ev.int_args, vec![526_337]);
        let ev = one(r#""evt.type":"clone3","evt.rawres":42"#);
        assert_eq!(ev.int_args, vec![42]);
        assert!(
            one(r#""evt.type":"clone","evt.rawres":0"#)
                .int_args
                .is_empty()
        );
    }

    #[test]
    fn memfd_exec_is_synthetic() {
        let ev = one(
            r#""evt.type":"execve","proc.exepath":"memfd:tg_tg-exec-modern-abc","fd.name":null"#,
        );
        assert_eq!(ev.kind, EventKind::Exec);
        assert!(ev.synthetic_path);
    }

    #[test]
    fn other_lines_and_errors() {
        let skipped =
            "{\"tracegap_capture\":{}}\n\n{\"output\":\"x\"}\n[1]\n{\"output_fields\":{}}";
        assert!(FalcoSensor.parse_jsonl_str(skipped).unwrap().is_empty());
        let err = FalcoSensor.parse_jsonl_str("{}\n{oops").unwrap_err();
        assert!(
            err.starts_with("invalid JSON on line 2 of Falco stream"),
            "{err}"
        );
    }
}

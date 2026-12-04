// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{EventKind, TelemetryEvent, TelemetrySensor};
use serde_json::Value;
use std::path::Path;

/// Cilium Tetragon JSONL log reader and event normalizer.
#[derive(Debug, Default, Clone, Copy)]
pub struct TetragonSensor;

impl TelemetrySensor for TetragonSensor {
    fn name(&self) -> &'static str {
        "tetragon"
    }

    fn read_jsonl_file(&self, path: &Path) -> Result<Vec<TelemetryEvent>, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read Tetragon log {}: {e}", path.display()))?;
        self.parse_jsonl_str(&content)
    }

    fn parse_jsonl_str(&self, content: &str) -> Result<Vec<TelemetryEvent>, String> {
        let mut events = Vec::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let value: Value = serde_json::from_str(line)
                .map_err(|e| format!("invalid JSON on line {} of Tetragon stream: {e}", idx + 1))?;
            if let Some(ev) = normalize_tetragon_value(&value) {
                events.push(ev);
            }
        }
        Ok(events)
    }
}

fn normalize_tetragon_value(root: &Value) -> Option<TelemetryEvent> {
    let timestamp = root
        .get("time")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let (kind, payload) = if let Some(v) = root.get("process_exec") {
        (EventKind::Exec, v)
    } else if let Some(v) = root.get("process_kprobe") {
        (EventKind::Kprobe, v)
    } else if let Some(v) = root.get("process_tracepoint") {
        (EventKind::Tracepoint, v)
    } else if let Some(v) = root.get("process_lsm") {
        (EventKind::Lsm, v)
    } else {
        let v = root.get("process_exit")?;
        (EventKind::Exit, v)
    };

    let process = payload.get("process");
    let pid = process
        .and_then(|p| p.get("pid"))
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let binary = process
        .and_then(|p| p.get("binary"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let arguments = process
        .and_then(|p| p.get("arguments"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let policy_name = payload
        .get("policy_name")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let function_name = match kind {
        EventKind::Tracepoint => {
            let subsys = payload.get("subsys").and_then(Value::as_str);
            let event = payload.get("event").and_then(Value::as_str);
            match (subsys, event) {
                (Some(s), Some(e)) => Some(format!("{s}:{e}")),
                (None, Some(e)) => Some(e.to_string()),
                _ => None,
            }
        }
        _ => payload
            .get("function_name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    };

    let mut paths = Vec::new();
    let mut destinations = Vec::new();
    let mut string_args = Vec::new();

    if let Some(args) = payload.get("args").and_then(Value::as_array) {
        for arg in args {
            if let Some(s) = arg.get("string_arg").and_then(Value::as_str) {
                string_args.push(s.to_string());
                if s.starts_with('/') || s.contains(".canary") || s.contains("memfd:") {
                    paths.push(s.to_string());
                }
            }
            if let Some(file_path) = arg
                .get("file_arg")
                .and_then(|f| f.get("path"))
                .and_then(Value::as_str)
            {
                paths.push(file_path.to_string());
            }
            if let Some(sock) = arg.get("sock_arg") {
                let daddr = sock.get("daddr").and_then(Value::as_str);
                let dport = sock.get("dport").and_then(Value::as_u64);
                if let (Some(ip), Some(port)) = (daddr, dport) {
                    destinations.push(format!("{ip}:{port}"));
                }
            }
        }
    }

    let mut canaries = Vec::new();
    for text in binary
        .iter()
        .chain(arguments.iter())
        .chain(paths.iter())
        .chain(string_args.iter())
    {
        extract_canaries_from_str(text, &mut canaries);
    }
    if let Some(explicit) = payload.get("canary").and_then(Value::as_str) {
        push_unique(&mut canaries, explicit.to_string());
    }

    let synthetic_path = binary
        .as_ref()
        .is_some_and(|b| b.contains("memfd:") || b.contains("(deleted)"))
        || paths
            .iter()
            .any(|p| p.contains("memfd:") || p.contains("(deleted)"));

    Some(TelemetryEvent {
        sensor: "tetragon".to_string(),
        kind,
        timestamp,
        function_name,
        policy_name,
        pid,
        binary,
        arguments,
        paths,
        destinations,
        canaries,
        synthetic_path,
    })
}

fn extract_canaries_from_str(input: &str, out: &mut Vec<String>) {
    let mut rest = input;
    while let Some(start) = rest.find("tg-") {
        let slice = &rest[start..];
        let end = slice
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .unwrap_or(slice.len());
        let token = &slice[..end];
        if token.split('-').count() >= 4 {
            push_unique(out, token.to_string());
        }
        if end == 0 {
            break;
        }
        rest = &slice[end..];
    }
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

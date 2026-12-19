// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

pub mod auditd;
pub mod falco;
pub mod tetragon;

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Normalized telemetry event type across supported eBPF / audit sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Exec,
    Kprobe,
    Tracepoint,
    Lsm,
    Exit,
    Other,
}

/// Sensor-agnostic normalized telemetry record consumed by the correlator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub sensor: String,
    pub kind: EventKind,
    pub timestamp: Option<String>,
    pub function_name: Option<String>,
    pub policy_name: Option<String>,
    pub pid: Option<u32>,
    pub binary: Option<String>,
    pub arguments: Option<String>,
    pub paths: Vec<String>,
    pub destinations: Vec<String>,
    pub canaries: Vec<String>,
    pub synthetic_path: bool,
    /// Numeric hook arguments (e.g. the target PID of `process_vm_writev` or `ptrace`).
    #[serde(default)]
    pub int_args: Vec<i64>,
    /// Inode of the process's user namespace, when the sensor exports namespaces.
    #[serde(default)]
    pub user_ns: Option<u64>,
}

impl TelemetryEvent {
    /// Returns true if any extracted field contains the exact canary string.
    pub fn contains_canary(&self, canary: &str) -> bool {
        if self.canaries.iter().any(|c| c == canary) {
            return true;
        }
        let in_str = |opt: &Option<String>| opt.as_ref().is_some_and(|s| s.contains(canary));
        in_str(&self.binary)
            || in_str(&self.arguments)
            || self.paths.iter().any(|p| p.contains(canary))
    }

    /// Returns true if the event matches a hint path or socket endpoint (e.g. `127.0.0.1:PORT`).
    pub fn matches_target_hint(&self, hint: &str) -> bool {
        self.paths.iter().any(|p| p.contains(hint))
            || self.destinations.iter().any(|d| d == hint)
            || self.binary.as_ref().is_some_and(|b| b.contains(hint))
    }
}

/// Abstraction for telemetry log readers so future sensors (Falco, auditd) can plug in cleanly.
pub trait TelemetrySensor {
    fn name(&self) -> &'static str;
    fn read_jsonl_file(&self, path: &Path) -> Result<Vec<TelemetryEvent>, String>;
    fn parse_jsonl_str(&self, content: &str) -> Result<Vec<TelemetryEvent>, String>;
    /// Splits a raw log into the units a capture keeps or drops as a whole: one line per event,
    /// except for formats whose events span several lines.
    fn records(&self, raw: &str) -> Vec<String> {
        raw.lines().map(str::to_string).collect()
    }
    /// Parses a live log chunk, carrying over any trailing lines of an incomplete multi-line event
    /// in `pending` across polls. Single-line sensors leave `pending` empty.
    fn parse_live_chunk(
        &self,
        chunk: &str,
        pending: &mut String,
    ) -> Result<Vec<TelemetryEvent>, String> {
        let _ = pending;
        self.parse_jsonl_str(chunk)
    }
}

/// Names accepted by [`by_name`].
pub const SENSOR_NAMES: [&str; 3] = ["tetragon", "falco", "auditd"];

/// The reader for a sensor name.
pub fn by_name(name: &str) -> Result<Box<dyn TelemetrySensor>, String> {
    match name {
        "tetragon" => Ok(Box::new(tetragon::TetragonSensor)),
        "auditd" => Ok(Box::new(auditd::AuditdSensor)),
        "falco" => Ok(Box::new(falco::FalcoSensor)),
        other => Err(format!("unsupported sensor '{other}'")),
    }
}

pub(crate) fn is_path_like(s: &str) -> bool {
    s.starts_with('/') || s.contains(".canary") || s.contains("memfd:")
}

/// File-less execution shows up as a `memfd:` name, a `(deleted)` inode, or — for
/// `execveat(fd, "", AT_EMPTY_PATH)` as reported by Tetragon 1.8 — a `/dev/fd/N` path.
pub(crate) fn is_synthetic(binary: Option<&str>, paths: &[String]) -> bool {
    let synthetic = |s: &str| {
        s.contains("memfd:")
            || s.contains("(deleted)")
            || s.starts_with("/dev/fd/")
            || s.starts_with("/proc/self/fd/")
    };
    binary.is_some_and(synthetic) || paths.iter().any(|p| synthetic(p))
}

pub(crate) fn collect_canaries(
    binary: Option<&str>,
    arguments: Option<&str>,
    paths: &[String],
    string_args: &[String],
    explicit: Option<String>,
) -> Vec<String> {
    let mut canaries = Vec::new();
    for text in binary
        .into_iter()
        .chain(arguments)
        .chain(paths.iter().map(String::as_str))
        .chain(string_args.iter().map(String::as_str))
    {
        extract_canaries_from_str(text, &mut canaries);
    }
    if let Some(explicit) = explicit {
        push_unique(&mut canaries, explicit);
    }
    canaries
}

fn extract_canaries_from_str(input: &str, out: &mut Vec<String>) {
    let mut rest = input;
    while let Some(start) = rest.find("tg-") {
        let slice = &rest[start..];
        let end = slice
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .unwrap_or(slice.len());
        let token = &slice[..end];
        if token.split('-').count() >= 4 && !out.iter().any(|c| c == token) {
            out.push(token.to_string());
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

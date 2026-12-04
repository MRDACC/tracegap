// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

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
}

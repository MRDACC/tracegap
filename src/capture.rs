// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

//! Self-describing capture files: a `tracegap run` that can be replayed offline exactly.
//!
//! A capture is a JSONL file whose first line is a TraceGap header holding the probe executions
//! (PIDs, canaries, hints), followed by the raw sensor lines recorded during the run. `tracegap
//! correlate` detects the header and re-runs the live correlation rules, so a capture taken from a
//! real sensor reproduces the live report. Sensor parsers skip the header line (unknown event type).

use crate::correlator;
use crate::probes::PairExecution;
use crate::sensors::TelemetryEvent;
use crate::sensors::{self, TelemetrySensor};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// Current capture format version written by `run --save-capture`.
///
/// Version 2 adds `syscall_arg` and `new_user_ns` on probe legs; version 1 captures remain
/// readable with those fields defaulted.
pub const CAPTURE_VERSION: u32 = 2;
/// Lowest capture format version accepted when reading.
pub const MIN_CAPTURE_VERSION: u32 = 1;

/// Metadata stored on the first line of a capture file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureHeader {
    pub version: u32,
    pub sensor: String,
    /// PID of the `tracegap run` process that executed the probes.
    pub orchestrator_pid: u32,
    pub executions: Vec<PairExecution>,
}

#[derive(Serialize, Deserialize)]
struct HeaderLine<T> {
    tracegap_capture: T,
}

/// Serializes the header as a single JSONL line (with trailing newline).
pub fn header_line(header: &CaptureHeader) -> Result<String, String> {
    serde_json::to_string(&HeaderLine {
        tracegap_capture: header,
    })
    .map(|s| format!("{s}\n"))
    .map_err(|e| format!("failed to serialize capture header: {e}"))
}

/// Reads the capture header if `path` starts with one (`Ok(None)` for a plain sensor log).
pub fn read_header(path: &Path) -> Result<Option<CaptureHeader>, String> {
    let file = match File::open(path) {
        Ok(f) => f,
        // Not a capture we can read: let the sensor reader report the problem in its own words.
        Err(_) => return Ok(None),
    };
    let mut reader = BufReader::new(file);
    let mut first = String::new();
    // Plain logs can have very long lines; only a line that starts like a header is parsed.
    reader
        .read_line(&mut first)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let trimmed = first.trim();
    if !trimmed.starts_with("{\"tracegap_capture\"") {
        return Ok(None);
    }
    let line: HeaderLine<CaptureHeader> = serde_json::from_str(trimmed)
        .map_err(|e| format!("invalid TraceGap capture header in {}: {e}", path.display()))?;
    if !(MIN_CAPTURE_VERSION..=CAPTURE_VERSION).contains(&line.tracegap_capture.version) {
        return Err(format!(
            "unsupported capture version {} in {} (supported: {MIN_CAPTURE_VERSION}..={CAPTURE_VERSION})",
            line.tracegap_capture.version,
            path.display()
        ));
    }
    Ok(Some(line.tracegap_capture))
}

/// Selects the raw sensor records worth keeping in a capture: events from the run's own process
/// tree (orchestrator and probe children) plus any event that is evidence for a probe leg.
/// Unrelated host activity is dropped, which keeps captures small and free of other processes'
/// data. Records the sensor cannot normalize are dropped too.
pub fn select_capture_records(
    raw: &str,
    header: &CaptureHeader,
    sensor: &dyn TelemetrySensor,
) -> Vec<String> {
    let mut pids: HashSet<u32> = HashSet::from([header.orchestrator_pid]);
    for pair in &header.executions {
        pids.extend(pair.classic.pid);
        pids.extend(pair.modern.pid);
    }
    let relevant = |ev: &TelemetryEvent| {
        ev.pid.is_some_and(|p| pids.contains(&p))
            || header.executions.iter().any(|pair| {
                correlator::is_leg_evidence(ev, &pair.classic)
                    || correlator::is_leg_evidence(ev, &pair.modern)
            })
    };
    let mut records = sensor.records(raw);
    records.retain(|record| {
        sensor
            .parse_jsonl_str(record)
            .is_ok_and(|events| events.iter().any(relevant))
    });
    records
}

/// Correlates a file offline: a capture replays the live rules against its recorded executions;
/// a plain sensor log falls back to canary-token correlation.
pub fn correlate_path(
    sensor: &dyn TelemetrySensor,
    path: &Path,
) -> Result<correlator::CorrelationReport, String> {
    let header = read_header(path)?;
    // A capture knows which sensor produced it.
    let recorded = match &header {
        Some(h) if h.sensor != sensor.name() => Some(sensors::by_name(&h.sensor)?),
        _ => None,
    };
    let sensor = recorded.as_deref().unwrap_or(sensor);
    let events = sensor.read_jsonl_file(path)?;
    Ok(match header {
        Some(header) => {
            correlator::correlate_executions(&header.sensor, &header.executions, &events)
        }
        None => correlator::correlate_offline(sensor.name(), &events),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_header_accepts_v1_and_v2_and_rejects_others() {
        let dir = std::env::temp_dir().join(format!("tracegap-cap-ver-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (version, ok) in [(0, false), (1, true), (2, true), (3, false)] {
            let path = dir.join(format!("v{version}.capture"));
            let line = format!(
                "{{\"tracegap_capture\":{{\"version\":{version},\"sensor\":\"tetragon\",\"orchestrator_pid\":1,\"executions\":[]}}}}\n"
            );
            std::fs::write(&path, line).unwrap();
            let res = read_header(&path);
            if ok {
                assert_eq!(res.unwrap().unwrap().version, version);
            } else {
                assert!(
                    res.unwrap_err().contains("unsupported capture version"),
                    "version {version} should be rejected"
                );
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use crate::probes::{self, PairExecution, ProbeRole, ProbeSpecSnapshot};
use crate::sensors::{EventKind, TelemetryEvent};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The four-state differential visibility classification defined by TraceGap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VisibilityState {
    Detected,
    Partial,
    BlindSpot,
    InvalidControl,
}

impl fmt::Display for VisibilityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Detected => "DETECTED",
            Self::Partial => "PARTIAL",
            Self::BlindSpot => "BLIND_SPOT",
            Self::InvalidControl => "INVALID_CONTROL",
        };
        f.write_str(label)
    }
}

/// Correlation result for a single probe pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairFinding {
    pub spec: ProbeSpecSnapshot,
    pub status: VisibilityState,
    pub classic_events: usize,
    pub modern_events: usize,
    pub classic_hooks: Vec<String>,
    pub modern_hooks: Vec<String>,
    pub rationale: String,
}

/// Complete differential report across all evaluated pairs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationReport {
    pub sensor: String,
    pub total_events_parsed: usize,
    pub findings: Vec<PairFinding>,
    pub summary: ReportSummary,
}

/// Aggregate counts per visibility state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub detected: usize,
    pub partial: usize,
    pub blind_spot: usize,
    pub invalid_control: usize,
}

impl ReportSummary {
    fn record(&mut self, state: VisibilityState) {
        match state {
            VisibilityState::Detected => self.detected += 1,
            VisibilityState::Partial => self.partial += 1,
            VisibilityState::BlindSpot => self.blind_spot += 1,
            VisibilityState::InvalidControl => self.invalid_control += 1,
        }
    }
}

/// Correlates live probe executions against captured telemetry events.
pub fn correlate_executions(
    sensor: &str,
    executions: &[PairExecution],
    events: &[TelemetryEvent],
) -> CorrelationReport {
    let mut findings = Vec::with_capacity(executions.len());
    let mut summary = ReportSummary::default();

    for pair in executions {
        let classic_matches: Vec<&TelemetryEvent> = events
            .iter()
            .filter(|ev| matches_execution(ev, &pair.classic))
            .collect();
        let modern_matches: Vec<&TelemetryEvent> = events
            .iter()
            .filter(|ev| matches_execution(ev, &pair.modern))
            .collect();

        let finding = classify_pair(pair.spec.clone(), &classic_matches, &modern_matches);
        summary.record(finding.status);
        findings.push(finding);
    }

    CorrelationReport {
        sensor: sensor.to_string(),
        total_events_parsed: events.len(),
        findings,
        summary,
    }
}

/// Correlates offline JSONL telemetry fixtures using embedded `tg-<pair>-<role>-<id>` canaries.
pub fn correlate_offline(sensor: &str, events: &[TelemetryEvent]) -> CorrelationReport {
    let catalog = probes::catalog();
    let mut findings = Vec::new();
    let mut summary = ReportSummary::default();

    for spec in &catalog {
        let classic_prefix = format!("tg-{}-classic-", spec.id);
        let modern_prefix = format!("tg-{}-modern-", spec.id);

        let classic_matches: Vec<&TelemetryEvent> = events
            .iter()
            .filter(|ev| has_canary_prefix(ev, &classic_prefix))
            .collect();
        let modern_matches: Vec<&TelemetryEvent> = events
            .iter()
            .filter(|ev| has_canary_prefix(ev, &modern_prefix))
            .collect();

        // In offline mode, skip pairs that were not part of the fixture unless events exist for them,
        // or include all pairs when any pair is present? Including all catalog pairs shows complete matrix
        // (and marks uncaptured controls as INVALID_CONTROL). If fixture targets a single pair, still explicit.
        let finding = classify_pair(
            ProbeSpecSnapshot::from(spec),
            &classic_matches,
            &modern_matches,
        );
        summary.record(finding.status);
        findings.push(finding);
    }

    CorrelationReport {
        sensor: sensor.to_string(),
        total_events_parsed: events.len(),
        findings,
        summary,
    }
}

fn matches_execution(ev: &TelemetryEvent, exec: &probes::ProbeExecution) -> bool {
    if ev.contains_canary(&exec.canary) {
        return true;
    }
    // If the event explicitly carries canary tags for another leg/pair, do not cross-match.
    if !ev.canaries.is_empty() {
        return false;
    }
    if let Some(hint) = &exec.target_hint
        && ev.matches_target_hint(hint)
    {
        return true;
    }
    // When an event provides explicit paths or socket destinations, require them to match
    // `target_hint` rather than falling back to the shared orchestrator PID.
    if !ev.paths.is_empty() || !ev.destinations.is_empty() {
        return false;
    }
    // Only fall back to PID + hook semantics for pairs that spawn a dedicated child PID per leg
    // or have distinct syscall/hook identities per leg.
    if let Some(pid) = exec.pid
        && ev.pid == Some(pid)
        && ev.kind != EventKind::Exit
        && !matches!(exec.pair_id.as_str(), "io" | "net")
    {
        return matches_pair_semantics(ev, &exec.pair_id, exec.role);
    }
    false
}

fn matches_pair_semantics(ev: &TelemetryEvent, pair_id: &str, role: ProbeRole) -> bool {
    let func = ev.function_name.as_deref().unwrap_or("");
    match (pair_id, role) {
        ("exec", _) => {
            ev.kind == EventKind::Exec || func.contains("execve") || func.contains("bprm")
        }
        ("io", _) => func.contains("open") || func.contains("filp"),
        ("net", _) => func.contains("connect"),
        ("memory", ProbeRole::ClassicControl) => func.contains("ptrace"),
        ("memory", ProbeRole::ModernVariant) => func.contains("process_vm_writev"),
        ("process", _) => {
            func.contains("fork") || func.contains("clone") || func.contains("copy_process")
        }
        _ => false,
    }
}

fn has_canary_prefix(ev: &TelemetryEvent, prefix: &str) -> bool {
    ev.canaries.iter().any(|c| c.starts_with(prefix))
        || ev.arguments.as_ref().is_some_and(|a| a.contains(prefix))
        || ev.binary.as_ref().is_some_and(|b| b.contains(prefix))
        || ev.paths.iter().any(|p| p.contains(prefix))
}

fn classify_pair(
    spec: ProbeSpecSnapshot,
    classic_matches: &[&TelemetryEvent],
    modern_matches: &[&TelemetryEvent],
) -> PairFinding {
    let classic_hooks = collect_hook_names(classic_matches);
    let modern_hooks = collect_hook_names(modern_matches);

    if classic_matches.is_empty() {
        return PairFinding {
            spec,
            status: VisibilityState::InvalidControl,
            classic_events: 0,
            modern_events: modern_matches.len(),
            classic_hooks,
            modern_hooks,
            rationale: "Sensor failed to capture the classic control syscall; baseline policy or sensor configuration is invalid.".to_string(),
        };
    }

    if modern_matches.is_empty() {
        return PairFinding {
            spec,
            status: VisibilityState::BlindSpot,
            classic_events: classic_matches.len(),
            modern_events: 0,
            classic_hooks,
            modern_hooks,
            rationale: "Classic control was captured, but the modern kernel variant produced zero telemetry events.".to_string(),
        };
    }

    let has_deep_hook = modern_matches.iter().any(|ev| {
        matches!(
            ev.kind,
            EventKind::Kprobe | EventKind::Lsm | EventKind::Tracepoint
        )
    });
    let has_synthetic_only = modern_matches.iter().any(|ev| ev.synthetic_path) && !has_deep_hook;

    if has_synthetic_only {
        return PairFinding {
            spec,
            status: VisibilityState::Partial,
            classic_events: classic_matches.len(),
            modern_events: modern_matches.len(),
            classic_hooks,
            modern_hooks,
            rationale: "Modern variant emitted only synthetic/degraded execution metadata (memfd) without matching kprobe/LSM hook coverage.".to_string(),
        };
    }

    PairFinding {
        spec,
        status: VisibilityState::Detected,
        classic_events: classic_matches.len(),
        modern_events: modern_matches.len(),
        classic_hooks,
        modern_hooks,
        rationale: "Both classic control and modern variant captured with telemetry hook coverage."
            .to_string(),
    }
}

fn collect_hook_names(events: &[&TelemetryEvent]) -> Vec<String> {
    let mut hooks = Vec::new();
    for ev in events {
        let label = match (&ev.function_name, ev.kind) {
            (Some(func), _) => func.clone(),
            (None, EventKind::Exec) => "process_exec".to_string(),
            (None, EventKind::Exit) => "process_exit".to_string(),
            (None, _) => "unknown_hook".to_string(),
        };
        if !hooks.contains(&label) {
            hooks.push(label);
        }
    }
    hooks
}

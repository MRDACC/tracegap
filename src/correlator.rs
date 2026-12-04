// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use crate::probes::{self, PairExecution, ProbeExecution, ProbeRole, ProbeSpecSnapshot};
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
            .filter(|ev| is_leg_evidence(ev, &pair.classic))
            .collect();
        let modern_matches: Vec<&TelemetryEvent> = events
            .iter()
            .filter(|ev| is_leg_evidence(ev, &pair.modern))
            .collect();

        let finding = classify_pair(
            pair.spec.clone(),
            &classic_matches,
            &modern_matches,
            Some((&pair.classic, &pair.modern)),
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
            .filter(|ev| counts_for_pair(ev, spec.id, ProbeRole::ClassicControl))
            .collect();
        let modern_matches: Vec<&TelemetryEvent> = events
            .iter()
            .filter(|ev| has_canary_prefix(ev, &modern_prefix))
            .filter(|ev| counts_for_pair(ev, spec.id, ProbeRole::ModernVariant))
            .collect();

        // Every catalog pair is reported so the matrix is complete; pairs absent from the capture
        // surface as INVALID_CONTROL instead of being silently dropped.
        let finding = classify_pair(
            ProbeSpecSnapshot::from(spec),
            &classic_matches,
            &modern_matches,
            None,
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

/// Pairs whose two legs both run inside the orchestrator process (no dedicated child per leg),
/// so the PID cannot tell the legs apart.
fn legs_share_orchestrator_pid(pair_id: &str) -> bool {
    matches!(pair_id, "io" | "net")
}

/// Returns true if `ev` is telemetry evidence for the probe leg `exec` (live correlation rules).
pub fn is_leg_evidence(ev: &TelemetryEvent, exec: &ProbeExecution) -> bool {
    matches_execution(ev, exec) && counts_for_pair(ev, &exec.pair_id, exec.role)
}

/// Pair-specific filter applied after an event has been attributed to a leg.
///
/// Legs that spawn a canary child (`exec`, `process`) see that child carry the canary in its
/// arguments for its whole life, so everything it does afterwards (loading libraries, exiting, ...)
/// would otherwise count as evidence — e.g. a `sys_enter_openat` tracepoint from the memfd child
/// would turn a fileless exec into a "deep hook" detection. Only the hook family the pair actually
/// measures counts: exec hooks for `exec`, process-creation hooks for `process`.
fn counts_for_pair(ev: &TelemetryEvent, pair_id: &str, role: ProbeRole) -> bool {
    match pair_id {
        "exec" | "process" => matches_pair_semantics(ev, pair_id, role),
        _ => true,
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
    let dedicated_child = !legs_share_orchestrator_pid(&exec.pair_id);
    // A path/endpoint hint is enough for legs that share the orchestrator PID. Legs with a
    // dedicated child (exec, process, memory) may share the same hint — e.g. every leg that
    // execs `tracegap-canary` — so the PID must agree as well to avoid cross-pair matches.
    if let Some(hint) = &exec.target_hint
        && ev.matches_target_hint(hint)
        && (!dedicated_child || pids_compatible(ev.pid, exec.pid))
    {
        return true;
    }
    // When an event provides explicit paths or socket destinations, require them to match
    // `target_hint` rather than falling back to PID semantics.
    if !ev.paths.is_empty() || !ev.destinations.is_empty() {
        return false;
    }
    let Some(pid) = exec.pid else {
        return false;
    };
    if ev.kind == EventKind::Exit {
        return false;
    }
    if !dedicated_child {
        // Legs sharing the orchestrator PID can only be told apart by hook identity. The classic
        // network leg is the only one issuing a connect *syscall* (io_uring's IORING_OP_CONNECT
        // never does), so a syscall-level connect hook without socket details (e.g. the
        // `syscalls:sys_enter_connect` tracepoint) from the orchestrator belongs to it.
        return exec.pair_id == "net"
            && exec.role == ProbeRole::ClassicControl
            && ev.pid == Some(pid)
            && is_connect_syscall_hook(ev.function_name.as_deref().unwrap_or(""));
    }
    // Either the child itself emitted the event (execve, PTRACE_TRACEME, ...), or the orchestrator
    // acted on the child and the hook recorded the child's PID as a numeric argument
    // (e.g. `process_vm_writev(pid, ...)`, `ptrace(PTRACE_POKETEXT, pid, ...)`).
    if ev.pid == Some(pid) || ev.int_args.contains(&i64::from(pid)) {
        return matches_pair_semantics(ev, &exec.pair_id, exec.role);
    }
    false
}

fn is_connect_syscall_hook(func: &str) -> bool {
    func.contains("sys_enter_connect") || func.ends_with("sys_connect")
}

fn pids_compatible(event_pid: Option<u32>, exec_pid: Option<u32>) -> bool {
    match (event_pid, exec_pid) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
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
    legs: Option<(&ProbeExecution, &ProbeExecution)>,
) -> PairFinding {
    let finding = |status: VisibilityState, rationale: String| PairFinding {
        spec: spec.clone(),
        status,
        classic_events: classic_matches.len(),
        modern_events: modern_matches.len(),
        classic_hooks: collect_hook_names(classic_matches),
        modern_hooks: collect_hook_names(modern_matches),
        rationale,
    };
    let (classic_leg, modern_leg) = match legs {
        Some((c, m)) => (Some(c), Some(m)),
        None => (None, None),
    };

    if classic_matches.is_empty() {
        if let Some(leg) = classic_leg.filter(|l| !l.succeeded) {
            return finding(
                VisibilityState::InvalidControl,
                format!(
                    "Classic control probe failed to execute ({}); the pair cannot be assessed.",
                    failure_note(leg)
                ),
            );
        }
        return finding(
            VisibilityState::InvalidControl,
            "Sensor failed to capture the classic control syscall; baseline policy or sensor configuration is invalid.".to_string(),
        );
    }

    if modern_matches.is_empty() {
        // A modern leg that never ran (e.g. io_uring disabled by sysctl or seccomp) produces no
        // telemetry by construction: reporting BLIND_SPOT would be a false positive.
        if let Some(leg) = modern_leg.filter(|l| !l.succeeded) {
            return finding(
                VisibilityState::InvalidControl,
                format!(
                    "Classic control was captured, but the modern variant probe failed to execute ({}); a blind spot cannot be claimed.",
                    failure_note(leg)
                ),
            );
        }
        return finding(
            VisibilityState::BlindSpot,
            "Classic control was captured, but the modern kernel variant produced zero telemetry events.".to_string(),
        );
    }

    let has_deep_hook = modern_matches.iter().any(|ev| {
        matches!(
            ev.kind,
            EventKind::Kprobe | EventKind::Lsm | EventKind::Tracepoint
        )
    });
    let has_synthetic_only = modern_matches.iter().any(|ev| ev.synthetic_path) && !has_deep_hook;

    if has_synthetic_only {
        return finding(
            VisibilityState::Partial,
            "Modern variant emitted only synthetic/degraded execution metadata (memfd) without matching kprobe/LSM hook coverage.".to_string(),
        );
    }

    finding(
        VisibilityState::Detected,
        "Both classic control and modern variant captured with telemetry hook coverage."
            .to_string(),
    )
}

fn failure_note(leg: &ProbeExecution) -> &str {
    leg.notes.as_deref().unwrap_or("no details recorded")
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

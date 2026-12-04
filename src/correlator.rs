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

        let mut finding = classify_pair(
            pair.spec.clone(),
            &classic_matches,
            &modern_matches,
            Some((&pair.classic, &pair.modern)),
        );
        if let Some(note) = namespace_note(pair, events) {
            finding.rationale.push(' ');
            finding.rationale.push_str(&note);
        }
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
    let ids: Vec<&str> = catalog.iter().map(|spec| spec.id).collect();
    // `legs[2 * pair]` is the classic leg of a pair, `legs[2 * pair + 1]` the modern one.
    let mut legs: Vec<Vec<&TelemetryEvent>> = vec![Vec::new(); 2 * ids.len()];
    // One pass over the events, however many pairs there are.
    for ev in events {
        let mut tagged = tagged_legs(ev, &ids);
        while tagged != 0 {
            let leg = tagged.trailing_zeros() as usize;
            tagged &= tagged - 1;
            if counts_for_pair(ev, ids[leg / 2], ROLES[leg % 2].1) {
                legs[leg].push(ev);
            }
        }
    }

    let mut findings = Vec::new();
    let mut summary = ReportSummary::default();
    for (spec, matches) in catalog.iter().zip(legs.chunks(2)) {
        // Every catalog pair is reported so the matrix is complete; pairs absent from the capture
        // surface as INVALID_CONTROL instead of being silently dropped.
        let finding = classify_pair(
            ProbeSpecSnapshot::from(spec),
            &matches[0],
            &matches[1],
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

const ROLES: [(&str, ProbeRole); 2] = [
    ("classic-", ProbeRole::ClassicControl),
    ("modern-", ProbeRole::ModernVariant),
];

/// Bit set of the legs whose canary prefix (`tg-<pair>-<role>-`) appears anywhere in the event;
/// bit numbers index `legs` in [`correlate_offline`].
fn tagged_legs(ev: &TelemetryEvent, ids: &[&str]) -> u64 {
    let texts = ev
        .canaries
        .iter()
        .chain(&ev.arguments)
        .chain(&ev.binary)
        .chain(&ev.paths);
    let mut tagged = 0u64;
    for text in texts {
        for (at, marker) in text.match_indices("tg-") {
            let Some((id, rest)) = text[at + marker.len()..].split_once('-') else {
                continue;
            };
            let Some(pair) = ids.iter().position(|known| *known == id) else {
                continue;
            };
            if let Some(role) = ROLES.iter().position(|(tag, _)| rest.starts_with(tag)) {
                tagged |= 1 << (2 * pair + role);
            }
        }
    }
    tagged
}

/// Legs whose syscalls are issued by the orchestrator process itself, so the PID cannot tell
/// them apart from other legs.
fn runs_in_orchestrator(pair_id: &str, role: ProbeRole) -> bool {
    match pair_id {
        "io" | "net" | "openat2" | "send" | "splice" | "uffd" => true,
        "fdtheft" | "mmap" => role == ProbeRole::ModernVariant,
        _ => false,
    }
}

/// Returns true if `ev` is telemetry evidence for the probe leg `exec` (live correlation rules).
pub fn is_leg_evidence(ev: &TelemetryEvent, exec: &ProbeExecution) -> bool {
    matches_execution(ev, exec) && counts_for_pair(ev, &exec.pair_id, exec.role)
}

/// Pair-specific filter applied after an event has been attributed to a leg.
///
/// A leg is often visible through activity that says nothing about the technique under test: the
/// canary child carries the canary for its whole life (loading libraries, exiting, ...), a probe
/// file is opened before it is written, a socket is connected before data is sent. Only the hook
/// family the pair actually measures counts. The `io` pair covers the whole open/write/read
/// sequence and `memory` children carry no canary, so any attributed event counts for them.
fn counts_for_pair(ev: &TelemetryEvent, pair_id: &str, role: ProbeRole) -> bool {
    matches!(pair_id, "io" | "memory") || matches_pair_semantics(ev, pair_id, role)
}

fn matches_execution(ev: &TelemetryEvent, exec: &probes::ProbeExecution) -> bool {
    if ev.contains_canary(&exec.canary) {
        return true;
    }
    // If the event explicitly carries canary tags for another leg/pair, do not cross-match.
    if !ev.canaries.is_empty() {
        return false;
    }
    let shared = runs_in_orchestrator(&exec.pair_id, exec.role);
    // A path/endpoint hint is enough for legs that run in the orchestrator. Legs with a dedicated
    // child may share the same hint — e.g. every leg that execs `tracegap-canary` — so the PID
    // must agree as well to avoid cross-pair matches.
    if let Some(hint) = &exec.target_hint
        && ev.matches_target_hint(hint)
        && (shared || pids_compatible(ev.pid, exec.pid))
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
    if shared {
        if ev.pid != Some(pid) || !matches_pair_semantics(ev, &exec.pair_id, exec.role) {
            return false;
        }
        // io_uring operations carry no descriptor or flags. Each of these legs is the only one
        // submitting its operation through a ring.
        if is_uring_operation(ev) {
            return exec.role == ProbeRole::ModernVariant
                && matches!(exec.pair_id.as_str(), "io" | "net" | "send");
        }
        return match exec.syscall_arg {
            // The hook recorded the leg's distinctive argument (fixed fd, length, flags).
            Some(arg) => ev.int_args.first() == Some(&arg),
            // Captures recorded before `syscall_arg` existed: the classic network leg is the only
            // one issuing a connect *syscall* (IORING_OP_CONNECT never does).
            None => {
                exec.pair_id == "net"
                    && exec.role == ProbeRole::ClassicControl
                    && is_connect_syscall_hook(ev.function_name.as_deref().unwrap_or(""))
            }
        };
    }
    // Either the child itself emitted the event (execve, PTRACE_TRACEME, ...), or the orchestrator
    // acted on the child and the hook recorded the child's PID as a numeric argument
    // (e.g. `process_vm_writev(pid, ...)`, `ptrace(PTRACE_ATTACH, pid, ...)`).
    if ev.pid == Some(pid) || ev.int_args.contains(&i64::from(pid)) {
        return matches_pair_semantics(ev, &exec.pair_id, exec.role);
    }
    false
}

fn is_uring_operation(ev: &TelemetryEvent) -> bool {
    ev.function_name
        .as_deref()
        .is_some_and(|f| f.starts_with("io_uring:"))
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
    let has = |needles: &[&str]| needles.iter().any(|n| func.contains(n));
    let exec_hook = || ev.kind == EventKind::Exec || has(&["execve", "bprm"]);
    let classic = role == ProbeRole::ClassicControl;
    match pair_id {
        "exec" => exec_hook(),
        "io" => has(&["open", "filp"]),
        "net" => has(&["connect"]),
        "memory" if classic => has(&["ptrace"]),
        "memory" => has(&["process_vm_writev"]),
        "process" => has(&["fork", "clone", "copy_process", "wake_up_new_task"]),
        "openat2" => has(&["open", "filp", "fd_install"]),
        "send" => has(&["send"]),
        "splice" => has(&["write", "file_permission", "splice"]),
        "fdtheft" if classic => has(&["ptrace"]),
        "fdtheft" => has(&["pidfd_getfd"]),
        "mmap" if classic => exec_hook(),
        "mmap" => has(&["mmap"]),
        "uffd" if classic => has(&["mprotect"]),
        "uffd" => has(&["userfaultfd"]),
        _ => false,
    }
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

    // Some sensors record that an io_uring operation ran without saying on what (auditd logs a
    // ring `openat` with no path).
    if modern_matches
        .iter()
        .all(|ev| is_uring_operation(ev) && ev.paths.is_empty() && ev.destinations.is_empty())
    {
        return finding(
            VisibilityState::Partial,
            "Modern variant was recorded as an io_uring operation without the object it acted on."
                .to_string(),
        );
    }

    let has_deep_hook = modern_matches.iter().any(|ev| {
        matches!(
            ev.kind,
            EventKind::Kprobe | EventKind::Lsm | EventKind::Tracepoint
        )
    });
    // For file-less execution, exec telemetry is only as good as the binary it names. Marker-based
    // detection (`memfd:`, `(deleted)`, `/dev/fd/N`) depends on how a sensor spells it, so in live
    // mode any exec-only evidence that does not name the on-disk canary also counts as degraded.
    let lacks_backing_file = spec.id == "exec"
        && classic_leg
            .and_then(|leg| leg.target_hint.as_deref())
            .is_some_and(|disk| {
                !modern_matches
                    .iter()
                    .any(|ev| ev.binary.as_deref() == Some(disk))
            });
    let has_synthetic_only =
        !has_deep_hook && (lacks_backing_file || modern_matches.iter().any(|ev| ev.synthetic_path));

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

/// For the `process` pair, states whether the sensor reflects the namespace the `clone3` child was
/// created in. It qualifies the finding without changing its state, which measures creation only.
fn namespace_note(pair: &PairExecution, events: &[TelemetryEvent]) -> Option<String> {
    if pair.spec.id != "process" || !pair.modern.new_user_ns {
        return None;
    }
    let user_ns = |pid: Option<u32>| {
        let pid = pid?;
        events
            .iter()
            .filter(|ev| ev.pid == Some(pid))
            .filter(|ev| ev.binary.as_deref() == pair.modern.target_hint.as_deref())
            .find_map(|ev| ev.user_ns)
    };
    let note = match (user_ns(pair.classic.pid), user_ns(pair.modern.pid)) {
        (Some(a), Some(b)) if a != b => {
            "Namespace check: the sensor reports a new user namespace for the clone3 child."
        }
        (Some(_), Some(_)) => {
            "Namespace check: the sensor shows the clone3 child in the same user namespace; namespace creation is not reflected."
        }
        _ => {
            "Namespace check: not possible, the sensor exported no namespace data for the children."
        }
    };
    Some(note.to_string())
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

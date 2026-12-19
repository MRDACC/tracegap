// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

//! Runs the real benign probes (no privileges needed) and feeds synthetic sensor events shaped
//! like Tetragon output — built from the probes' real PIDs, paths and ports — through the
//! correlator. This checks the probe metadata and the correlator agree end to end.
#![cfg(target_os = "linux")]

use tracegap::correlator::{self, VisibilityState};
use tracegap::probes::{self, PairExecution, ProbeExecution};
use tracegap::sensors::TelemetrySensor;
use tracegap::sensors::tetragon::TetragonSensor;

fn run_all() -> Vec<PairExecution> {
    // SAFETY: this test binary contains a single test, so no other thread reads the environment concurrently.
    unsafe { std::env::set_var("TRACEGAP_CANARY_BIN", env!("CARGO_BIN_EXE_tracegap-canary")) };
    probes::run_pairs(None).expect("run probes")
}

/// A kernel-level (deep hook) event as the hardened policy would emit it for one leg.
fn hardened_event(leg: &ProbeExecution) -> String {
    let pid = leg.pid.unwrap_or(1);
    let hint = leg.target_hint.clone().unwrap_or_default();
    let orchestrator = std::process::id();
    let arg = leg.syscall_arg.unwrap_or_default();
    let classic = leg.canary.contains("-classic-");
    let body = match leg.pair_id.as_str() {
        "exec" => format!(
            r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"security_bprm_check","args":[{{"file_arg":{{"path":"{hint}"}}}}]"#
        ),
        "io" => format!(
            r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"security_file_open","args":[{{"file_arg":{{"path":"{hint}"}}}}]"#
        ),
        "net" => {
            let (ip, port) = hint.rsplit_once(':').unwrap();
            format!(
                r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"tcp_v4_connect","args":[{{"sock_arg":{{"daddr":"{ip}","dport":{port}}}}}]"#
            )
        }
        "memory" => {
            let func = if classic {
                "__x64_sys_ptrace"
            } else {
                "__x64_sys_process_vm_writev"
            };
            format!(
                r#""process":{{"pid":{orchestrator},"binary":"/x","arguments":""}},"function_name":"{func}","args":[{{"int_arg":{pid}}}]"#
            )
        }
        // sched_process_fork fires in the parent (orchestrator) and carries the child PID.
        "process" => {
            return format!(
                r#"{{"process_tracepoint":{{"process":{{"pid":{orchestrator},"binary":"/x","arguments":""}},"subsys":"sched","event":"sched_process_fork","args":[{{"int_arg":{pid}}}]}}}}"#
            );
        }
        "openat2" => format!(
            r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"fd_install","args":[{{"file_arg":{{"path":"{hint}"}}}}]"#
        ),
        "send" => {
            let (ip, port) = hint.rsplit_once(':').unwrap();
            format!(
                r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"tcp_sendmsg_locked","args":[{{"sock_arg":{{"daddr":"{ip}","dport":{port}}}}}]"#
            )
        }
        "splice" => format!(
            r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"__x64_sys_write","args":[{{"int_arg":{arg}}}]"#
        ),
        "fdtheft" if classic => format!(
            r#""process":{{"pid":{orchestrator},"binary":"/x","arguments":""}},"function_name":"__x64_sys_ptrace","args":[{{"int_arg":16}},{{"int_arg":{pid}}}]"#
        ),
        "fdtheft" => format!(
            r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"__x64_sys_pidfd_getfd","args":[{{"int_arg":{arg}}}]"#
        ),
        "mmap" if classic => format!(
            r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"security_bprm_check","args":[{{"file_arg":{{"path":"{hint}"}}}}]"#
        ),
        "mmap" => format!(
            r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"security_mmap_file","args":[{{"size_arg":"{arg}"}}]"#
        ),
        "uffd" => {
            let func = if classic {
                "__x64_sys_mprotect"
            } else {
                "__x64_sys_userfaultfd"
            };
            format!(
                r#""process":{{"pid":{pid},"binary":"/x","arguments":""}},"function_name":"{func}","args":[{{"size_arg":"{arg}"}}]"#
            )
        }
        other => panic!("unknown pair {other}"),
    };
    format!("{{\"process_kprobe\":{{{body}}}}}")
}

#[test]
fn real_probes_run_and_correlate_end_to_end() {
    let executions = run_all();
    assert_eq!(executions.len(), 11);

    for pair in &executions {
        for leg in [&pair.classic, &pair.modern] {
            assert!(leg.canary.starts_with(&format!("tg-{}-", pair.spec.id)));
            assert!(
                leg.succeeded || leg.notes.as_deref().is_some_and(|n| !n.is_empty()),
                "failed leg without explanation: {leg:?}"
            );
            if !leg.succeeded {
                eprintln!("note: probe leg unavailable in this environment: {leg:?}");
            }
        }
    }

    // No probe may leave its canary file behind.
    for pair in executions
        .iter()
        .filter(|p| matches!(p.spec.id.as_str(), "io" | "openat2" | "splice"))
    {
        for leg in [&pair.classic, &pair.modern] {
            if let Some(path) = leg.target_hint.as_deref() {
                assert!(!std::path::Path::new(path).exists(), "leftover {path}");
            }
        }
    }

    // Hardened-shaped events for every leg that ran: everything that ran must be DETECTED.
    let mut jsonl = String::new();
    for pair in &executions {
        for leg in [&pair.classic, &pair.modern] {
            if leg.succeeded {
                jsonl.push_str(&hardened_event(leg));
                jsonl.push('\n');
            }
        }
    }
    let events = TetragonSensor.parse_jsonl_str(&jsonl).unwrap();
    let report = correlator::correlate_executions("tetragon", &executions, &events);
    for (finding, pair) in report.findings.iter().zip(&executions) {
        if pair.classic.succeeded && pair.modern.succeeded {
            assert_eq!(
                finding.status,
                VisibilityState::Detected,
                "pair {}: {}",
                pair.spec.id,
                finding.rationale
            );
            assert_eq!(
                (finding.classic_events, finding.modern_events),
                (1, 1),
                "pair {} must not cross-match other legs",
                pair.spec.id
            );
        }
    }

    // Classic-only events (naive policy shape): every pair whose modern leg ran is a BLIND_SPOT.
    let mut classic_only = String::new();
    for pair in &executions {
        if pair.classic.succeeded {
            classic_only.push_str(&hardened_event(&pair.classic));
            classic_only.push('\n');
        }
    }
    let events = TetragonSensor.parse_jsonl_str(&classic_only).unwrap();
    let report = correlator::correlate_executions("tetragon", &executions, &events);
    for (finding, pair) in report.findings.iter().zip(&executions) {
        if pair.classic.succeeded && pair.modern.succeeded {
            assert_eq!(
                finding.status,
                VisibilityState::BlindSpot,
                "pair {}: {}",
                pair.spec.id,
                finding.rationale
            );
        }
    }
}

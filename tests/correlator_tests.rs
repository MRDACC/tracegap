// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use std::path::Path;
use tracegap::capture;
use tracegap::correlator::{self, VisibilityState};
use tracegap::probes::{self, PairExecution, ProbeExecution, ProbeRole, ProbeSpecSnapshot};
use tracegap::reports::{self, OutputFormat};
use tracegap::sensors::TelemetrySensor;
use tracegap::sensors::tetragon::TetragonSensor;

fn correlate_file(path: &str) -> correlator::CorrelationReport {
    capture::correlate_path(&TetragonSensor, Path::new(path)).expect("correlate fixture")
}

#[test]
fn real_captures_attribute_each_leg_to_the_expected_hook() {
    let hooks = |path: &str| -> Vec<(String, Vec<String>, Vec<String>)> {
        correlate_file(path)
            .findings
            .into_iter()
            .map(|f| (f.spec.id, f.classic_hooks, f.modern_hooks))
            .collect()
    };
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(
        hooks("testdata/naive_policy_tetragon.jsonl"),
        vec![
            (
                "exec".into(),
                s(&["__x64_sys_execve", "process_exec"]),
                s(&["process_exec"])
            ),
            ("io".into(), s(&["syscalls:sys_enter_openat"]), s(&[])),
            ("net".into(), s(&["syscalls:sys_enter_connect"]), s(&[])),
            ("memory".into(), s(&["__x64_sys_ptrace"]), s(&[])),
            ("process".into(), s(&["__x64_sys_clone"]), s(&[])),
            ("openat2".into(), s(&["syscalls:sys_enter_openat"]), s(&[])),
            ("send".into(), s(&["syscalls:sys_enter_sendto"]), s(&[])),
            ("splice".into(), s(&["syscalls:sys_enter_write"]), s(&[])),
            ("fdtheft".into(), s(&["__x64_sys_ptrace"]), s(&[])),
            (
                "mmap".into(),
                s(&["__x64_sys_execve", "process_exec"]),
                s(&[])
            ),
            ("uffd".into(), s(&["__x64_sys_mprotect"]), s(&[])),
        ]
    );
    assert_eq!(
        hooks("testdata/hardened_policy_tetragon.jsonl"),
        vec![
            (
                "exec".into(),
                s(&["security_bprm_check", "process_exec"]),
                s(&["security_bprm_check", "process_exec"])
            ),
            ("io".into(), s(&["fd_install"]), s(&["fd_install"])),
            ("net".into(), s(&["tcp_connect"]), s(&["tcp_connect"])),
            (
                "memory".into(),
                s(&["__x64_sys_ptrace", "security_ptrace_traceme"]),
                s(&["__x64_sys_process_vm_writev"])
            ),
            (
                "process".into(),
                s(&["sched:sched_process_fork"]),
                s(&["sched:sched_process_fork"])
            ),
            ("openat2".into(), s(&["fd_install"]), s(&["fd_install"])),
            (
                "send".into(),
                s(&["tcp_sendmsg_locked"]),
                s(&["tcp_sendmsg_locked"])
            ),
            (
                "splice".into(),
                s(&["syscalls:sys_enter_write"]),
                s(&["iter_file_splice_write"])
            ),
            (
                "fdtheft".into(),
                s(&["__x64_sys_ptrace"]),
                s(&["__x64_sys_pidfd_getfd"])
            ),
            (
                "mmap".into(),
                s(&["security_bprm_check", "process_exec"]),
                s(&["security_mmap_file"])
            ),
            (
                "uffd".into(),
                s(&["__x64_sys_mprotect"]),
                s(&["__x64_sys_userfaultfd"])
            ),
        ]
    );
}

#[test]
fn synthetic_canary_fixtures_still_work_in_legacy_offline_mode() {
    // Hand-written logs without a capture header use canary-token correlation.
    let naive = correlate_file("testdata/synthetic/naive_policy_canaries.jsonl");
    assert_eq!((naive.summary.partial, naive.summary.blind_spot), (1, 10));
    let hardened = correlate_file("testdata/synthetic/hardened_policy_canaries.jsonl");
    assert_eq!(hardened.summary.detected, 11);
}

#[test]
fn offline_naive_policy_exposes_partial_and_blind_spots() {
    // Real capture: Tetragon v1.8.0, Linux 7.3, policies/naive.
    let report = correlate_file("testdata/naive_policy_tetragon.jsonl");

    assert_eq!(report.findings.len(), 11);
    assert_eq!(report.findings[0].spec.id, "exec");
    assert_eq!(report.findings[0].status, VisibilityState::Partial);
    assert_eq!(report.findings[1].spec.id, "io");
    assert_eq!(report.findings[1].status, VisibilityState::BlindSpot);
    assert_eq!(report.findings[2].spec.id, "net");
    assert_eq!(report.findings[2].status, VisibilityState::BlindSpot);
    assert_eq!(report.findings[3].spec.id, "memory");
    assert_eq!(report.findings[3].status, VisibilityState::BlindSpot);
    assert_eq!(report.findings[4].spec.id, "process");
    assert_eq!(report.findings[4].status, VisibilityState::BlindSpot);

    assert_eq!(report.summary.detected, 0);
    assert_eq!(report.summary.partial, 1);
    assert_eq!(report.summary.blind_spot, 10);
    assert_eq!(report.summary.invalid_control, 0);
}

#[test]
fn offline_hardened_policy_detects_all_pairs() {
    // Real capture: Tetragon v1.8.0, Linux 7.3, policies/hardened.
    let report = correlate_file("testdata/hardened_policy_tetragon.jsonl");

    assert_eq!(report.findings.len(), 11);
    for finding in &report.findings {
        assert_eq!(
            finding.status,
            VisibilityState::Detected,
            "expected DETECTED for pair {}",
            finding.spec.id
        );
    }
    assert_eq!(report.summary.detected, 11);
    assert_eq!(report.summary.partial, 0);
    assert_eq!(report.summary.blind_spot, 0);
    assert_eq!(report.summary.invalid_control, 0);
}

#[test]
fn missing_classic_control_is_flagged_invalid_control() {
    let sensor = TetragonSensor;
    let events = sensor
        .read_jsonl_file(Path::new("testdata/invalid_control_tetragon.jsonl"))
        .expect("read invalid control fixture");
    let report = correlator::correlate_offline(sensor.name(), &events);

    assert_eq!(report.findings[0].spec.id, "exec");
    assert_eq!(report.findings[0].status, VisibilityState::InvalidControl);
    assert_eq!(report.summary.invalid_control, 11);
}

#[test]
fn sarif_export_contains_valid_schema_and_results() {
    let report = correlate_file("testdata/naive_policy_tetragon.jsonl");

    let sarif_str = reports::render(&report, OutputFormat::Sarif).expect("render sarif");
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid sarif json");

    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "TraceGap");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        11
    );
    // 1 PARTIAL + 10 BLIND_SPOT = 11 actionable SARIF results
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 11);
}

#[test]
fn execution_correlation_matches_target_hint_without_cli_canary() {
    let jsonl = r#"{"process_kprobe":{"process":{"pid":777,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_connect","args":[{"sock_arg":{"saddr":"127.0.0.1","daddr":"127.0.0.1","dport":51234,"protocol":"IPPROTO_TCP"}}]},"time":"2026-01-15T10:00:00Z"}"#;
    let sensor = TetragonSensor;
    let events = sensor.parse_jsonl_str(jsonl).expect("parse jsonl");

    let net_spec = probes::catalog()
        .into_iter()
        .find(|s| s.id == "net")
        .expect("net spec");

    let pair = PairExecution {
        spec: ProbeSpecSnapshot::from(&net_spec),
        run_id: "test123".to_string(),
        classic: ProbeExecution {
            pair_id: "net".to_string(),
            role: ProbeRole::ClassicControl,
            canary: "tg-net-classic-test123".to_string(),
            pid: Some(777),
            target_hint: Some("127.0.0.1:51234".to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: true,
            notes: None,
        },
        modern: ProbeExecution {
            pair_id: "net".to_string(),
            role: ProbeRole::ModernVariant,
            canary: "tg-net-modern-test123".to_string(),
            pid: Some(777),
            target_hint: Some("127.0.0.1:51235".to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: true,
            notes: None,
        },
    };

    let report = correlator::correlate_executions(sensor.name(), &[pair], &events);
    assert_eq!(report.findings[0].status, VisibilityState::BlindSpot);
    assert_eq!(report.findings[0].classic_events, 1);
    assert_eq!(report.findings[0].modern_events, 0);
}

// ---------------------------------------------------------------------------------------------
// Live-mode correlation edge cases
// ---------------------------------------------------------------------------------------------

fn spec(id: &str) -> ProbeSpecSnapshot {
    let spec = probes::catalog()
        .into_iter()
        .find(|s| s.id == id)
        .expect("known spec");
    ProbeSpecSnapshot::from(&spec)
}

fn leg(pair: &str, role: ProbeRole, pid: Option<u32>, hint: Option<&str>) -> ProbeExecution {
    let tag = match role {
        ProbeRole::ClassicControl => "classic",
        ProbeRole::ModernVariant => "modern",
    };
    ProbeExecution {
        pair_id: pair.to_string(),
        role,
        canary: format!("tg-{pair}-{tag}-abcdef123456"),
        pid,
        target_hint: hint.map(str::to_string),
        syscall_arg: None,
        new_user_ns: false,
        succeeded: true,
        notes: None,
    }
}

fn pair(id: &str, classic: ProbeExecution, modern: ProbeExecution) -> PairExecution {
    PairExecution {
        spec: spec(id),
        run_id: "abcdef123456".to_string(),
        classic,
        modern,
    }
}

fn parse(jsonl: &str) -> Vec<tracegap::sensors::TelemetryEvent> {
    TetragonSensor.parse_jsonl_str(jsonl).expect("parse jsonl")
}

const IO_CLASSIC_EVENT: &str = r#"{"process_kprobe":{"process":{"pid":500,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_openat","args":[{"string_arg":"/tmp/tg-io-classic-abcdef123456.canary"}]}}"#;

#[test]
fn modern_probe_that_failed_to_run_is_not_reported_as_blind_spot() {
    let mut modern = leg(
        "io",
        ProbeRole::ModernVariant,
        Some(500),
        Some("/tmp/tg-io-modern-abcdef123456.canary"),
    );
    modern.succeeded = false;
    modern.notes = Some("io_uring_setup failed: Operation not permitted".to_string());
    let classic = leg(
        "io",
        ProbeRole::ClassicControl,
        Some(500),
        Some("/tmp/tg-io-classic-abcdef123456.canary"),
    );

    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("io", classic, modern)],
        &parse(IO_CLASSIC_EVENT),
    );
    let finding = &report.findings[0];
    assert_eq!(finding.classic_events, 1);
    assert_eq!(finding.status, VisibilityState::InvalidControl);
    assert!(
        finding.rationale.contains("io_uring_setup failed"),
        "{}",
        finding.rationale
    );
    assert_eq!(report.summary.blind_spot, 0);
}

#[test]
fn modern_probe_that_ran_without_telemetry_is_a_blind_spot() {
    let classic = leg(
        "io",
        ProbeRole::ClassicControl,
        Some(500),
        Some("/tmp/tg-io-classic-abcdef123456.canary"),
    );
    let modern = leg(
        "io",
        ProbeRole::ModernVariant,
        Some(500),
        Some("/tmp/tg-io-modern-abcdef123456.canary"),
    );
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("io", classic, modern)],
        &parse(IO_CLASSIC_EVENT),
    );
    assert_eq!(report.findings[0].status, VisibilityState::BlindSpot);
}

#[test]
fn classic_probe_failure_is_explained_in_invalid_control_rationale() {
    let mut classic = leg("exec", ProbeRole::ClassicControl, None, None);
    classic.succeeded = false;
    classic.notes = Some("could not locate tracegap-canary binary".to_string());
    let modern = leg("exec", ProbeRole::ModernVariant, Some(42), None);
    let report =
        correlator::correlate_executions("tetragon", &[pair("exec", classic, modern)], &[]);
    let finding = &report.findings[0];
    assert_eq!(finding.status, VisibilityState::InvalidControl);
    assert!(
        finding.rationale.contains("could not locate"),
        "{}",
        finding.rationale
    );
}

#[test]
fn memory_modern_leg_matches_orchestrator_event_carrying_child_pid() {
    // Live shape from the hardened policy: the orchestrator (pid 100) calls
    // process_vm_writev(child_pid=201, ...); the classic child (pid 200) calls ptrace(TRACEME).
    let jsonl = concat!(
        r#"{"process_kprobe":{"process":{"pid":200,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_ptrace","args":[{"int_arg":0},{"int_arg":0}]}}"#,
        "\n",
        r#"{"process_kprobe":{"process":{"pid":100,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_process_vm_writev","args":[{"int_arg":201}]}}"#,
    );
    let classic = leg(
        "memory",
        ProbeRole::ClassicControl,
        Some(200),
        Some("pid:200"),
    );
    let modern = leg(
        "memory",
        ProbeRole::ModernVariant,
        Some(201),
        Some("pid:201"),
    );
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("memory", classic.clone(), modern.clone())],
        &parse(jsonl),
    );
    let finding = &report.findings[0];
    assert_eq!(finding.status, VisibilityState::Detected);
    assert_eq!((finding.classic_events, finding.modern_events), (1, 1));
    assert_eq!(finding.modern_hooks, vec!["__x64_sys_process_vm_writev"]);

    // Same hook aimed at an unrelated PID must not count.
    let unrelated = jsonl.replace("\"int_arg\":201", "\"int_arg\":999");
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("memory", classic, modern)],
        &parse(&unrelated),
    );
    assert_eq!(report.findings[0].status, VisibilityState::BlindSpot);
}

#[test]
fn legs_sharing_a_binary_hint_do_not_cross_match_other_pids() {
    // Both exec legs run the same canary binary. The classic child's execve (pid 300) must not
    // be credited to the modern child (pid 301).
    let jsonl = r#"{"process_kprobe":{"process":{"pid":300,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_execve","args":[{"string_arg":"/usr/local/bin/tracegap-canary"}]}}"#;
    let bin = Some("/usr/local/bin/tracegap-canary");
    let classic = leg("exec", ProbeRole::ClassicControl, Some(300), bin);
    let modern = leg("exec", ProbeRole::ModernVariant, Some(301), bin);
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("exec", classic, modern)],
        &parse(jsonl),
    );
    let finding = &report.findings[0];
    assert_eq!((finding.classic_events, finding.modern_events), (1, 0));
    assert_eq!(finding.status, VisibilityState::BlindSpot);
}

#[test]
fn process_pair_counts_creation_hooks_not_the_childs_exec() {
    // Real naive-policy shape (Tetragon 1.8): fork() is seen as __x64_sys_clone in the orchestrator
    // (pid 100) with the child PID as return value; clone3 has no hook. Both children then execve
    // the canary, which says nothing about whether process *creation* was visible.
    let jsonl = concat!(
        r#"{"process_kprobe":{"process":{"pid":100,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_clone","args":[{"size_arg":"18874385"}],"return":{"int_arg":300}}}"#,
        "\n",
        r#"{"process_kprobe":{"process":{"pid":300,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_execve","args":[{"string_arg":"/usr/local/bin/tracegap-canary"}]}}"#,
        "\n",
        r#"{"process_kprobe":{"process":{"pid":301,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_execve","args":[{"string_arg":"/usr/local/bin/tracegap-canary"}]}}"#,
        "\n",
        r#"{"process_exec":{"process":{"pid":301,"binary":"/usr/local/bin/tracegap-canary","arguments":"--canary tg-process-modern-abcdef123456 --role modern --pair process"}}}"#,
    );
    let bin = Some("/usr/local/bin/tracegap-canary");
    let classic = leg("process", ProbeRole::ClassicControl, Some(300), bin);
    let modern = leg("process", ProbeRole::ModernVariant, Some(301), bin);
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("process", classic, modern)],
        &parse(jsonl),
    );
    let finding = &report.findings[0];
    assert_eq!(finding.classic_hooks, vec!["__x64_sys_clone"]);
    assert_eq!((finding.classic_events, finding.modern_events), (1, 0));
    assert_eq!(finding.status, VisibilityState::BlindSpot);
}

#[test]
fn net_classic_matches_connect_syscall_tracepoint_without_socket_details() {
    // Naive policy on kernels where __x64_sys_connect kprobes never fire: the stable
    // syscalls:sys_enter_connect tracepoint only carries the fd.
    let jsonl = r#"{"process_tracepoint":{"process":{"pid":500,"binary":"/usr/local/bin/tracegap","arguments":"run"},"subsys":"syscalls","event":"sys_enter_connect","args":[{"int_arg":3}]}}"#;
    let classic = leg(
        "net",
        ProbeRole::ClassicControl,
        Some(500),
        Some("127.0.0.1:4000"),
    );
    let modern = leg(
        "net",
        ProbeRole::ModernVariant,
        Some(500),
        Some("127.0.0.1:4001"),
    );
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("net", classic.clone(), modern.clone())],
        &parse(jsonl),
    );
    assert_eq!(report.findings[0].status, VisibilityState::BlindSpot);
    assert_eq!(
        report.findings[0].classic_hooks,
        vec!["syscalls:sys_enter_connect"]
    );

    // The same hook from another process is not evidence.
    let other = jsonl.replace("\"pid\":500", "\"pid\":501");
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("net", classic, modern)],
        &parse(&other),
    );
    assert_eq!(report.findings[0].status, VisibilityState::InvalidControl);
}

#[test]
fn exec_memfd_process_exec_only_is_partial_in_live_mode() {
    let jsonl = concat!(
        r#"{"process_exec":{"process":{"pid":10,"binary":"/usr/local/bin/tracegap-canary","arguments":"--canary tg-exec-classic-abcdef123456 --role classic --pair exec"}}}"#,
        "\n",
        r#"{"process_exec":{"process":{"pid":11,"binary":"/memfd:tg_tg-exec-modern-abcdef123456 (deleted)","arguments":"--canary tg-exec-modern-abcdef123456 --role modern --pair exec"}}}"#,
    );
    let classic = leg(
        "exec",
        ProbeRole::ClassicControl,
        Some(10),
        Some("/usr/local/bin/tracegap-canary"),
    );
    let modern = leg(
        "exec",
        ProbeRole::ModernVariant,
        Some(11),
        Some("/memfd:tg_tg-exec-modern-abcdef123456"),
    );
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("exec", classic, modern)],
        &parse(jsonl),
    );
    assert_eq!(report.findings[0].status, VisibilityState::Partial);
    assert_eq!(report.findings[0].modern_hooks, vec!["process_exec"]);
}

#[test]
fn events_tagged_with_another_runs_canary_never_match() {
    let jsonl = r#"{"process_kprobe":{"process":{"pid":500,"binary":"/usr/local/bin/tracegap","arguments":"run"},"function_name":"__x64_sys_openat","args":[{"string_arg":"/tmp/tg-io-classic-ffffffffffff.canary"}]}}"#;
    let classic = leg(
        "io",
        ProbeRole::ClassicControl,
        Some(500),
        Some("/tmp/tg-io-classic-abcdef123456.canary"),
    );
    let modern = leg(
        "io",
        ProbeRole::ModernVariant,
        Some(500),
        Some("/tmp/tg-io-modern-abcdef123456.canary"),
    );
    let report =
        correlator::correlate_executions("tetragon", &[pair("io", classic, modern)], &parse(jsonl));
    assert_eq!(report.findings[0].status, VisibilityState::InvalidControl);
    assert_eq!(report.findings[0].classic_events, 0);
}

#[test]
fn exit_events_are_ignored_by_pid_fallback() {
    let jsonl =
        r#"{"process_exit":{"process":{"pid":77,"binary":"/usr/bin/true","arguments":""}}}"#;
    let classic = leg("process", ProbeRole::ClassicControl, Some(77), None);
    let modern = leg("process", ProbeRole::ModernVariant, Some(78), None);
    let report = correlator::correlate_executions(
        "tetragon",
        &[pair("process", classic, modern)],
        &parse(jsonl),
    );
    assert_eq!(report.findings[0].classic_events, 0);
}

// ---------------------------------------------------------------------------------------------
// Report rendering
// ---------------------------------------------------------------------------------------------

fn naive_report() -> correlator::CorrelationReport {
    correlate_file("testdata/naive_policy_tetragon.jsonl")
}

#[test]
fn terminal_report_without_color_has_no_ansi_escapes_and_stays_aligned() {
    let report = naive_report();
    let plain = reports::render_with_color(&report, OutputFormat::Terminal, false).unwrap();
    assert!(!plain.contains('\x1b'), "{plain}");
    assert!(plain.contains("BLIND_SPOT"));
    assert!(plain.contains("Summary: DETECTED=0  PARTIAL=1  BLIND_SPOT=10  INVALID_CONTROL=0"));

    let colored = reports::render(&report, OutputFormat::Terminal).unwrap();
    assert!(colored.contains("\x1b[31mBLIND_SPOT\x1b[0m"));
    // Stripping escapes from the colored output must give exactly the plain output.
    let stripped = colored
        .replace("\x1b[31m", "")
        .replace("\x1b[32m", "")
        .replace("\x1b[33m", "")
        .replace("\x1b[35m", "")
        .replace("\x1b[0m", "");
    assert_eq!(stripped, plain);
}

#[test]
fn sarif_locations_point_to_existing_files_and_rule_names_are_identifiers() {
    let sarif_str = reports::render(&naive_report(), OutputFormat::Sarif).unwrap();
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
    let run = &sarif["runs"][0];

    assert_eq!(
        run["tool"]["driver"]["informationUri"],
        "https://github.com/MRDACC/tracegap"
    );
    for rule in run["tool"]["driver"]["rules"].as_array().unwrap() {
        let name = rule["name"].as_str().unwrap();
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric()), "{name}");
    }
    for result in run["results"].as_array().unwrap() {
        let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(
            Path::new(uri).is_file(),
            "SARIF location does not exist: {uri}"
        );
        assert_ne!(result["level"], "none");
    }
}

#[test]
fn json_report_round_trips() {
    let report = naive_report();
    let json = reports::render(&report, OutputFormat::Json).unwrap();
    let back: correlator::CorrelationReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back, report);
}

#[test]
fn telemetry_event_json_without_int_args_still_deserializes() {
    let json = r#"{"sensor":"tetragon","kind":"exec","timestamp":null,"function_name":null,"policy_name":null,"pid":1,"binary":null,"arguments":null,"paths":[],"destinations":[],"canaries":[],"synthetic_path":false}"#;
    let ev: tracegap::sensors::TelemetryEvent = serde_json::from_str(json).unwrap();
    assert!(ev.int_args.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Attribution rules of the newer pairs
// ---------------------------------------------------------------------------------------------

/// A leg running in the orchestrator (pid 100), identified by its syscall argument.
fn orchestrator_leg(pair: &str, role: ProbeRole, arg: i64) -> ProbeExecution {
    let mut leg = leg(pair, role, Some(100), None);
    leg.syscall_arg = Some(arg);
    leg
}

fn kprobe(pid: u32, func: &str, args: &str) -> String {
    format!(
        r#"{{"process_kprobe":{{"process":{{"pid":{pid},"binary":"/opt/tracegap","arguments":"run"}},"function_name":"{func}","args":[{args}]}}}}"#
    )
}

fn single(
    pair_id: &str,
    classic: ProbeExecution,
    modern: ProbeExecution,
    jsonl: &str,
) -> correlator::PairFinding {
    correlator::correlate_executions("tetragon", &[pair(pair_id, classic, modern)], &parse(jsonl))
        .findings
        .remove(0)
}

#[test]
fn fd_only_hooks_are_attributed_by_descriptor_number() {
    let classic = orchestrator_leg("splice", ProbeRole::ClassicControl, 730);
    let modern = orchestrator_leg("splice", ProbeRole::ModernVariant, 731);
    let events = kprobe(100, "__x64_sys_write", r#"{"int_arg":730}"#);
    let finding = single("splice", classic.clone(), modern.clone(), &events);
    assert_eq!((finding.classic_events, finding.modern_events), (1, 0));
    assert_eq!(finding.status, VisibilityState::BlindSpot);

    // Another descriptor, or the same one in another process, is not evidence.
    for other in [
        kprobe(100, "__x64_sys_write", r#"{"int_arg":3}"#),
        kprobe(999, "__x64_sys_write", r#"{"int_arg":730}"#),
    ] {
        let finding = single("splice", classic.clone(), modern.clone(), &other);
        assert_eq!(finding.classic_events, 0);
    }
}

#[test]
fn connecting_or_opening_does_not_count_for_data_transfer_pairs() {
    let mut classic = orchestrator_leg("send", ProbeRole::ClassicControl, 720);
    let mut modern = orchestrator_leg("send", ProbeRole::ModernVariant, 721);
    classic.target_hint = Some("127.0.0.1:1000".to_string());
    modern.target_hint = Some("127.0.0.1:1001".to_string());
    let sock = |port: u16| format!(r#"{{"sock_arg":{{"daddr":"127.0.0.1","dport":{port}}}}}"#);
    let events = [
        kprobe(100, "tcp_sendmsg_locked", &sock(1000)),
        kprobe(100, "tcp_connect", &sock(1001)),
    ]
    .join("\n");
    let finding = single("send", classic, modern, &events);
    assert_eq!((finding.classic_events, finding.modern_events), (1, 0));
    assert_eq!(finding.status, VisibilityState::BlindSpot);
}

#[test]
fn memfd_mapping_without_a_path_is_matched_by_protection_bits() {
    let classic = leg("mmap", ProbeRole::ClassicControl, Some(200), None);
    let modern = orchestrator_leg("mmap", ProbeRole::ModernVariant, 5);
    let events = [
        kprobe(200, "security_bprm_check", ""),
        kprobe(
            100,
            "security_mmap_file",
            r#"{"file_arg":{"permission":"-rwxrwxrwx"}},{"size_arg":"5"}"#,
        ),
        // An ordinary data mapping must not match.
        kprobe(
            100,
            "security_mmap_file",
            r#"{"file_arg":{"permission":"---------"}},{"size_arg":"3"}"#,
        ),
    ]
    .join("\n");
    let finding = single("mmap", classic, modern, &events);
    assert_eq!((finding.classic_events, finding.modern_events), (1, 1));
    assert_eq!(finding.status, VisibilityState::Detected);
}

#[test]
fn exec_only_evidence_without_the_canary_path_is_partial_however_the_sensor_spells_it() {
    let disk = "/opt/tracegap-canary";
    let classic = leg("exec", ProbeRole::ClassicControl, Some(10), Some(disk));
    let modern = leg("exec", ProbeRole::ModernVariant, Some(11), Some("/memfd:x"));
    let exec = |pid: u32, binary: &str| {
        format!(r#"{{"process_exec":{{"process":{{"pid":{pid},"binary":"{binary}"}}}}}}"#)
    };
    // No `memfd:`, `(deleted)` or `/dev/fd/` marker at all.
    let events = [exec(10, disk), exec(11, "anon_inode:42")].join("\n");
    let finding = single("exec", classic, modern, &events);
    assert_eq!(finding.status, VisibilityState::Partial);
}

#[test]
fn process_pair_states_whether_the_new_namespace_is_reflected() {
    let bin = "/opt/tracegap-canary";
    let classic = leg("process", ProbeRole::ClassicControl, Some(10), Some(bin));
    let mut modern = leg("process", ProbeRole::ModernVariant, Some(11), Some(bin));
    modern.new_user_ns = true;
    let exec = |pid: u32, ns: u32| {
        format!(
            r#"{{"process_exec":{{"process":{{"pid":{pid},"binary":"{bin}","ns":{{"user":{{"inum":{ns}}}}}}}}}}}"#
        )
    };
    let run =
        |events: String| single("process", classic.clone(), modern.clone(), &events).rationale;
    assert!(run([exec(10, 1), exec(11, 2)].join("\n")).contains("reports a new user namespace"));
    assert!(run([exec(10, 1), exec(11, 1)].join("\n")).contains("not reflected"));
    assert!(run(String::new()).contains("not possible"));
}

#[test]
fn old_five_pair_captures_without_new_fields_still_replay() {
    // `syscall_arg` and `new_user_ns` are optional in capture headers.
    let json = r#"{"pair_id":"net","role":"classic_control","canary":"c","pid":1,"target_hint":null,"succeeded":true,"notes":null}"#;
    let leg: ProbeExecution = serde_json::from_str(json).unwrap();
    assert_eq!((leg.syscall_arg, leg.new_user_ns), (None, false));
}

// ---------------------------------------------------------------------------------------------
// Real captures from every sensor (Ubuntu 24.04 lab VM; LSM profile from the validation host)
// ---------------------------------------------------------------------------------------------

#[test]
fn every_committed_capture_replays_its_live_matrix() {
    use VisibilityState::{BlindSpot as B, Detected as D, Partial as P};
    // Pair order: exec io net memory process openat2 send splice fdtheft mmap uffd.
    let expected = [
        (
            "testdata/lsm_policy_tetragon.jsonl",
            [D, D, D, D, D, D, D, D, D, D, D],
        ),
        (
            "testdata/vm/auditd_naive.capture",
            [B, B, B, B, D, B, B, B, B, B, B],
        ),
        (
            "testdata/vm/auditd_hardened.capture",
            [P, P, D, D, D, D, B, D, D, D, D],
        ),
        (
            "testdata/vm/falco_naive.capture",
            [P, B, B, B, B, B, B, B, B, B, B],
        ),
        (
            "testdata/vm/falco_hardened.capture",
            [P, B, B, D, D, D, B, D, D, D, D],
        ),
    ];
    for (path, states) in expected {
        // The default sensor is Tetragon: the capture header selects the right reader.
        let report = correlate_file(path);
        let got: Vec<VisibilityState> = report.findings.iter().map(|f| f.status).collect();
        assert_eq!(got, states, "{path}");
    }
}

#[test]
fn ring_operation_without_an_object_is_partial_not_detected() {
    let sensor = tracegap::sensors::by_name("auditd").unwrap();
    let classic = leg(
        "io",
        ProbeRole::ClassicControl,
        Some(100),
        Some("/tmp/c.canary"),
    );
    let modern = leg(
        "io",
        ProbeRole::ModernVariant,
        Some(100),
        Some("/tmp/m.canary"),
    );
    let log = "type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=257 pid=100\n\
               type=PATH msg=audit(1.0:1): item=0 name=\"/tmp/c.canary\" nametype=CREATE\n\
               type=URINGOP msg=audit(1.0:2): uring_op=18 pid=100\n";
    let events = sensor.parse_jsonl_str(log).unwrap();
    let report = correlator::correlate_executions(
        "auditd",
        &[pair("io", classic.clone(), modern.clone())],
        &events,
    );
    assert_eq!(report.findings[0].status, VisibilityState::Partial);

    // Another process's ring operation is not evidence.
    let events = sensor
        .parse_jsonl_str(&log.replace("uring_op=18 pid=100", "uring_op=18 pid=999"))
        .unwrap();
    let report =
        correlator::correlate_executions("auditd", &[pair("io", classic, modern)], &events);
    assert_eq!(report.findings[0].status, VisibilityState::BlindSpot);
}

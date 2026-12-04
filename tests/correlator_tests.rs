// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use std::path::Path;
use tracegap::correlator::{self, VisibilityState};
use tracegap::probes::{self, PairExecution, ProbeExecution, ProbeRole, ProbeSpecSnapshot};
use tracegap::reports::{self, OutputFormat};
use tracegap::sensors::TelemetrySensor;
use tracegap::sensors::tetragon::TetragonSensor;

#[test]
fn offline_naive_policy_exposes_partial_and_blind_spots() {
    let sensor = TetragonSensor;
    let events = sensor
        .read_jsonl_file(Path::new("testdata/naive_policy_tetragon.jsonl"))
        .expect("read naive fixture");
    let report = correlator::correlate_offline(sensor.name(), &events);

    assert_eq!(report.findings.len(), 5);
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
    assert_eq!(report.summary.blind_spot, 4);
    assert_eq!(report.summary.invalid_control, 0);
}

#[test]
fn offline_hardened_policy_detects_all_five_pairs() {
    let sensor = TetragonSensor;
    let events = sensor
        .read_jsonl_file(Path::new("testdata/hardened_policy_tetragon.jsonl"))
        .expect("read hardened fixture");
    let report = correlator::correlate_offline(sensor.name(), &events);

    assert_eq!(report.findings.len(), 5);
    for finding in &report.findings {
        assert_eq!(
            finding.status,
            VisibilityState::Detected,
            "expected DETECTED for pair {}",
            finding.spec.id
        );
    }
    assert_eq!(report.summary.detected, 5);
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
    assert_eq!(report.summary.invalid_control, 5);
}

#[test]
fn sarif_export_contains_valid_schema_and_results() {
    let sensor = TetragonSensor;
    let events = sensor
        .read_jsonl_file(Path::new("testdata/naive_policy_tetragon.jsonl"))
        .expect("read naive fixture");
    let report = correlator::correlate_offline(sensor.name(), &events);

    let sarif_str = reports::render(&report, OutputFormat::Sarif).expect("render sarif");
    let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid sarif json");

    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "TraceGap");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    // 1 PARTIAL + 4 BLIND_SPOT = 5 actionable SARIF results
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 5);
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
            succeeded: true,
            notes: None,
        },
        modern: ProbeExecution {
            pair_id: "net".to_string(),
            role: ProbeRole::ModernVariant,
            canary: "tg-net-modern-test123".to_string(),
            pid: Some(777),
            target_hint: Some("127.0.0.1:51235".to_string()),
            succeeded: true,
            notes: None,
        },
    };

    let report = correlator::correlate_executions(sensor.name(), &[pair], &events);
    assert_eq!(report.findings[0].status, VisibilityState::BlindSpot);
    assert_eq!(report.findings[0].classic_events, 1);
    assert_eq!(report.findings[0].modern_events, 0);
}

// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

//! End-to-end tests of the `tracegap` binary.

use std::path::PathBuf;
use std::process::{Command, Output};

fn tracegap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tracegap"))
        .args(args)
        .env("TRACEGAP_CANARY_BIN", env!("CARGO_BIN_EXE_tracegap-canary"))
        .output()
        .expect("spawn tracegap")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).expect("utf8 stdout")
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).expect("utf8 stderr")
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tracegap-cli-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn list_probes_prints_every_pair() {
    let out = tracegap(&["list-probes"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert_eq!(text.lines().count(), 11);
    for id in [
        "[exec]",
        "[io]",
        "[net]",
        "[memory]",
        "[process]",
        "[openat2]",
        "[send]",
        "[splice]",
        "[fdtheft]",
        "[mmap]",
        "[uffd]",
    ] {
        assert!(text.contains(id), "{text}");
    }
}

#[test]
fn correlate_json_output_is_valid() {
    let out = tracegap(&[
        "correlate",
        "--input",
        "testdata/hardened_policy_tetragon.jsonl",
        "--format",
        "json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["summary"]["detected"], 11);
    assert_eq!(json["summary"]["blind_spot"], 0);
}

#[test]
fn piped_terminal_output_and_files_have_no_ansi_escapes() {
    // stdout is a pipe here, so colors must be off automatically.
    let out = tracegap(&[
        "correlate",
        "--input",
        "testdata/naive_policy_tetragon.jsonl",
    ]);
    assert!(out.status.success());
    assert!(!stdout(&out).contains('\x1b'));

    let dir = scratch_dir("nocolor");
    let file = dir.join("nested/report.txt");
    let out = tracegap(&[
        "correlate",
        "--input",
        "testdata/naive_policy_tetragon.jsonl",
        "--output",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.contains("BLIND_SPOT") && !written.contains('\x1b'));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn correlate_reports_missing_and_malformed_input() {
    let out = tracegap(&["correlate", "--input", "testdata/does-not-exist.jsonl"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("failed to read Tetragon log"));

    let dir = scratch_dir("malformed");
    let bad = dir.join("bad.jsonl");
    std::fs::write(&bad, "{\"process_exec\":{}}\n{broken\n").unwrap();
    let out = tracegap(&["correlate", "--input", bad.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("invalid JSON on line 2"),
        "{}",
        stderr(&out)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn run_rejects_unknown_pair_ids() {
    let out = tracegap(&["run", "--pair", "bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("invalid value 'bogus'"));
}

#[cfg(target_os = "linux")]
#[test]
fn run_single_pair_without_events_prints_executions() {
    let out = tracegap(&["run", "--pair", "io"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let pairs = json.as_array().unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0]["spec"]["id"], "io");

    let out = tracegap(&["run", "--pair", "io", "--format", "sarif"]);
    assert!(out.status.success());
    assert!(stderr(&out).contains("warning: --format"));
}

#[cfg(target_os = "linux")]
#[test]
fn run_with_events_ignores_partial_trailing_line() {
    // A sensor log whose last line is still being written must not break the run.
    let dir = scratch_dir("live");
    let log = dir.join("tetragon.log");
    std::fs::write(
        &log,
        "{\"process_exec\":{\"process\":{\"pid\":1}}}\n{\"process_ex",
    )
    .unwrap();
    let out = tracegap(&[
        "run",
        "--pair",
        "net",
        "--allow-pid-namespace",
        "--events",
        log.to_str().unwrap(),
        "--settle-ms",
        "0",
        "--format",
        "json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["findings"].as_array().unwrap().len(), 1);
    // No sensor events were appended, so the classic control cannot be confirmed.
    assert_eq!(json["findings"][0]["status"], "INVALID_CONTROL");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn fail_on_gate_sets_exit_code_three_and_still_writes_report() {
    let naive = "testdata/naive_policy_tetragon.jsonl";
    let out = tracegap(&["correlate", "--input", naive, "--fail-on", "blind-spot"]);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stdout(&out).contains("Summary:"));
    assert!(stderr(&out).contains("io=BLIND_SPOT"), "{}", stderr(&out));

    let out = tracegap(&[
        "correlate",
        "--input",
        naive,
        "--fail-on",
        "invalid-control",
    ]);
    assert_eq!(out.status.code(), Some(0));

    let hardened = "testdata/hardened_policy_tetragon.jsonl";
    let out = tracegap(&[
        "correlate",
        "--input",
        hardened,
        "--fail-on",
        "blind-spot,partial,invalid-control",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let out = tracegap(&["correlate", "--input", naive, "--fail-on", "nope"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn sarif_default_policy_follows_sensor() {
    for (input, expected_uri) in [
        (
            "testdata/naive_policy_tetragon.jsonl",
            "policies/naive/syscall-naive-policy.yaml",
        ),
        (
            "testdata/vm/falco_naive.capture",
            "policies/falco/naive.yaml",
        ),
        (
            "testdata/vm/auditd_naive.capture",
            "policies/auditd/naive.rules",
        ),
    ] {
        let out = tracegap(&["correlate", "--input", input, "--format", "sarif"]);
        assert!(out.status.success(), "{input}: {}", stderr(&out));
        let sarif: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert!(!results.is_empty(), "{input} should report gaps");
        for result in results {
            let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap();
            assert_eq!(uri, expected_uri, "for {input}");
            assert!(std::path::Path::new(uri).exists(), "missing policy {uri}");
        }
    }
}

#[test]
fn sarif_policy_option_sets_result_locations() {
    let out = tracegap(&[
        "correlate",
        "--input",
        "testdata/naive_policy_tetragon.jsonl",
        "--format",
        "sarif",
        "--sarif-policy",
        "policies/hardened/kernel-lsm-hardened-policy.yaml",
    ]);
    assert!(out.status.success());
    let sarif: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    for result in sarif["runs"][0]["results"].as_array().unwrap() {
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "policies/hardened/kernel-lsm-hardened-policy.yaml"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn saved_capture_replays_to_the_same_report() {
    // Simulated sensor: a log that already exists, then gets the run's events appended by us.
    let dir = scratch_dir("capture");
    let log = dir.join("tetragon.log");
    std::fs::write(&log, "{\"process_exec\":{\"process\":{\"pid\":1}}}\n").unwrap();
    let capture = dir.join("run.capture.jsonl");
    let live = tracegap(&[
        "run",
        "--allow-pid-namespace",
        "--events",
        log.to_str().unwrap(),
        "--settle-ms",
        "0",
        "--format",
        "json",
        "--save-capture",
        capture.to_str().unwrap(),
    ]);
    assert!(live.status.success(), "{}", stderr(&live));
    let header = std::fs::read_to_string(&capture).unwrap();
    assert!(header.starts_with("{\"tracegap_capture\":{\"version\":2"));

    let replay = tracegap(&[
        "correlate",
        "--input",
        capture.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(replay.status.success(), "{}", stderr(&replay));
    let live_json: serde_json::Value = serde_json::from_str(&stdout(&live)).unwrap();
    let replay_json: serde_json::Value = serde_json::from_str(&stdout(&replay)).unwrap();
    assert_eq!(live_json["findings"], replay_json["findings"]);

    // --save-capture without --events is a usage error.
    let out = tracegap(&["run", "--save-capture", capture.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn sensor_flag_reads_raw_logs_and_rejects_unknown_names() {
    let bin = env!("CARGO_BIN_EXE_tracegap");
    let dir = std::env::temp_dir().join(format!("tracegap-sensor-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.log");
    std::fs::write(
        &log,
        "type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=42 pid=1\n\
         type=PATH msg=audit(1.0:1): item=0 name=\"/tmp/tg-net-classic-abc.canary\"\n",
    )
    .unwrap();
    let run = |sensor: &str| {
        std::process::Command::new(bin)
            .args([
                "correlate",
                "--sensor",
                sensor,
                "--format",
                "json",
                "--input",
            ])
            .arg(&log)
            .output()
            .unwrap()
    };
    let out = run("auditd");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["sensor"], "auditd");
    assert_eq!(json["total_events_parsed"], 1);

    let wrong = run("falco");
    assert_eq!(wrong.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("line 1 of Falco stream"));
    assert_eq!(run("sysmon").status.code(), Some(2));
    std::fs::remove_dir_all(&dir).unwrap();
}

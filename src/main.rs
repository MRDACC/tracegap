// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use tracegap::capture;
use tracegap::correlator::{self, CorrelationReport, VisibilityState};
use tracegap::live::{self, LogFollower};
use tracegap::probes;
use tracegap::reports::{self, OutputFormat, RenderOptions};
use tracegap::sensors;

#[derive(Parser)]
#[command(
    name = "tracegap",
    version,
    about = "Differential blind-spot profiler for Linux eBPF telemetry and EDR sensors"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Exit code used when `--fail-on` matched at least one finding (1 = error, 2 = usage error).
const EXIT_GATE_TRIPPED: u8 = 3;

#[derive(Subcommand)]
enum Command {
    /// List all supported classic vs. modern probe pairs.
    ListProbes,

    /// Execute benign probe pairs and correlate against a live sensor log (chosen with `--sensor`).
    Run {
        /// Optional single pair ID to run (see `list-probes`).
        #[arg(long, value_parser = pair_ids())]
        pair: Option<String>,

        /// Path to the live sensor log (Tetragon, Falco, or auditd; chosen with `--sensor`).
        #[arg(long)]
        events: Option<PathBuf>,

        /// Correlate even from a child PID namespace. Only valid if the sensor reports the PIDs
        /// of that same namespace; otherwise results include false blind spots.
        #[arg(long, requires = "events")]
        allow_pid_namespace: bool,

        /// Sensor that writes `--events`.
        #[arg(long, default_value = "tetragon", value_parser = sensors::SENSOR_NAMES)]
        sensor: String,

        /// Quiet period in milliseconds: after the probes, wait until the sensor has caught up and
        /// reports nothing more about this run for this long.
        #[arg(long, default_value_t = 500)]
        settle_ms: u64,

        /// Upper bound in milliseconds on the wait for the sensor.
        #[arg(long, default_value_t = 10_000)]
        max_wait_ms: u64,

        /// Save a replayable capture (probe metadata + the run's sensor events) to this file;
        /// `tracegap correlate --input <capture>` reproduces the live report offline.
        #[arg(long, requires = "events")]
        save_capture: Option<PathBuf>,

        #[command(flatten)]
        report: ReportArgs,
    },

    /// Correlate a sensor log or a `run --save-capture` file offline (no privileges required).
    Correlate {
        /// Path to a capture from `run --save-capture`, or a raw sensor log whose events embed
        /// `tg-<pair>-<role>-<id>` canaries.
        #[arg(long)]
        input: PathBuf,

        /// Sensor that wrote a raw log (a capture records its own).
        #[arg(long, default_value = "tetragon", value_parser = sensors::SENSOR_NAMES)]
        sensor: String,

        #[command(flatten)]
        report: ReportArgs,
    },
}

#[derive(Args)]
struct ReportArgs {
    /// Output format (terminal, json, sarif).
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    format: OutputFormat,

    /// Write rendered report to a file instead of stdout.
    #[arg(long)]
    output: Option<PathBuf>,

    /// Exit with code 3 if any finding has one of these states (comma-separated), e.g.
    /// `--fail-on blind-spot,partial`. The report is still written.
    #[arg(long, value_enum, value_delimiter = ',')]
    fail_on: Vec<FailOn>,

    /// Repository-relative policy file that SARIF results point to (defaults to the sensor's naive policy).
    #[arg(long)]
    sarif_policy: Option<String>,
}

/// Visibility states that can fail a CI gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    BlindSpot,
    Partial,
    InvalidControl,
}

impl FailOn {
    fn state(self) -> VisibilityState {
        match self {
            Self::BlindSpot => VisibilityState::BlindSpot,
            Self::Partial => VisibilityState::Partial,
            Self::InvalidControl => VisibilityState::InvalidControl,
        }
    }
}

/// Accepted values of `--pair`.
fn pair_ids() -> clap::builder::PossibleValuesParser {
    probes::catalog()
        .iter()
        .map(|spec| spec.id)
        .collect::<Vec<_>>()
        .into()
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(Gate::Passed) => ExitCode::SUCCESS,
        Ok(Gate::Tripped) => ExitCode::from(EXIT_GATE_TRIPPED),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Outcome of the optional `--fail-on` gate.
#[derive(Debug, PartialEq, Eq)]
enum Gate {
    Passed,
    Tripped,
}

fn execute(cli: Cli) -> Result<Gate, String> {
    match cli.command {
        Command::ListProbes => {
            for spec in probes::catalog() {
                println!(
                    "{}. [{}] {} — {} vs. {} ({})",
                    spec.number,
                    spec.id,
                    spec.category,
                    spec.classic_label,
                    spec.modern_label,
                    spec.visibility_risk
                );
            }
            Ok(Gate::Passed)
        }
        Command::Correlate {
            input,
            sensor,
            report,
        } => {
            let sensor = sensors::by_name(&sensor)?;
            let correlation = capture::correlate_path(sensor.as_ref(), &input)?;
            emit_report(&correlation, &report)
        }
        Command::Run {
            pair,
            events,
            sensor,
            allow_pid_namespace,
            settle_ms,
            max_wait_ms,
            save_capture,
            report,
        } => {
            let mut follower = events.as_deref().map(LogFollower::start).transpose()?;
            if follower.is_some() && !allow_pid_namespace && !probes::in_initial_pid_namespace() {
                return Err(
                    "running in a child PID namespace: a host sensor reports different PIDs, so the matrix would contain false blind spots. Run on the host or in a container with --pid=host (--allow-pid-namespace if the sensor shares this namespace)"
                        .to_string(),
                );
            }

            let executions = probes::run_pairs(pair.as_deref())?;

            if let Some(follower) = follower.as_mut() {
                let sensor = sensors::by_name(&sensor)?;
                let sentinel = probes::spawn_sentinel()
                    .map_err(|e| eprintln!("warning: no end-of-run marker: {e}"))
                    .ok();
                let delta = live::collect(
                    follower,
                    sensor.as_ref(),
                    live::Run {
                        executions: &executions,
                        orchestrator_pid: std::process::id(),
                        sentinel: sentinel.as_deref(),
                    },
                    live::WaitConfig {
                        settle: Duration::from_millis(settle_ms),
                        max_wait: Duration::from_millis(max_wait_ms),
                    },
                )?;
                let parsed = sensor.parse_jsonl_str(&delta)?;
                let correlation =
                    correlator::correlate_executions(sensor.name(), &executions, &parsed);
                if let Some(capture_path) = &save_capture {
                    let header = capture::CaptureHeader {
                        version: capture::CAPTURE_VERSION,
                        sensor: sensor.name().to_string(),
                        orchestrator_pid: std::process::id(),
                        executions,
                    };
                    let records = capture::select_capture_records(&delta, &header, sensor.as_ref());
                    let mut content = capture::header_line(&header)?;
                    for record in records {
                        content.push_str(&record);
                        content.push('\n');
                    }
                    write_output(&content, Some(capture_path))?;
                }
                emit_report(&correlation, &report)
            } else {
                if report.format == OutputFormat::Sarif {
                    eprintln!(
                        "warning: --format sarif needs --events to build a report; printing raw probe executions as JSON"
                    );
                }
                if !report.fail_on.is_empty() {
                    eprintln!("warning: --fail-on needs --events; no findings to gate on");
                }
                let json = serde_json::to_string_pretty(&executions)
                    .map_err(|e| format!("failed to serialize probe executions: {e}"))?;
                write_output(&format!("{json}\n"), report.output.as_deref())?;
                Ok(Gate::Passed)
            }
        }
    }
}

/// Renders and writes the report, then evaluates the `--fail-on` gate.
fn emit_report(correlation: &CorrelationReport, args: &ReportArgs) -> Result<Gate, String> {
    let options = RenderOptions {
        color: use_color(args.output.as_deref()),
        sarif_policy_uri: args.sarif_policy.clone(),
    };
    let rendered = reports::render_with_options(correlation, args.format, &options)?;
    write_output(&rendered, args.output.as_deref())?;

    let gate = evaluate_gate(correlation, &args.fail_on);
    if gate == Gate::Tripped {
        let matched: Vec<String> = correlation
            .findings
            .iter()
            .filter(|f| args.fail_on.iter().any(|s| s.state() == f.status))
            .map(|f| format!("{}={}", f.spec.id, f.status))
            .collect();
        eprintln!("tracegap: --fail-on matched: {}", matched.join(", "));
    }
    Ok(gate)
}

fn evaluate_gate(report: &CorrelationReport, fail_on: &[FailOn]) -> Gate {
    let tripped = report
        .findings
        .iter()
        .any(|f| fail_on.iter().any(|s| s.state() == f.status));
    if tripped { Gate::Tripped } else { Gate::Passed }
}

/// ANSI colors only when writing to an interactive terminal and `NO_COLOR` is not set.
fn use_color(output: Option<&Path>) -> bool {
    output.is_none() && std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

fn write_output(content: &str, path: Option<&Path>) -> Result<(), String> {
    match path {
        Some(dest) => {
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
            }
            fs::write(dest, content).map_err(|e| format!("failed to write {}: {e}", dest.display()))
        }
        None => {
            print!("{content}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracegap::sensors::tetragon::TetragonSensor;

    #[test]
    fn gate_trips_only_on_selected_states() {
        let report = capture::correlate_path(
            &TetragonSensor,
            Path::new("testdata/naive_policy_tetragon.jsonl"),
        )
        .unwrap();
        assert_eq!(evaluate_gate(&report, &[]), Gate::Passed);
        assert_eq!(
            evaluate_gate(&report, &[FailOn::InvalidControl]),
            Gate::Passed
        );
        assert_eq!(evaluate_gate(&report, &[FailOn::BlindSpot]), Gate::Tripped);
        assert_eq!(
            evaluate_gate(&report, &[FailOn::InvalidControl, FailOn::Partial]),
            Gate::Tripped
        );
    }
}

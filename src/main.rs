// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use clap::{Parser, Subcommand};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use tracegap::correlator;
use tracegap::probes;
use tracegap::reports::{self, OutputFormat};
use tracegap::sensors::TelemetrySensor;
use tracegap::sensors::tetragon::TetragonSensor;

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

#[derive(Subcommand)]
enum Command {
    /// List all supported classic vs. modern probe pairs.
    ListProbes,

    /// Execute benign probe pairs and correlate against a live Tetragon JSONL log.
    Run {
        /// Optional single pair ID to run (exec, io, net, memory, process).
        #[arg(long)]
        pair: Option<String>,

        /// Path to live Cilium Tetragon JSONL log file.
        #[arg(long)]
        events: Option<PathBuf>,

        /// Time in milliseconds to wait after running probes for sensor flush.
        #[arg(long, default_value_t = 500)]
        settle_ms: u64,

        /// Output format (terminal, json, sarif).
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,

        /// Write rendered report to a file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Correlate an existing Tetragon JSONL log file offline (no privileges required).
    Correlate {
        /// Path to an anonymized or captured Tetragon JSONL file.
        #[arg(long)]
        input: PathBuf,

        /// Output format (terminal, json, sarif).
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,

        /// Write rendered report to a file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: Cli) -> Result<(), String> {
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
            Ok(())
        }
        Command::Correlate {
            input,
            format,
            output,
        } => {
            let sensor = TetragonSensor;
            let events = sensor.read_jsonl_file(&input)?;
            let report = correlator::correlate_offline(sensor.name(), &events);
            let rendered = reports::render(&report, format)?;
            write_output(&rendered, output.as_deref())
        }
        Command::Run {
            pair,
            events,
            settle_ms,
            format,
            output,
        } => {
            let start_offset = match &events {
                Some(path) if path.exists() => fs::metadata(path)
                    .map(|m| m.len())
                    .map_err(|e| format!("failed to stat {}: {e}", path.display()))?,
                _ => 0,
            };

            let executions = probes::run_pairs(pair.as_deref())?;

            if let Some(events_path) = events {
                std::thread::sleep(Duration::from_millis(settle_ms));
                let delta = read_from_offset(&events_path, start_offset)?;
                let sensor = TetragonSensor;
                let parsed = sensor.parse_jsonl_str(&delta)?;
                let report = correlator::correlate_executions(sensor.name(), &executions, &parsed);
                let rendered = reports::render(&report, format)?;
                write_output(&rendered, output.as_deref())
            } else {
                let json = serde_json::to_string_pretty(&executions)
                    .map_err(|e| format!("failed to serialize probe executions: {e}"))?;
                write_output(&format!("{json}\n"), output.as_deref())
            }
        }
    }
}

fn read_from_offset(path: &Path, offset: u64) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let len = file
        .metadata()
        .map_err(|e| format!("failed to read metadata for {}: {e}", path.display()))?
        .len();
    let effective_offset = if len < offset { 0 } else { offset };
    file.seek(SeekFrom::Start(effective_offset))
        .map_err(|e| format!("failed to seek {}: {e}", path.display()))?;
    let mut buf = String::new();
    file.read_to_string(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    Ok(buf)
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

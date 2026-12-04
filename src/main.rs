// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::fs::{self, File};
use std::io::{IsTerminal, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};
use tracegap::capture;
use tracegap::correlator::{self, CorrelationReport, VisibilityState};
use tracegap::probes;
use tracegap::reports::{self, OutputFormat, RenderOptions};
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

/// Exit code used when `--fail-on` matched at least one finding (1 = error, 2 = usage error).
const EXIT_GATE_TRIPPED: u8 = 3;

#[derive(Subcommand)]
enum Command {
    /// List all supported classic vs. modern probe pairs.
    ListProbes,

    /// Execute benign probe pairs and correlate against a live Tetragon JSONL log.
    Run {
        /// Optional single pair ID to run.
        #[arg(long, value_parser = ["exec", "io", "net", "memory", "process"])]
        pair: Option<String>,

        /// Path to live Cilium Tetragon JSONL log file.
        #[arg(long)]
        events: Option<PathBuf>,

        /// Quiet period in milliseconds: after the probes, wait until the sensor log has stopped
        /// growing for this long (and at least this long overall) before correlating.
        #[arg(long, default_value_t = 500)]
        settle_ms: u64,

        /// Upper bound in milliseconds on the wait for the sensor log to go quiet.
        #[arg(long, default_value_t = 10_000)]
        max_wait_ms: u64,

        /// Save a replayable capture (probe metadata + the run's sensor events) to this file;
        /// `tracegap correlate --input <capture>` reproduces the live report offline.
        #[arg(long, requires = "events")]
        save_capture: Option<PathBuf>,

        #[command(flatten)]
        report: ReportArgs,
    },

    /// Correlate a Tetragon JSONL log or a `run --save-capture` file offline (no privileges required).
    Correlate {
        /// Path to a capture from `run --save-capture`, or a raw Tetragon JSONL file whose events
        /// embed `tg-<pair>-<role>-<id>` canaries.
        #[arg(long)]
        input: PathBuf,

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

    /// Repository-relative policy file that SARIF results point to.
    #[arg(long, default_value = reports::sarif::DEFAULT_POLICY_URI)]
    sarif_policy: String,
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
        Command::Correlate { input, report } => {
            let correlation = capture::correlate_path(&TetragonSensor, &input)?;
            emit_report(&correlation, &report)
        }
        Command::Run {
            pair,
            events,
            settle_ms,
            max_wait_ms,
            save_capture,
            report,
        } => {
            let mut cursor = events.as_deref().map(LogCursor::start).transpose()?;

            let executions = probes::run_pairs(pair.as_deref())?;

            if let (Some(events_path), Some(cursor)) = (&events, cursor.as_mut()) {
                wait_for_quiet_log(
                    events_path,
                    Duration::from_millis(settle_ms),
                    Duration::from_millis(max_wait_ms),
                );
                let delta = cursor.read_new()?;
                let sensor = TetragonSensor;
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
                    let lines = capture::select_capture_lines(&delta, &header, |line| {
                        sensor.parse_jsonl_str(line).ok()?.pop()
                    });
                    let mut content = capture::header_line(&header)?;
                    for line in lines {
                        content.push_str(line);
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

/// Waits until `path` has not grown for `quiet` (and at least `quiet` has elapsed), or `max_wait`.
///
/// A fixed sleep is either too short on a loaded sensor (events missing → false blind spots) or
/// needlessly slow on an idle one; watching the log for a quiet period adapts to both.
fn wait_for_quiet_log(path: &Path, quiet: Duration, max_wait: Duration) {
    const POLL: Duration = Duration::from_millis(50);
    let size = || fs::metadata(path).map(|m| m.len()).ok();
    let max_wait = max_wait.max(quiet);
    let start = Instant::now();
    let mut last_size = size();
    let mut last_change = start;
    loop {
        let now = Instant::now();
        let elapsed = now - start;
        if elapsed >= max_wait || (elapsed >= quiet && now - last_change >= quiet) {
            return;
        }
        std::thread::sleep(POLL.min(max_wait - elapsed));
        let current = size();
        if current != last_size {
            last_size = current;
            last_change = Instant::now();
        }
    }
}

/// Reads the bytes appended to `path` since `offset` and returns only complete JSONL lines.
///
/// A live sensor may be in the middle of writing a line on either side of the window: a partial
/// line at the start (the offset was taken mid-write) or at the end (still being written) would
/// otherwise make the whole run fail with "invalid JSON". If the file shrank (truncation),
/// it is read from the beginning.
fn read_from_offset(path: &Path, offset: u64) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    read_window(&mut file, path, offset)
}

fn read_window(file: &mut File, path: &Path, offset: u64) -> Result<String, String> {
    let len = file
        .metadata()
        .map_err(|e| format!("failed to read metadata for {}: {e}", path.display()))?
        .len();
    let effective_offset = if len < offset { 0 } else { offset };
    // Read one byte before the window to learn whether it starts on a line boundary.
    let read_start = effective_offset.saturating_sub(1);
    file.seek(SeekFrom::Start(read_start))
        .map_err(|e| format!("failed to seek {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;

    let window = if effective_offset > 0 {
        let (prev, rest) = buf.split_first().map_or((b'\n', &[][..]), |(p, r)| (*p, r));
        complete_lines(rest, prev != b'\n')
    } else {
        complete_lines(&buf, false)
    };
    Ok(String::from_utf8_lossy(window).into_owned())
}

/// `(device, inode)` identity of a file, used to detect log rotation.
#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Follows a sensor log across the run, including size-based rotation.
///
/// Tetragon rotates its export file by renaming it (`tetragon.log` → `tetragon-<time>.log`) and
/// starting a new one; with a busy policy this can happen several times per run. The cursor keeps
/// the original file open (the handle survives the rename), then also reads any file rotated
/// during the run and the new live file, so no event written during the run is lost.
struct LogCursor {
    path: PathBuf,
    /// Handle and offset of the log as it was when the run started (`None` if it did not exist).
    initial: Option<(File, u64)>,
    identity: Option<(u64, u64)>,
    started: SystemTime,
}

impl LogCursor {
    fn start(path: &Path) -> Result<Self, String> {
        let started = SystemTime::now();
        let initial = match File::open(path) {
            Ok(file) => {
                let meta = file
                    .metadata()
                    .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
                Some((file, meta))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("failed to open {}: {e}", path.display())),
        };
        let identity = initial.as_ref().and_then(|(_, m)| file_identity(m));
        Ok(Self {
            path: path.to_path_buf(),
            initial: initial.map(|(f, m)| (f, m.len())),
            identity,
            started,
        })
    }

    /// Returns every complete line written since `start`, in write order.
    fn read_new(&mut self) -> Result<String, String> {
        let mut out = String::new();
        if let Some((file, offset)) = self.initial.as_mut() {
            out.push_str(&read_window(file, &self.path, *offset)?);
        }

        let current = fs::metadata(&self.path).ok();
        let current_identity = current.as_ref().and_then(file_identity);
        let rotated = match (self.identity, current_identity) {
            (Some(before), Some(now)) => before != now,
            (None, Some(_)) => true, // created during the run
            _ => false,
        };
        if rotated {
            for sibling in self.rotated_siblings(current_identity) {
                let mut file = File::open(&sibling)
                    .map_err(|e| format!("failed to open {}: {e}", sibling.display()))?;
                out.push_str(&read_window(&mut file, &sibling, 0)?);
            }
            out.push_str(&read_from_offset(&self.path, 0)?);
        }
        Ok(out)
    }

    /// Files rotated out during the run other than the initial one (already read through its
    /// handle), oldest first: same directory, name starting with the log's stem, modified since
    /// the run started.
    fn rotated_siblings(&self, current_identity: Option<(u64, u64)>) -> Vec<PathBuf> {
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let (Some(stem), Some(name)) = (
            self.path.file_stem().and_then(|s| s.to_str()),
            self.path.file_name(),
        ) else {
            return Vec::new();
        };
        let prefix = format!("{stem}-");
        let since = self
            .started
            .checked_sub(Duration::from_secs(1))
            .unwrap_or(self.started);
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut found: Vec<(SystemTime, PathBuf)> = entries
            .filter_map(Result::ok)
            .filter(|e| e.file_name() != name)
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(&prefix))
            })
            .filter_map(|e| {
                let meta = e.metadata().ok()?;
                let identity = file_identity(&meta);
                let modified = meta.modified().ok()?;
                (meta.is_file()
                    && modified >= since
                    && identity != self.identity
                    && identity != current_identity)
                    .then(|| (modified, e.path()))
            })
            .collect();
        found.sort();
        found.into_iter().map(|(_, p)| p).collect()
    }
}

/// Trims a leading partial line (when `starts_mid_line`) and a trailing line without `\n`.
fn complete_lines(bytes: &[u8], starts_mid_line: bool) -> &[u8] {
    let bytes = if starts_mid_line {
        match bytes.iter().position(|&b| b == b'\n') {
            Some(pos) => &bytes[pos + 1..],
            None => &[],
        }
    } else {
        bytes
    };
    match bytes.iter().rposition(|&b| b == b'\n') {
        Some(pos) => &bytes[..=pos],
        None => &[],
    }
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

    #[test]
    fn quiet_wait_returns_after_quiet_period_and_respects_max_wait() {
        let dir = std::env::temp_dir().join(format!("tracegap-wait-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        fs::write(&path, "x\n").unwrap();

        // Idle log: returns after ~quiet, well before max_wait.
        let t = Instant::now();
        wait_for_quiet_log(&path, Duration::from_millis(150), Duration::from_secs(5));
        let took = t.elapsed();
        assert!(
            took >= Duration::from_millis(150) && took < Duration::from_secs(2),
            "{took:?}"
        );

        // Constantly growing log: capped by max_wait.
        let writer_path = path.clone();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_w = stop.clone();
        let writer = std::thread::spawn(move || {
            use std::io::Write;
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(writer_path)
                .unwrap();
            while !stop_w.load(std::sync::atomic::Ordering::Relaxed) {
                f.write_all(b"y\n").unwrap();
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let t = Instant::now();
        wait_for_quiet_log(
            &path,
            Duration::from_millis(200),
            Duration::from_millis(600),
        );
        let took = t.elapsed();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
        assert!(
            took >= Duration::from_millis(600) && took < Duration::from_secs(3),
            "{took:?}"
        );

        // Missing file: behaves like an idle log.
        wait_for_quiet_log(
            &dir.join("missing"),
            Duration::from_millis(50),
            Duration::from_secs(1),
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn log_cursor_survives_rotation_by_rename() {
        let dir = std::env::temp_dir().join(format!("tracegap-rotate-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("tetragon.log");
        fs::write(&log, "before\n").unwrap();
        fs::write(dir.join("tetragon-old.log"), "stale rotated file\n").unwrap();
        // Make the stale file clearly older than the run.
        let old = File::options()
            .write(true)
            .open(dir.join("tetragon-old.log"))
            .unwrap();
        old.set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();

        let mut cursor = LogCursor::start(&log).unwrap();
        let append = |p: &Path, s: &str| {
            use std::io::Write;
            File::options()
                .append(true)
                .open(p)
                .unwrap()
                .write_all(s.as_bytes())
                .unwrap();
        };
        append(&log, "a1\n");
        // Rotation 1: rename + new file.
        fs::rename(&log, dir.join("tetragon-r1.log")).unwrap();
        fs::write(&log, "b1\n").unwrap();
        append(&log, "b2\n");
        // Rotation 2.
        std::thread::sleep(Duration::from_millis(20));
        fs::rename(&log, dir.join("tetragon-r2.log")).unwrap();
        fs::write(&log, "c1\npartial").unwrap();

        assert_eq!(cursor.read_new().unwrap(), "a1\nb1\nb2\nc1\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn log_cursor_without_rotation_reads_only_new_lines_and_handles_creation() {
        let dir = std::env::temp_dir().join(format!("tracegap-cursor-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("events.log");

        let mut missing = LogCursor::start(&log).unwrap();
        fs::write(&log, "x\n").unwrap();
        assert_eq!(missing.read_new().unwrap(), "x\n");

        let mut cursor = LogCursor::start(&log).unwrap();
        {
            use std::io::Write;
            File::options()
                .append(true)
                .open(&log)
                .unwrap()
                .write_all(b"y\nz")
                .unwrap();
        }
        assert_eq!(cursor.read_new().unwrap(), "y\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn complete_lines_drops_partial_head_and_tail() {
        assert_eq!(complete_lines(b"a\nb\nc", false), b"a\nb\n");
        assert_eq!(complete_lines(b"tail\nb\nc\n", true), b"b\nc\n");
        assert_eq!(complete_lines(b"no newline at all", false), b"");
        assert_eq!(complete_lines(b"partial", true), b"");
        assert_eq!(complete_lines(b"", false), b"");
        assert_eq!(complete_lines(b"x\n", false), b"x\n");
    }

    #[test]
    fn read_from_offset_handles_partial_lines_and_truncation() {
        let dir = std::env::temp_dir().join(format!("tracegap-main-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("live.jsonl");

        // Offset on a line boundary: new complete lines only, incomplete tail excluded.
        fs::write(&path, "old\nnew1\nnew2\nhalf").unwrap();
        assert_eq!(read_from_offset(&path, 4).unwrap(), "new1\nnew2\n");

        // Offset taken mid-line: the remainder of that line is skipped.
        assert_eq!(read_from_offset(&path, 6).unwrap(), "new2\n");

        // Offset 0 reads everything complete.
        assert_eq!(read_from_offset(&path, 0).unwrap(), "old\nnew1\nnew2\n");

        // File shrank (truncated): read from the start.
        fs::write(&path, "fresh\n").unwrap();
        assert_eq!(read_from_offset(&path, 1000).unwrap(), "fresh\n");

        fs::remove_dir_all(&dir).unwrap();
    }
}

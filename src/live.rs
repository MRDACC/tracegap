// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

//! Following a live sensor log while probes run, and deciding when it has caught up.

use crate::correlator::{self, VisibilityState};
use crate::probes::PairExecution;
use crate::sensors::{TelemetryEvent, TelemetrySensor};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

const POLL: Duration = Duration::from_millis(50);

/// `(device, inode)` identity of a file, used to detect log rotation.
type Identity = Option<(u64, u64)>;

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> Identity {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> Identity {
    None
}

/// An open log file and how far it has been consumed.
struct Tail {
    file: File,
    identity: Identity,
    offset: u64,
    /// The initial offset fell inside a line, whose remainder must be discarded.
    skip_partial: bool,
}

impl Tail {
    fn open(path: &Path, at_end: bool) -> std::io::Result<Self> {
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let offset = if at_end { meta.len() } else { 0 };
        let mut skip_partial = false;
        if offset > 0 {
            let mut last = [0u8; 1];
            file.seek(SeekFrom::Start(offset - 1))?;
            file.read_exact(&mut last)?;
            skip_partial = last[0] != b'\n';
        }
        Ok(Self {
            identity: file_identity(&meta),
            file,
            offset,
            skip_partial,
        })
    }

    /// Appends the complete lines written since the last call. A line still being written stays
    /// unread; if the file shrank (truncation) it is read again from the beginning.
    fn read_complete(&mut self, out: &mut String) -> std::io::Result<()> {
        if self.file.metadata()?.len() < self.offset {
            self.offset = 0;
            self.skip_partial = false;
        }
        self.file.seek(SeekFrom::Start(self.offset))?;
        let mut buf = Vec::new();
        self.file.read_to_end(&mut buf)?;
        let mut start = 0;
        if self.skip_partial {
            let Some(pos) = buf.iter().position(|&b| b == b'\n') else {
                return Ok(());
            };
            start = pos + 1;
            self.skip_partial = false;
        }
        let end = buf[start..]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(start, |pos| start + pos + 1);
        out.push_str(&String::from_utf8_lossy(&buf[start..end]));
        self.offset += end as u64;
        Ok(())
    }
}

/// Follows a sensor log from "now" on, including size-based rotation.
///
/// Tetragon rotates its export file by renaming it (`tetragon.log` → `tetragon-<time>.log`) and
/// starting a new one; with a busy policy this can happen several times per run. The follower keeps
/// the open file (the handle survives the rename), then reads any other file rotated since it
/// started and the new live file, so no line is lost or read twice.
pub struct LogFollower {
    path: PathBuf,
    tail: Option<Tail>,
    consumed: HashSet<(u64, u64)>,
    started: SystemTime,
}

impl LogFollower {
    pub fn start(path: &Path) -> Result<Self, String> {
        let started = SystemTime::now();
        let tail = match Tail::open(path, true) {
            Ok(tail) => Some(tail),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("failed to open {}: {e}", path.display())),
        };
        Ok(Self {
            path: path.to_path_buf(),
            tail,
            consumed: HashSet::new(),
            started,
        })
    }

    /// Returns every complete line written since the previous call, in write order.
    pub fn poll(&mut self) -> Result<String, String> {
        self.poll_with(|| {})
    }

    fn poll_with(&mut self, mut before_reopen: impl FnMut()) -> Result<String, String> {
        let path = self.path.clone();
        let read_err = |e: std::io::Error| format!("failed to read {}: {e}", path.display());
        let mut out = String::new();
        let current = fs::metadata(&self.path).ok();
        let current_identity = current.as_ref().and_then(file_identity);
        // Read after taking the identity: lines written just before a rotation are still caught.
        if let Some(tail) = self.tail.as_mut() {
            tail.read_complete(&mut out).map_err(read_err)?;
        }
        let rotated = match &self.tail {
            Some(tail) => current_identity.is_some() && tail.identity != current_identity,
            None => current.is_some(),
        };
        if !rotated {
            return Ok(out);
        }
        let old_tail = self.tail.take();
        if let Some(id) = old_tail.as_ref().and_then(|t| t.identity) {
            self.consumed.insert(id);
        }
        before_reopen();
        // Open the live path before scanning rotated siblings so we exclude the file we actually
        // opened, not the stale `current_identity` from before a concurrent second rotation.
        let new_tail = match Tail::open(&self.path, false) {
            Ok(tail) => Some(tail),
            // Rotated again right now: picked up by the next call.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(read_err(e)),
        };
        drop(old_tail);
        let new_identity = new_tail.as_ref().and_then(|t| t.identity);
        for sibling in self.rotated_siblings(new_identity) {
            let mut tail = match Tail::open(&sibling, false) {
                Ok(tail) => tail,
                // Renamed or removed mid-rotation; the next poll will find it if it moved.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(read_err(e)),
            };
            tail.read_complete(&mut out).map_err(read_err)?;
            self.consumed.extend(tail.identity);
        }
        if let Some(mut tail) = new_tail {
            tail.read_complete(&mut out).map_err(read_err)?;
            self.tail = Some(tail);
        }
        Ok(out)
    }

    /// Files rotated out since the follower started and not read yet, oldest first: same
    /// directory, name starting with the log's stem, modified since the start.
    fn rotated_siblings(&self, current: Identity) -> Vec<PathBuf> {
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
        // `tetragon-<time>.log` (Tetragon) or `audit.log.1` (auditd).
        let prefixes = [format!("{stem}-"), format!("{}.", name.to_string_lossy())];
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
                e.file_name().to_str().is_some_and(|n| {
                    prefixes.iter().any(|p| n.starts_with(p.as_str())) && !n.ends_with(".gz")
                })
            })
            .filter_map(|e| {
                let meta = e.metadata().ok()?;
                let identity = file_identity(&meta);
                let modified = meta.modified().ok()?;
                (meta.is_file()
                    && modified >= since
                    && identity != current
                    && !identity.is_some_and(|id| self.consumed.contains(&id)))
                .then(|| (modified, e.path()))
            })
            .collect();
        found.sort();
        found.into_iter().map(|(_, p)| p).collect()
    }
}

/// How long to wait for a sensor to catch up.
#[derive(Debug, Clone, Copy)]
pub struct WaitConfig {
    /// Minimum wait, and the quiet period that ends it.
    pub settle: Duration,
    /// Hard upper bound.
    pub max_wait: Duration,
}

/// The run whose telemetry is being waited for.
#[derive(Debug, Clone, Copy)]
pub struct Run<'a> {
    pub executions: &'a [PairExecution],
    pub orchestrator_pid: u32,
    /// Canary of a harmless process started *after* every probe: once the sensor reports it,
    /// everything the probes did has been exported too.
    pub sentinel: Option<&'a str>,
}

impl Run<'_> {
    fn concerns(&self, ev: &TelemetryEvent) -> bool {
        let pids = |pid| {
            pid == self.orchestrator_pid
                || self
                    .executions
                    .iter()
                    .any(|p| p.classic.pid == Some(pid) || p.modern.pid == Some(pid))
        };
        ev.pid.is_some_and(pids)
            || self.executions.iter().any(|p| {
                correlator::is_leg_evidence(ev, &p.classic)
                    || correlator::is_leg_evidence(ev, &p.modern)
            })
    }
}

/// Reads the sensor log until it has caught up with `run`, and returns everything read.
///
/// With the sentinel visible, the wait ends as soon as every pair is `DETECTED` (more events could
/// not change that) or once no further event of this run arrives for `settle`; unrelated activity
/// on a busy log is ignored. Without a sentinel in the log (a sensor that does not report process
/// execution, or a log that is not live), it ends after the whole log has been quiet for `settle`.
pub fn collect(
    follower: &mut LogFollower,
    sensor: &dyn TelemetrySensor,
    run: Run<'_>,
    config: WaitConfig,
) -> Result<String, String> {
    let max_wait = config.max_wait.max(config.settle);
    let start = Instant::now();
    let (mut log_changed, mut run_changed) = (start, start);
    let mut delta = String::new();
    let mut pending = String::new();
    let mut relevant: Vec<TelemetryEvent> = Vec::new();
    let mut sentinel_seen = false;
    loop {
        let chunk = follower.poll()?;
        let mut new_relevant = false;
        if !chunk.is_empty() {
            log_changed = Instant::now();
            // Malformed input is reported by the final parse of the whole delta.
            for ev in sensor
                .parse_live_chunk(&chunk, &mut pending)
                .unwrap_or_default()
            {
                if run.sentinel.is_some_and(|s| ev.contains_canary(s)) {
                    sentinel_seen = true;
                } else if run.concerns(&ev) {
                    relevant.push(ev);
                    new_relevant = true;
                }
            }
            delta.push_str(&chunk);
        }
        let now = Instant::now();
        if new_relevant {
            run_changed = now;
        }
        let elapsed = now - start;
        if elapsed >= max_wait {
            break;
        }
        if sentinel_seen {
            let complete = !relevant.is_empty()
                && correlator::correlate_executions(sensor.name(), run.executions, &relevant)
                    .findings
                    .iter()
                    .all(|f| f.status == VisibilityState::Detected);
            if complete || (elapsed >= config.settle && now - run_changed >= config.settle) {
                break;
            }
        } else if elapsed >= config.settle && now - log_changed >= config.settle {
            break;
        }
        std::thread::sleep(POLL.min(max_wait - elapsed));
    }
    Ok(delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probes::{ProbeExecution, ProbeRole, ProbeSpecSnapshot, catalog};
    use crate::sensors::auditd::AuditdSensor;
    use crate::sensors::tetragon::TetragonSensor;
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tracegap-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn append(path: &Path, text: &str) {
        File::options()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }

    #[test]
    fn follower_reads_only_new_complete_lines() {
        let dir = scratch("follow");
        let log = dir.join("events.log");
        fs::write(&log, "old\nhal").unwrap();
        let mut follower = LogFollower::start(&log).unwrap();
        append(&log, "f\nnew\npar");
        assert_eq!(follower.poll().unwrap(), "new\n");
        assert_eq!(follower.poll().unwrap(), "");
        append(&log, "tial\n");
        assert_eq!(follower.poll().unwrap(), "partial\n");
        // Truncation: read again from the start.
        fs::write(&log, "fresh\n").unwrap();
        assert_eq!(follower.poll().unwrap(), "fresh\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn follower_handles_auditd_numbered_rotation() {
        let dir = scratch("audit-rotate");
        let log = dir.join("audit.log");
        fs::write(&log, "").unwrap();
        let mut follower = LogFollower::start(&log).unwrap();
        append(&log, "a\n");
        fs::rename(&log, dir.join("audit.log.1")).unwrap();
        fs::write(&log, "b\n").unwrap();
        fs::rename(dir.join("audit.log.1"), dir.join("audit.log.2")).unwrap();
        fs::rename(&log, dir.join("audit.log.1")).unwrap();
        fs::write(&log, "c\n").unwrap();
        assert_eq!(follower.poll().unwrap(), "a\nb\nc\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn follower_handles_a_log_created_during_the_run() {
        let dir = scratch("created");
        let log = dir.join("events.log");
        let mut follower = LogFollower::start(&log).unwrap();
        assert_eq!(follower.poll().unwrap(), "");
        fs::write(&log, "x\n").unwrap();
        assert_eq!(follower.poll().unwrap(), "x\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn follower_survives_rotation_without_losing_or_repeating_lines() {
        let dir = scratch("rotate");
        let log = dir.join("tetragon.log");
        let stale = dir.join("tetragon-old.log");
        fs::write(&log, "before\n").unwrap();
        fs::write(&stale, "stale rotated file\n").unwrap();
        File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .unwrap();

        let mut follower = LogFollower::start(&log).unwrap();
        let rotate = |to: &str, fresh: &str| {
            std::thread::sleep(Duration::from_millis(20));
            fs::rename(&log, dir.join(to)).unwrap();
            fs::write(&log, fresh).unwrap();
        };
        append(&log, "a1\n");
        rotate("tetragon-r1.log", "b1\n");
        append(&log, "b2\n");
        rotate("tetragon-r2.log", "c1\npartial");
        assert_eq!(follower.poll().unwrap(), "a1\nb1\nb2\nc1\n");
        // A further rotation across calls repeats nothing.
        append(&log, " done\n");
        rotate("tetragon-r3.log", "d1\n");
        append(&log, "d2\n");
        assert_eq!(follower.poll().unwrap(), "partial done\nd1\nd2\n");
        assert_eq!(follower.poll().unwrap(), "");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn follower_does_not_lose_file_on_second_rotation_during_poll() {
        let dir = scratch("rotate-race");
        let log = dir.join("tetragon.log");
        fs::write(&log, "before\n").unwrap();
        let mut follower = LogFollower::start(&log).unwrap();

        append(&log, "a1\n");
        std::thread::sleep(Duration::from_millis(20));
        fs::rename(&log, dir.join("tetragon-r1.log")).unwrap();
        fs::write(&log, "b1\n").unwrap();

        // Simulate a second rotation occurring inside `poll` after `current_identity` was read.
        let out = follower
            .poll_with(|| {
                append(&log, "b2\n");
                std::thread::sleep(Duration::from_millis(20));
                fs::rename(&log, dir.join("tetragon-r2.log")).unwrap();
                fs::write(&log, "c1\n").unwrap();
            })
            .unwrap();
        assert_eq!(out, "a1\nb1\nb2\nc1\n");
        assert_eq!(follower.poll().unwrap(), "");
        fs::remove_dir_all(&dir).unwrap();
    }

    fn io_run() -> Vec<PairExecution> {
        let spec = catalog().into_iter().find(|s| s.id == "io").unwrap();
        let leg = |role, tag: &str| {
            let mut leg = ProbeExecution::pending("io", role, &format!("tg-io-{tag}-abc"));
            leg.pid = Some(500);
            leg.succeeded = true;
            leg
        };
        vec![PairExecution {
            spec: ProbeSpecSnapshot::from(&spec),
            run_id: "abc".to_string(),
            classic: leg(ProbeRole::ClassicControl, "classic"),
            modern: leg(ProbeRole::ModernVariant, "modern"),
        }]
    }

    fn open_event(tag: &str) -> String {
        format!(
            "{{\"process_kprobe\":{{\"process\":{{\"pid\":500}},\"function_name\":\"fd_install\",\"args\":[{{\"file_arg\":{{\"path\":\"/tmp/tg-io-{tag}-abc.canary\"}}}}]}}}}\n"
        )
    }

    const SENTINEL: &str = "tg-sentinel-flush-abc";
    const SENTINEL_EVENT: &str = "{\"process_exec\":{\"process\":{\"pid\":900,\"arguments\":\"--canary tg-sentinel-flush-abc\"}}}\n";
    const NOISE: &str = "{\"process_exec\":{\"process\":{\"pid\":1,\"binary\":\"/bin/x\"}}}\n";

    /// Runs `collect` against a log that receives `first` at once and unrelated noise forever.
    fn timed_collect(
        name: &str,
        first: String,
        noisy: bool,
        config: WaitConfig,
    ) -> (Duration, String) {
        let dir = scratch(name);
        let log = dir.join("events.log");
        fs::write(&log, "").unwrap();
        let mut follower = LogFollower::start(&log).unwrap();
        append(&log, &first);
        let stop = std::sync::atomic::AtomicBool::new(false);
        let executions = io_run();
        let result = std::thread::scope(|scope| {
            scope.spawn(|| {
                while noisy && !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    append(&log, NOISE);
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
            let started = Instant::now();
            let run = Run {
                executions: &executions,
                orchestrator_pid: 500,
                sentinel: Some(SENTINEL),
            };
            let delta = collect(&mut follower, &TetragonSensor, run, config).unwrap();
            let took = started.elapsed();
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            (took, delta)
        });
        fs::remove_dir_all(&dir).unwrap();
        result
    }

    fn config(settle: u64, max: u64) -> WaitConfig {
        WaitConfig {
            settle: Duration::from_millis(settle),
            max_wait: Duration::from_millis(max),
        }
    }

    #[test]
    fn collect_ends_early_when_everything_is_detected() {
        let first = format!(
            "{}{}{SENTINEL_EVENT}",
            open_event("classic"),
            open_event("modern")
        );
        let (took, delta) = timed_collect("early", first, true, config(1500, 5000));
        assert!(took < Duration::from_millis(1000), "{took:?}");
        assert!(delta.contains("tg-io-modern-abc"));
    }

    #[test]
    fn collect_ignores_unrelated_noise_once_the_sentinel_arrived() {
        let first = format!("{}{SENTINEL_EVENT}", open_event("classic"));
        let (took, _) = timed_collect("noise", first, true, config(300, 5000));
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(2),
            "{took:?}"
        );
    }

    #[test]
    fn collect_without_sentinel_is_bounded_by_max_wait_on_a_busy_log() {
        let (took, _) = timed_collect("busy", open_event("classic"), true, config(200, 700));
        assert!(
            took >= Duration::from_millis(700) && took < Duration::from_secs(3),
            "{took:?}"
        );
    }

    #[test]
    fn collect_without_sentinel_ends_when_the_log_goes_quiet() {
        let (took, _) = timed_collect("quiet", open_event("classic"), false, config(200, 5000));
        assert!(
            took >= Duration::from_millis(200) && took < Duration::from_secs(2),
            "{took:?}"
        );
    }

    #[test]
    fn collect_detects_auditd_sentinel_split_across_polls() {
        let dir = scratch("auditd-split-sentinel");
        let log = dir.join("audit.log");
        fs::write(&log, "").unwrap();
        let mut follower = LogFollower::start(&log).unwrap();

        // First half of the sentinel event arrives alone before the first poll.
        append(
            &log,
            "type=SYSCALL msg=audit(1.0:10): arch=c000003e syscall=59 pid=900 exe=\"/opt/tracegap-canary\"\n",
        );
        let stop = std::sync::atomic::AtomicBool::new(false);
        let executions = io_run();
        let (took, delta) = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(120));
                // Second half of the sentinel arrives in a later poll, followed by continuous noise.
                append(
                    &log,
                    "type=EXECVE msg=audit(1.0:10): argc=3 a0=\"tracegap-canary\" a1=\"--canary\" a2=\"tg-sentinel-flush-abc\"\n",
                );
                let mut serial = 11u32;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    append(
                        &log,
                        &format!(
                            "type=SYSCALL msg=audit(1.0:{serial}): arch=c000003e syscall=257 pid=1 exe=\"/bin/x\"\n"
                        ),
                    );
                    serial += 1;
                    std::thread::sleep(Duration::from_millis(15));
                }
            });
            let started = Instant::now();
            let run = Run {
                executions: &executions,
                orchestrator_pid: 500,
                sentinel: Some(SENTINEL),
            };
            let delta = collect(&mut follower, &AuditdSensor, run, config(300, 5000)).unwrap();
            let took = started.elapsed();
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            (took, delta)
        });
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(2),
            "split auditd sentinel should end wait after settle, not max_wait: {took:?}"
        );
        assert_eq!(delta.matches("tg-sentinel-flush-abc").count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }
}

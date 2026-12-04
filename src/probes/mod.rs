// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

pub mod exec;
pub mod fdtheft;
pub mod io;
pub mod memory;
pub mod mmap;
pub mod net;
pub mod openat2;
pub mod process;
pub mod send;
pub mod splice;
#[cfg(target_os = "linux")]
mod sys;
pub mod uffd;

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use uuid::Uuid;

/// High-level kernel subsystem category tested by a probe pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeCategory {
    Execution,
    FileIo,
    Network,
    Memory,
    Process,
}

impl fmt::Display for ProbeCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Execution => "Execution",
            Self::FileIo => "File I/O",
            Self::Network => "Network",
            Self::Memory => "Memory",
            Self::Process => "Process",
        };
        f.write_str(label)
    }
}

/// Identifies whether a probe leg is the classic baseline control or modern variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeRole {
    ClassicControl,
    ModernVariant,
}

/// Static specification of a differential probe pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub id: &'static str,
    pub number: u8,
    pub category: ProbeCategory,
    pub classic_label: &'static str,
    pub modern_label: &'static str,
    pub visibility_risk: &'static str,
}

/// Recorded execution metadata for one leg (classic or modern) of a probe pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeExecution {
    pub pair_id: String,
    pub role: ProbeRole,
    pub canary: String,
    pub pid: Option<u32>,
    pub target_hint: Option<String>,
    /// Distinctive first numeric argument of the leg's syscall (a fixed high file descriptor, a
    /// mapping length, ...). Lets hooks without paths or endpoints be attributed to one leg even
    /// when both legs run inside the orchestrator process.
    #[serde(default)]
    pub syscall_arg: Option<i64>,
    /// The leg created its child in a new user namespace (`clone3(CLONE_NEWUSER)`).
    #[serde(default)]
    pub new_user_ns: bool,
    pub succeeded: bool,
    pub notes: Option<String>,
}

impl ProbeExecution {
    /// A leg that has not (yet) succeeded.
    pub fn pending(pair_id: &str, role: ProbeRole, canary: &str) -> Self {
        Self {
            pair_id: pair_id.to_string(),
            role,
            canary: canary.to_string(),
            pid: None,
            target_hint: None,
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: None,
        }
    }
}

/// Recorded execution metadata for an entire differential pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairExecution {
    pub spec: ProbeSpecSnapshot,
    pub run_id: String,
    pub classic: ProbeExecution,
    pub modern: ProbeExecution,
}

/// Owned serializable snapshot of `ProbeSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSpecSnapshot {
    pub id: String,
    pub number: u8,
    pub category: ProbeCategory,
    pub classic_label: String,
    pub modern_label: String,
    pub visibility_risk: String,
}

impl From<&ProbeSpec> for ProbeSpecSnapshot {
    fn from(spec: &ProbeSpec) -> Self {
        Self {
            id: spec.id.to_string(),
            number: spec.number,
            category: spec.category,
            classic_label: spec.classic_label.to_string(),
            modern_label: spec.modern_label.to_string(),
            visibility_risk: spec.visibility_risk.to_string(),
        }
    }
}

/// Returns the catalog of all supported differential probe pairs in execution order.
pub fn catalog() -> Vec<ProbeSpec> {
    vec![
        exec::SPEC.clone(),
        io::SPEC.clone(),
        net::SPEC.clone(),
        memory::SPEC.clone(),
        process::SPEC.clone(),
        openat2::SPEC.clone(),
        send::SPEC.clone(),
        splice::SPEC.clone(),
        fdtheft::SPEC.clone(),
        mmap::SPEC.clone(),
        uffd::SPEC.clone(),
    ]
}

/// Generates a unique per-run canary token scoped to a pair and role.
pub fn make_canary(run_id: &str, pair_id: &str, role: ProbeRole) -> String {
    let role_tag = match role {
        ProbeRole::ClassicControl => "classic",
        ProbeRole::ModernVariant => "modern",
    };
    format!("tg-{pair_id}-{role_tag}-{run_id}")
}

/// Generates a short unique run identifier.
pub fn new_run_id() -> String {
    let raw = Uuid::new_v4().simple().to_string();
    raw[..12].to_string()
}

/// Locates the benign `tracegap-canary` helper binary.
pub fn resolve_canary_binary() -> Result<PathBuf, String> {
    if let Ok(explicit) = std::env::var("TRACEGAP_CANARY_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!(
            "TRACEGAP_CANARY_BIN points to missing file: {}",
            p.display()
        ));
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("tracegap-canary");
        if sibling.is_file() {
            return Ok(sibling);
        }
        // Handle integration/unit test binaries located in target/<profile>/deps/
        if let Some(parent) = dir.parent() {
            let parent_bin = parent.join("tracegap-canary");
            if parent_bin.is_file() {
                return Ok(parent_bin);
            }
        }
    }

    Err(
        "could not locate tracegap-canary binary next to executable; build with `cargo build` or set TRACEGAP_CANARY_BIN"
            .to_string(),
    )
}

/// Starts the harmless canary once more, after all probes, as an end-of-run marker in the sensor
/// stream. Returns its canary token.
#[cfg(target_os = "linux")]
pub fn spawn_sentinel() -> Result<String, String> {
    let canary = format!("tg-sentinel-flush-{}", new_run_id());
    let binary = resolve_canary_binary()?;
    let c_path = std::ffi::CString::new(binary.to_string_lossy().as_bytes())
        .map_err(|e| format!("invalid canary binary path: {e}"))?;
    let args = build_canary_c_args(&c_path, &canary, "sentinel", "sentinel")?;
    exec::fork_and_execve(&c_path, &args)?;
    Ok(canary)
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_sentinel() -> Result<String, String> {
    Err("live kernel probes require Linux".to_string())
}

/// False when this process runs in a child PID namespace (e.g. inside a container without
/// `--pid=host`), where the PIDs it sees differ from the ones a host sensor reports.
pub fn in_initial_pid_namespace() -> bool {
    // PROC_PID_INIT_INO: the fixed inode of the initial PID namespace.
    std::fs::read_link("/proc/self/ns/pid")
        .map_or(true, |link| link.as_os_str() == "pid:[4026531836]")
}

/// Executes all selected probe pairs (or a single pair if `filter_id` is provided).
#[cfg(target_os = "linux")]
pub fn run_pairs(filter_id: Option<&str>) -> Result<Vec<PairExecution>, String> {
    let run_id = new_run_id();
    let specs = catalog();
    let selected: Vec<ProbeSpec> = match filter_id {
        Some(id) => {
            let found: Vec<ProbeSpec> = specs.into_iter().filter(|s| s.id == id).collect();
            if found.is_empty() {
                return Err(format!("unknown probe pair id: {id}"));
            }
            found
        }
        None => specs,
    };

    let mut executions = Vec::with_capacity(selected.len());
    for spec in selected {
        let classic_canary = make_canary(&run_id, spec.id, ProbeRole::ClassicControl);
        let modern_canary = make_canary(&run_id, spec.id, ProbeRole::ModernVariant);

        let (classic, modern) = match spec.id {
            "exec" => exec::run_pair(&classic_canary, &modern_canary),
            "io" => io::run_pair(&classic_canary, &modern_canary),
            "net" => net::run_pair(&classic_canary, &modern_canary),
            "memory" => memory::run_pair(&classic_canary, &modern_canary),
            "process" => process::run_pair(&classic_canary, &modern_canary),
            "openat2" => openat2::run_pair(&classic_canary, &modern_canary),
            "send" => send::run_pair(&classic_canary, &modern_canary),
            "splice" => splice::run_pair(&classic_canary, &modern_canary),
            "fdtheft" => fdtheft::run_pair(&classic_canary, &modern_canary),
            "mmap" => mmap::run_pair(&classic_canary, &modern_canary),
            "uffd" => uffd::run_pair(&classic_canary, &modern_canary),
            other => return Err(format!("unimplemented probe pair: {other}")),
        };

        executions.push(PairExecution {
            spec: ProbeSpecSnapshot::from(&spec),
            run_id: run_id.clone(),
            classic,
            modern,
        });
    }

    Ok(executions)
}

/// Stub for non-Linux targets so offline analysis and unit tests compile everywhere.
#[cfg(not(target_os = "linux"))]
pub fn run_pairs(_filter_id: Option<&str>) -> Result<Vec<PairExecution>, String> {
    Err("live kernel probes require Linux; use `tracegap correlate --input <fixture.jsonl>` for offline analysis".to_string())
}

#[cfg(target_os = "linux")]
pub(crate) fn build_canary_c_args(
    argv0: &std::ffi::CString,
    canary: &str,
    role: &str,
    pair: &str,
) -> Result<[std::ffi::CString; 7], String> {
    let to_c = |s: &str| std::ffi::CString::new(s).map_err(|e| format!("interior NUL in arg: {e}"));
    Ok([
        argv0.clone(),
        to_c("--canary")?,
        to_c(canary)?,
        to_c("--role")?,
        to_c(role)?,
        to_c("--pair")?,
        to_c(pair)?,
    ])
}

/// `waitpid(pid, &status, 0)`, retried on `EINTR`; returns the raw wait status.
#[cfg(target_os = "linux")]
pub(crate) fn waitpid_retry(pid: libc::pid_t) -> Result<libc::c_int, String> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `pid` is a child PID created by this process and `status` is valid writable stack memory.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited >= 0 {
            return Ok(status);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(format!("waitpid({pid}) failed: {err}"));
        }
    }
}

/// Waits up to `timeout` for a pending connection on `listener` and accepts it.
///
/// Used instead of a blocking `accept()` on a helper thread: if the probe's connect never
/// happens, a blocking accept would hang the whole run forever. Keeping the orchestrator
/// single-threaded also keeps the later `fork()` calls in other probes sound.
#[cfg(target_os = "linux")]
pub(crate) fn accept_with_timeout(
    listener: &std::net::TcpListener,
    timeout: std::time::Duration,
) -> bool {
    use std::os::fd::AsRawFd;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let mut pfd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = libc::c_int::try_from(remaining.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: `pfd` is a valid, initialized pollfd array of length 1.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
        if rc > 0 {
            return listener.accept().is_ok();
        }
        if rc == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

/// How long a loopback probe waits for its own connection to reach the listener.
#[cfg(target_os = "linux")]
pub(crate) const ACCEPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(target_os = "linux")]
pub(crate) fn wait_child(pid: libc::pid_t) -> Result<i32, String> {
    let status = waitpid_retry(pid)?;
    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Err(format!(
            "child {pid} terminated by signal {}",
            libc::WTERMSIG(status)
        ))
    } else {
        Err(format!("child {pid} exited abnormally (status={status})"))
    }
}

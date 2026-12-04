// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

pub mod exec;
pub mod io;
pub mod memory;
pub mod net;
pub mod process;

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
    pub succeeded: bool,
    pub notes: Option<String>,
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

#[cfg(target_os = "linux")]
pub(crate) fn wait_child(pid: libc::pid_t) -> Result<i32, String> {
    let mut status: libc::c_int = 0;
    // SAFETY: `pid` is a valid child PID created by this process and `status` is valid writable stack memory.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    if waited < 0 {
        return Err(format!(
            "waitpid({pid}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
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

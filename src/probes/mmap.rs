// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "mmap",
    number: 10,
    category: ProbeCategory::Execution,
    classic_label: "execve (disk ELF)",
    modern_label: "mmap(PROT_EXEC) of a memfd",
    visibility_risk: "Code mapped executable in memory without any exec event",
};

#[cfg(target_os = "linux")]
pub fn run_pair(classic_canary: &str, modern_canary: &str) -> (ProbeExecution, ProbeExecution) {
    let classic = leg(ProbeRole::ClassicControl, classic_canary, classic);
    let modern = leg(ProbeRole::ModernVariant, modern_canary, modern);
    (classic, modern)
}

#[cfg(target_os = "linux")]
fn leg(
    role: ProbeRole,
    canary: &str,
    body: fn(&mut ProbeExecution) -> Result<(), String>,
) -> ProbeExecution {
    let mut exec = ProbeExecution::pending(SPEC.id, role, canary);
    match body(&mut exec) {
        Ok(()) => exec.succeeded = true,
        Err(err) => exec.notes = Some(err),
    }
    exec
}

#[cfg(target_os = "linux")]
fn classic(exec: &mut ProbeExecution) -> Result<(), String> {
    let binary = super::resolve_canary_binary()?;
    exec.target_hint = Some(binary.display().to_string());
    let c_path = std::ffi::CString::new(binary.to_string_lossy().as_bytes())
        .map_err(|e| format!("invalid canary binary path: {e}"))?;
    let args = super::build_canary_c_args(&c_path, &exec.canary, "classic", SPEC.id)?;
    exec.pid = Some(super::exec::fork_and_execve(&c_path, &args)?);
    Ok(())
}

/// Maps an anonymous file as executable memory, the primitive behind reflective loading. The
/// content is zero bytes and is never executed.
#[cfg(target_os = "linux")]
fn modern(exec: &mut ProbeExecution) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    const LEN: usize = 4096;
    let name = format!("tg_{}", exec.canary);
    exec.pid = Some(std::process::id());
    exec.target_hint = Some(format!("/memfd:{name}"));
    // Sensors do not always resolve a memfd's path; the protection bits then identify the call.
    let protection = libc::PROT_READ | libc::PROT_EXEC;
    exec.syscall_arg = Some(i64::from(protection));
    let file = super::sys::memfd(&name, &[0u8; LEN])?;
    // SAFETY: mapping a valid descriptor of at least `LEN` bytes at a kernel-chosen address.
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            LEN,
            protection,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if addr == libc::MAP_FAILED {
        return Err(format!(
            "mmap(PROT_EXEC) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `addr`/`LEN` describe the mapping created above, which nothing else references.
    unsafe { libc::munmap(addr, LEN) };
    Ok(())
}

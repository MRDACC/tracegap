// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "fdtheft",
    number: 9,
    category: ProbeCategory::Memory,
    classic_label: "ptrace (PTRACE_ATTACH)",
    modern_label: "pidfd_open + pidfd_getfd",
    visibility_risk: "Stealing a descriptor from another process without ptrace(2)",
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
    use super::sys::{IdleChild, check};
    let child = IdleChild::spawn()?;
    let pid = child.pid();
    exec.pid = Some(pid as u32);
    exec.target_hint = Some(format!("pid:{pid}"));
    let none = std::ptr::null_mut::<libc::c_void>();
    // SAFETY: `pid` is our own live child; ATTACH takes no data arguments.
    let rc = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid, none, none) };
    check(rc as i64, "PTRACE_ATTACH")?;
    let status = super::waitpid_retry(pid)?;
    if !libc::WIFSTOPPED(status) {
        return Err(format!("attached child did not stop (status={status})"));
    }
    // SAFETY: the child is stopped and traced by us.
    let rc = unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, none, none) };
    check(rc as i64, "PTRACE_DETACH")?;
    child.finish()
}

#[cfg(target_os = "linux")]
fn modern(exec: &mut ProbeExecution) -> Result<(), String> {
    use super::sys::{FD_PIDFD_MODERN, IdleChild, move_fd, owned};
    use std::os::fd::AsRawFd;
    let child = IdleChild::spawn()?;
    // The syscalls under test are issued by the orchestrator, not by the target child.
    exec.pid = Some(std::process::id());
    // SAFETY: `pidfd_open` takes a PID and flags.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.pid(), 0) };
    let pidfd = move_fd(owned(raw, "pidfd_open")?, FD_PIDFD_MODERN);
    exec.syscall_arg = Some(i64::from(pidfd.as_raw_fd()));
    // SAFETY: `pidfd` refers to our own child and `child_fd` is open inside it.
    let stolen =
        unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), child.child_fd, 0) };
    drop(owned(stolen, "pidfd_getfd")?);
    child.finish()
}

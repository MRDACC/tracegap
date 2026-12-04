// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "openat2",
    number: 6,
    category: ProbeCategory::FileIo,
    classic_label: "openat",
    modern_label: "openat2",
    visibility_risk: "Newer open syscall outside openat entry hooks",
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

/// Layout of the kernel's `struct open_how`.
#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// `O_EXCL | O_NOFOLLOW`: never follow or truncate something planted in the shared temp directory.
#[cfg(target_os = "linux")]
const FLAGS: libc::c_int =
    libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_WRONLY | libc::O_CLOEXEC;

#[cfg(target_os = "linux")]
fn prepare(exec: &mut ProbeExecution) -> Result<(std::path::PathBuf, std::ffi::CString), String> {
    let path = std::env::temp_dir().join(format!("{}.canary", exec.canary));
    exec.pid = Some(std::process::id());
    exec.target_hint = Some(path.display().to_string());
    let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes())
        .map_err(|e| format!("invalid path: {e}"))?;
    Ok((path, c_path))
}

#[cfg(target_os = "linux")]
fn classic(exec: &mut ProbeExecution) -> Result<(), String> {
    let (path, c_path) = prepare(exec)?;
    // SAFETY: `c_path` is a valid NUL-terminated string.
    let fd = unsafe { libc::openat(libc::AT_FDCWD, c_path.as_ptr(), FLAGS, 0o600) };
    drop(super::sys::owned(i64::from(fd), "openat")?);
    let _ = std::fs::remove_file(path);
    Ok(())
}

#[cfg(target_os = "linux")]
fn modern(exec: &mut ProbeExecution) -> Result<(), String> {
    let (path, c_path) = prepare(exec)?;
    let how = OpenHow {
        flags: FLAGS as u64,
        mode: 0o600,
        resolve: 0,
    };
    // SAFETY: `c_path` is NUL-terminated and `how` matches `struct open_how` of the given size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    drop(super::sys::owned(fd, "openat2")?);
    let _ = std::fs::remove_file(path);
    Ok(())
}

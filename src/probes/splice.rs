// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "splice",
    number: 8,
    category: ProbeCategory::FileIo,
    classic_label: "read + write",
    modern_label: "splice (zero-copy)",
    visibility_risk: "File contents written without any write syscall",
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

/// Creates the destination file (on a fixed descriptor) and an anonymous source with the payload.
/// The source is a memfd without a canary in its name, so only the destination is attributable.
#[cfg(target_os = "linux")]
fn prepare(
    exec: &mut ProbeExecution,
    fd_number: libc::c_int,
) -> Result<(std::fs::File, std::fs::File, TempPath, usize), String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let path = std::env::temp_dir().join(format!("{}.canary", exec.canary));
    exec.pid = Some(std::process::id());
    exec.target_hint = Some(path.display().to_string());
    let payload = exec.canary.clone().into_bytes();
    let source = super::sys::memfd("tracegap-splice-source", &payload)?;
    let dest = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| format!("open destination failed: {e}"))?;
    let guard = TempPath(path);
    let dest = std::fs::File::from(super::sys::move_fd(dest.into(), fd_number));
    exec.syscall_arg = Some(i64::from(dest.as_raw_fd()));
    Ok((source, dest, guard, payload.len()))
}

/// Removes the destination file when the leg ends, however it ends.
#[cfg(target_os = "linux")]
struct TempPath(std::path::PathBuf);

#[cfg(target_os = "linux")]
impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// The destination is verified by size only: reading it back would itself be file telemetry.
#[cfg(target_os = "linux")]
fn verify(dest: &std::fs::File, len: usize) -> Result<(), String> {
    let size = dest
        .metadata()
        .map_err(|e| format!("stat destination failed: {e}"))?
        .len();
    if size == len as u64 {
        Ok(())
    } else {
        Err(format!("destination has {size} bytes, expected {len}"))
    }
}

#[cfg(target_os = "linux")]
fn classic(exec: &mut ProbeExecution) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    let (source, mut dest, _guard, len) = prepare(exec, super::sys::FD_SPLICE_CLASSIC)?;
    let mut buf = vec![0u8; len];
    source
        .read_exact_at(&mut buf, 0)
        .map_err(|e| format!("read failed: {e}"))?;
    dest.write_all(&buf)
        .map_err(|e| format!("write failed: {e}"))?;
    verify(&dest, len)
}

#[cfg(target_os = "linux")]
fn modern(exec: &mut ProbeExecution) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let (source, dest, _guard, len) = prepare(exec, super::sys::FD_SPLICE_MODERN)?;
    let (pipe_read, pipe_write) = super::sys::pipe()?;
    let mut offset: libc::loff_t = 0;
    // SAFETY: all descriptors are open and `offset` is valid writable memory.
    let moved = unsafe {
        libc::splice(
            source.as_raw_fd(),
            &raw mut offset,
            pipe_write.as_raw_fd(),
            std::ptr::null_mut(),
            len,
            0,
        )
    };
    super::sys::check(moved as i64, "splice into pipe")?;
    // SAFETY: both descriptors are open; null offsets use the current positions.
    let moved = unsafe {
        libc::splice(
            pipe_read.as_raw_fd(),
            std::ptr::null_mut(),
            dest.as_raw_fd(),
            std::ptr::null_mut(),
            len,
            0,
        )
    };
    super::sys::check(moved as i64, "splice into file")?;
    verify(&dest, len)
}

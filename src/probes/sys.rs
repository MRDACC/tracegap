// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

//! Small helpers around raw descriptors shared by the probes.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

// Fixed descriptor numbers, one per leg. Hooks that only record a descriptor (syscall tracepoints
// such as `sys_enter_write`) can then be attributed to exactly one probe leg, and lab policies can
// filter on these values. They must stay below the common `ulimit -n` of 1024.
pub(crate) const FD_NET_CLASSIC: libc::c_int = 700;
pub(crate) const FD_SEND_CLASSIC: libc::c_int = 720;
pub(crate) const FD_SEND_MODERN: libc::c_int = 721;
pub(crate) const FD_SPLICE_CLASSIC: libc::c_int = 730;
pub(crate) const FD_SPLICE_MODERN: libc::c_int = 731;
pub(crate) const FD_PIDFD_MODERN: libc::c_int = 740;

/// `Err("<what> failed: <errno>")` when `rc` is negative.
pub(crate) fn check(rc: i64, what: &str) -> Result<i64, String> {
    if rc < 0 {
        Err(format!("{what} failed: {}", io::Error::last_os_error()))
    } else {
        Ok(rc)
    }
}

/// Takes ownership of a descriptor returned by a raw call, or reports its error.
pub(crate) fn owned(rc: i64, what: &str) -> Result<OwnedFd, String> {
    let fd = check(rc, what)? as libc::c_int;
    // SAFETY: `fd` was just returned by a successful descriptor-creating call and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Re-numbers `fd` to the lowest free descriptor at or above `min` (close-on-exec). If that is not
/// possible (e.g. a very low `ulimit -n`), the original descriptor is kept.
pub(crate) fn move_fd(fd: OwnedFd, min: libc::c_int) -> OwnedFd {
    // SAFETY: `fd` is a valid open descriptor; F_DUPFD_CLOEXEC only creates a new one.
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min) };
    match owned(i64::from(dup), "fcntl(F_DUPFD_CLOEXEC)") {
        Ok(moved) => moved,
        Err(_) => fd,
    }
}

/// [`move_fd`] for callers that manage a raw descriptor themselves.
pub(crate) fn move_raw_fd(fd: libc::c_int, min: libc::c_int) -> libc::c_int {
    // SAFETY: the caller passes a valid descriptor it owns; ownership moves to the returned value.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    move_fd(fd, min).into_raw_fd()
}

/// Creates a close-on-exec pipe as `(read, write)`.
pub(crate) fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid two-element array.
    check(
        i64::from(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }),
        "pipe2",
    )?;
    // SAFETY: both descriptors were just created by `pipe2` and have no other owner.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Creates a close-on-exec memfd holding `content`.
pub(crate) fn memfd(name: &str, content: &[u8]) -> Result<std::fs::File, String> {
    use std::io::Write;
    let c_name = std::ffi::CString::new(name).map_err(|e| format!("invalid memfd name: {e}"))?;
    // SAFETY: `c_name` is a valid NUL-terminated string.
    let fd = unsafe { libc::memfd_create(c_name.as_ptr(), libc::MFD_CLOEXEC) };
    let mut file = std::fs::File::from(owned(i64::from(fd), "memfd_create")?);
    file.write_all(content)
        .map_err(|e| format!("write to memfd failed: {e}"))?;
    Ok(file)
}

/// A forked child that does nothing but wait until the parent releases it, used as a harmless
/// target for cross-process probes.
pub(crate) struct IdleChild {
    pid: libc::pid_t,
    release: Option<OwnedFd>,
    /// Number of the pipe read end, which is also open inside the child.
    pub(crate) child_fd: libc::c_int,
}

impl IdleChild {
    pub(crate) fn spawn() -> Result<Self, String> {
        let (read, write) = pipe()?;
        // SAFETY: the orchestrator is single-threaded; the child only uses async-signal-safe calls.
        let pid = unsafe { libc::fork() };
        check(i64::from(pid), "fork")?;
        if pid == 0 {
            // SAFETY: both descriptors are valid in the child; it blocks on the pipe, then exits.
            unsafe {
                libc::close(write.as_raw_fd());
                let mut byte = 0u8;
                let _ = libc::read(read.as_raw_fd(), (&raw mut byte).cast(), 1);
                libc::_exit(0);
            }
        }
        Ok(Self {
            pid,
            release: Some(write),
            child_fd: read.as_raw_fd(),
        })
    }

    pub(crate) fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Lets the child exit and reaps it.
    pub(crate) fn finish(mut self) -> Result<(), String> {
        self.release.take();
        match super::wait_child(self.pid)? {
            0 => Ok(()),
            code => Err(format!("target child exited with code {code}")),
        }
    }
}

impl Drop for IdleChild {
    fn drop(&mut self) {
        // Reached with `release` still set only on an early error return: never leave a zombie.
        if self.release.take().is_some() {
            let _ = super::wait_child(self.pid);
        }
    }
}

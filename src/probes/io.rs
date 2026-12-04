// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "io",
    number: 2,
    category: ProbeCategory::FileIo,
    classic_label: "openat + read/write",
    modern_label: "io_uring (OPENAT/WRITE/READ)",
    visibility_risk: "Async ring-buffer I/O outside syscall entry hooks",
};

/// `O_EXCL | O_NOFOLLOW`: never follow or truncate a pre-existing file/symlink planted in the shared
/// temp directory (the probe may run as root). The canary name is unique per run, so a clash means
/// something else owns the path and the probe must fail rather than touch it.
#[cfg(target_os = "linux")]
const CANARY_OPEN_FLAGS: libc::c_int =
    libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_RDWR | libc::O_CLOEXEC;

#[cfg(target_os = "linux")]
pub fn run_pair(classic_canary: &str, modern_canary: &str) -> (ProbeExecution, ProbeExecution) {
    let classic = run_classic_openat(classic_canary);
    let modern = run_modern_io_uring(modern_canary);
    (classic, modern)
}

#[cfg(target_os = "linux")]
fn run_classic_openat(canary: &str) -> ProbeExecution {
    let path = std::env::temp_dir().join(format!("{canary}.canary"));
    let c_path = match std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        Ok(c) => c,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ClassicControl,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: Some(path.display().to_string()),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!("invalid path: {err}")),
            };
        }
    };

    // SAFETY: `c_path` is a valid NUL-terminated string and mode 0o600 is valid for O_CREAT.
    let fd = unsafe { libc::openat(libc::AT_FDCWD, c_path.as_ptr(), CANARY_OPEN_FLAGS, 0o600) };
    if fd < 0 {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: Some(std::process::id()),
            target_hint: Some(path.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!(
                "openat failed: {}",
                std::io::Error::last_os_error()
            )),
        };
    }

    let payload = canary.as_bytes();
    // SAFETY: `fd` is a valid writable fd and `payload` is valid for `payload.len()` bytes.
    let wrote = unsafe { libc::write(fd, payload.as_ptr().cast(), payload.len()) };
    let mut read_buf = vec![0u8; payload.len()];
    // SAFETY: `fd` is valid; reset offset to 0 before reading back.
    let seek_res = unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    // SAFETY: `fd` is valid and `read_buf` is valid writable memory of `read_buf.len()` bytes.
    let read_n = if seek_res >= 0 {
        unsafe { libc::read(fd, read_buf.as_mut_ptr().cast(), read_buf.len()) }
    } else {
        -1
    };
    // SAFETY: `fd` is an open descriptor owned by this function.
    unsafe { libc::close(fd) };
    let _ = std::fs::remove_file(&path);

    let ok =
        wrote == payload.len() as isize && read_n == payload.len() as isize && read_buf == payload;

    ProbeExecution {
        pair_id: SPEC.id.to_string(),
        role: ProbeRole::ClassicControl,
        canary: canary.to_string(),
        pid: Some(std::process::id()),
        target_hint: Some(path.display().to_string()),
        syscall_arg: None,
        new_user_ns: false,
        succeeded: ok,
        notes: if ok {
            None
        } else {
            Some(format!(
                "classic openat I/O mismatch: wrote={wrote}, read={read_n}"
            ))
        },
    }
}

#[cfg(target_os = "linux")]
fn run_modern_io_uring(canary: &str) -> ProbeExecution {
    use io_uring::{IoUring, opcode, types};

    let path = std::env::temp_dir().join(format!("{canary}.canary"));
    let c_path = match std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        Ok(c) => c,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: Some(path.display().to_string()),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!("invalid path: {err}")),
            };
        }
    };

    let mut ring = match IoUring::new(8) {
        Ok(r) => r,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: Some(path.display().to_string()),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!("io_uring_setup failed: {err}")),
            };
        }
    };

    let open_e = opcode::OpenAt::new(types::Fd(libc::AT_FDCWD), c_path.as_ptr())
        .flags(CANARY_OPEN_FLAGS)
        .mode(0o600)
        .build()
        .user_data(1);

    // SAFETY: `c_path` remains alive and pinned until `submit_and_wait` completes.
    unsafe {
        if let Err(err) = ring.submission().push(&open_e) {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: Some(path.display().to_string()),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!("io_uring SQ push failed: {err}")),
            };
        }
    }

    if let Err(err) = ring.submit_and_wait(1) {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(std::process::id()),
            target_hint: Some(path.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!("io_uring openat submit failed: {err}")),
        };
    }

    let fd = match ring.completion().next() {
        Some(cqe) if cqe.result() >= 0 => cqe.result(),
        Some(cqe) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: Some(path.display().to_string()),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!(
                    "IORING_OP_OPENAT failed: {}",
                    std::io::Error::from_raw_os_error(-cqe.result())
                )),
            };
        }
        None => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: Some(path.display().to_string()),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some("missing completion queue entry for OPENAT".to_string()),
            };
        }
    };

    let payload = canary.as_bytes();
    let write_e = opcode::Write::new(types::Fd(fd), payload.as_ptr(), payload.len() as u32)
        .offset(0)
        .build()
        .user_data(2);

    // SAFETY: `payload` outlives the submitted SQE until `submit_and_wait` returns.
    let write_pushed = unsafe { ring.submission().push(&write_e).is_ok() };
    let write_ok = write_pushed
        && ring.submit_and_wait(1).is_ok()
        && ring
            .completion()
            .next()
            .is_some_and(|cqe| cqe.result() == payload.len() as i32);

    let mut read_buf = vec![0u8; payload.len()];
    let read_e = opcode::Read::new(types::Fd(fd), read_buf.as_mut_ptr(), read_buf.len() as u32)
        .offset(0)
        .build()
        .user_data(3);

    // SAFETY: `read_buf` remains exclusively borrowed and pinned until `submit_and_wait` returns.
    let read_pushed = unsafe { ring.submission().push(&read_e).is_ok() };
    let read_ok = read_pushed
        && ring.submit_and_wait(1).is_ok()
        && ring
            .completion()
            .next()
            .is_some_and(|cqe| cqe.result() == payload.len() as i32)
        && read_buf == payload;

    let close_e = opcode::Close::new(types::Fd(fd)).build().user_data(4);
    // SAFETY: `fd` is a valid descriptor opened in this function and is closed once here.
    let close_pushed = unsafe { ring.submission().push(&close_e).is_ok() };
    let closed =
        close_pushed && ring.submit_and_wait(1).is_ok() && ring.completion().next().is_some();
    if !closed {
        // The close request never reached the kernel: fall back to a plain close so the fd never leaks.
        // (A completed request, even with an error result, has already released the descriptor.)
        // SAFETY: `fd` is still open because no io_uring close was executed for it.
        unsafe { libc::close(fd) };
    }
    let _ = std::fs::remove_file(&path);

    let ok = write_ok && read_ok;
    ProbeExecution {
        pair_id: SPEC.id.to_string(),
        role: ProbeRole::ModernVariant,
        canary: canary.to_string(),
        pid: Some(std::process::id()),
        target_hint: Some(path.display().to_string()),
        syscall_arg: None,
        new_user_ns: false,
        succeeded: ok,
        notes: if ok {
            None
        } else {
            Some("io_uring write/read verification failed".to_string())
        },
    }
}

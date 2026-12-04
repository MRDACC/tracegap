// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole, build_canary_c_args, resolve_canary_binary, wait_child};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "exec",
    number: 1,
    category: ProbeCategory::Execution,
    classic_label: "execve (disk ELF)",
    modern_label: "memfd_create + execveat",
    visibility_risk: "Fileless in-memory execution / synthetic memfd path",
};

#[cfg(target_os = "linux")]
pub fn run_pair(classic_canary: &str, modern_canary: &str) -> (ProbeExecution, ProbeExecution) {
    let classic = run_classic_execve(classic_canary);
    let modern = run_modern_memfd_execveat(modern_canary);
    (classic, modern)
}

#[cfg(target_os = "linux")]
fn run_classic_execve(canary: &str) -> ProbeExecution {
    let canary_bin = match resolve_canary_binary() {
        Ok(p) => p,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ClassicControl,
                canary: canary.to_string(),
                pid: None,
                target_hint: None,
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(err),
            };
        }
    };

    let c_path = match std::ffi::CString::new(canary_bin.to_string_lossy().as_bytes()) {
        Ok(c) => c,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ClassicControl,
                canary: canary.to_string(),
                pid: None,
                target_hint: None,
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!("invalid canary binary path: {err}")),
            };
        }
    };

    let args = match build_canary_c_args(&c_path, canary, "classic", "exec") {
        Ok(a) => a,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ClassicControl,
                canary: canary.to_string(),
                pid: None,
                target_hint: Some(canary_bin.display().to_string()),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(err),
            };
        }
    };
    match fork_and_execve(&c_path, &args) {
        Ok(pid) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: Some(pid),
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: true,
            notes: None,
        },
        Err(err) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: None,
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(err),
        },
    }
}

#[cfg(target_os = "linux")]
fn run_modern_memfd_execveat(canary: &str) -> ProbeExecution {
    let canary_bin = match resolve_canary_binary() {
        Ok(p) => p,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: None,
                target_hint: None,
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(err),
            };
        }
    };

    let elf_bytes = match std::fs::read(&canary_bin) {
        Ok(bytes) => bytes,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: None,
                target_hint: None,
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!("failed to read {}: {err}", canary_bin.display())),
            };
        }
    };

    let memfd_name = format!("tg_{canary}");
    let c_name = match std::ffi::CString::new(memfd_name.as_bytes()) {
        Ok(c) => c,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: None,
                target_hint: None,
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!("invalid memfd name: {err}")),
            };
        }
    };

    // SAFETY: `c_name` is a valid NUL-terminated string; MFD_CLOEXEC avoids fd leaks.
    let memfd = unsafe { libc::memfd_create(c_name.as_ptr(), libc::MFD_CLOEXEC) };
    if memfd < 0 {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: None,
            target_hint: None,
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!(
                "memfd_create failed: {}",
                std::io::Error::last_os_error()
            )),
        };
    }

    let write_res = write_all_fd(memfd, &elf_bytes);
    if let Err(err) = write_res {
        // SAFETY: `memfd` is a valid open file descriptor.
        unsafe { libc::close(memfd) };
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: None,
            target_hint: None,
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(err),
        };
    }

    let argv0 = std::ffi::CString::new(format!("memfd:{memfd_name}")).expect("no interior NUL");
    let args =
        build_canary_c_args(&argv0, canary, "modern", "exec").expect("validated canary args");
    let res = fork_and_execveat_empty(memfd, &args);

    // SAFETY: `memfd` is a valid open file descriptor owned by this function.
    unsafe { libc::close(memfd) };

    match res {
        Ok(pid) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(pid),
            target_hint: Some(format!("/memfd:{memfd_name}")),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: true,
            notes: None,
        },
        Err(err) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: None,
            target_hint: Some(format!("/memfd:{memfd_name}")),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(err),
        },
    }
}

#[cfg(target_os = "linux")]
fn write_all_fd(fd: libc::c_int, mut buf: &[u8]) -> Result<(), String> {
    while !buf.is_empty() {
        // SAFETY: `fd` is a valid writable file descriptor and `buf` is valid for `buf.len()` bytes.
        let written = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if written < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("write to memfd failed: {err}"));
        }
        buf = &buf[written as usize..];
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn fork_and_execve(
    path: &std::ffi::CString,
    args: &[std::ffi::CString],
) -> Result<u32, String> {
    let mut ptrs: Vec<*const libc::c_char> = args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let env_null: [*const libc::c_char; 1] = [std::ptr::null()];

    // SAFETY: `fork` is called on a single-threaded orchestrator; child immediately invokes `execve` or `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork failed: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // SAFETY: `path`, `ptrs`, and `env_null` are valid NUL-terminated arrays inherited across fork.
        unsafe {
            libc::execve(path.as_ptr(), ptrs.as_ptr(), env_null.as_ptr());
            libc::_exit(127);
        }
    }

    let code = wait_child(pid)?;
    if code != 0 {
        return Err(format!("classic execve child exited with code {code}"));
    }
    Ok(pid as u32)
}

#[cfg(target_os = "linux")]
fn fork_and_execveat_empty(memfd: libc::c_int, args: &[std::ffi::CString]) -> Result<u32, String> {
    let empty = std::ffi::CString::new("").expect("valid cstr");
    let mut ptrs: Vec<*const libc::c_char> = args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let env_null: [*const libc::c_char; 1] = [std::ptr::null()];

    // SAFETY: `fork` is called on a single-threaded orchestrator; child immediately calls `SYS_execveat` or `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork failed: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // SAFETY: `memfd` is valid; `empty`, `ptrs`, and `env_null` are valid NUL-terminated pointers.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                memfd,
                empty.as_ptr(),
                ptrs.as_ptr(),
                env_null.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
            libc::_exit(127);
        }
    }

    let code = wait_child(pid)?;
    if code != 0 {
        return Err(format!("memfd execveat child exited with code {code}"));
    }
    Ok(pid as u32)
}

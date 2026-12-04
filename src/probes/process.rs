// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole, build_canary_c_args, resolve_canary_binary, wait_child};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "process",
    number: 5,
    category: ProbeCategory::Process,
    classic_label: "fork + execve",
    modern_label: "clone3 + namespaces",
    visibility_risk: "Process creation & namespace isolation outside fork/clone hooks",
};

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

#[cfg(target_os = "linux")]
pub fn run_pair(classic_canary: &str, modern_canary: &str) -> (ProbeExecution, ProbeExecution) {
    let classic = run_classic_fork_exec(classic_canary);
    let modern = run_modern_clone3(modern_canary);
    (classic, modern)
}

#[cfg(target_os = "linux")]
fn run_classic_fork_exec(canary: &str) -> ProbeExecution {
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

    let c_path =
        std::ffi::CString::new(canary_bin.to_string_lossy().as_bytes()).expect("valid cstr");
    let args =
        build_canary_c_args(&c_path, canary, "classic", "process").expect("validated canary args");
    let mut ptrs: Vec<*const libc::c_char> = args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let env_null: [*const libc::c_char; 1] = [std::ptr::null()];

    // SAFETY: Single-threaded orchestrator; child immediately execs benign canary binary or `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: None,
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!("fork failed: {}", std::io::Error::last_os_error())),
        };
    }
    if pid == 0 {
        // SAFETY: `c_path`, `ptrs`, and `env_null` are valid NUL-terminated arrays.
        unsafe {
            libc::execve(c_path.as_ptr(), ptrs.as_ptr(), env_null.as_ptr());
            libc::_exit(127);
        }
    }

    match wait_child(pid) {
        Ok(0) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: Some(pid as u32),
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: true,
            notes: None,
        },
        Ok(code) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: Some(pid as u32),
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!("child exited with code {code}")),
        },
        Err(err) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: Some(pid as u32),
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(err),
        },
    }
}

#[cfg(target_os = "linux")]
fn run_modern_clone3(canary: &str) -> ProbeExecution {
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

    let c_path =
        std::ffi::CString::new(canary_bin.to_string_lossy().as_bytes()).expect("valid cstr");
    let args =
        build_canary_c_args(&c_path, canary, "modern", "process").expect("validated canary args");
    let mut ptrs: Vec<*const libc::c_char> = args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let env_null: [*const libc::c_char; 1] = [std::ptr::null()];

    // Try clone3 with CLONE_NEWUSER first; fall back to plain clone3 if unprivileged userns is restricted.
    let mut used_userns = true;
    let mut clone_args = CloneArgs {
        flags: libc::CLONE_NEWUSER as u64,
        exit_signal: libc::SIGCHLD as u64,
        ..Default::default()
    };

    // SAFETY: `clone_args` matches Linux `struct clone_args` layout and size; child immediately calls `execve`.
    let mut pid = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            (&raw mut clone_args).cast::<libc::c_void>(),
            std::mem::size_of::<CloneArgs>(),
        )
    } as libc::pid_t;

    if pid < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EPERM) | Some(libc::EACCES) | Some(libc::EINVAL)
        ) {
            used_userns = false;
            clone_args.flags = 0;
            // SAFETY: Fallback clone3 without CLONE_NEWUSER using the same valid `CloneArgs` struct.
            pid = unsafe {
                libc::syscall(
                    libc::SYS_clone3,
                    (&raw mut clone_args).cast::<libc::c_void>(),
                    std::mem::size_of::<CloneArgs>(),
                )
            } as libc::pid_t;
        }
    }

    if pid < 0 {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: None,
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!(
                "clone3 failed: {}",
                std::io::Error::last_os_error()
            )),
        };
    }

    if pid == 0 {
        // SAFETY: Child immediately execs benign canary binary or exits.
        unsafe {
            libc::execve(c_path.as_ptr(), ptrs.as_ptr(), env_null.as_ptr());
            libc::_exit(127);
        }
    }

    let note = if used_userns {
        Some("clone3 invoked with CLONE_NEWUSER".to_string())
    } else {
        Some("clone3 invoked without CLONE_NEWUSER (unprivileged userns restricted)".to_string())
    };

    match wait_child(pid) {
        Ok(0) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(pid as u32),
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: used_userns,
            succeeded: true,
            notes: note,
        },
        Ok(code) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(pid as u32),
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: used_userns,
            succeeded: false,
            notes: Some(format!("clone3 child exited with code {code}")),
        },
        Err(err) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(pid as u32),
            target_hint: Some(canary_bin.display().to_string()),
            syscall_arg: None,
            new_user_ns: used_userns,
            succeeded: false,
            notes: Some(err),
        },
    }
}

// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole, wait_child, waitpid_retry};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "memory",
    number: 4,
    category: ProbeCategory::Memory,
    classic_label: "ptrace (PTRACE_POKETEXT)",
    modern_label: "process_vm_writev",
    visibility_risk: "Cross-process memory writes bypassing ptrace hooks",
};

/// Exit code used by the ptrace child when `PTRACE_TRACEME` is refused.
#[cfg(target_os = "linux")]
const TRACEME_DENIED_EXIT: libc::c_int = 3;

#[cfg(target_os = "linux")]
pub fn run_pair(classic_canary: &str, modern_canary: &str) -> (ProbeExecution, ProbeExecution) {
    let classic = run_classic_ptrace(classic_canary);
    let modern = run_modern_process_vm_writev(modern_canary);
    (classic, modern)
}

#[cfg(target_os = "linux")]
fn run_classic_ptrace(canary: &str) -> ProbeExecution {
    let mut target_word: libc::c_long = 0;
    let target_addr = (&raw mut target_word) as usize;

    // SAFETY: Single-threaded before `fork`; child immediately enters `PTRACE_TRACEME` + `raise(SIGSTOP)`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: None,
            target_hint: None,
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!("fork failed: {}", std::io::Error::last_os_error())),
        };
    }

    if pid == 0 {
        // SAFETY: Child requests tracing by its direct parent and stops so parent can poke a harmless stack word.
        // If PTRACE_TRACEME is denied (Yama ptrace_scope=3, seccomp, LSM), the child must exit instead of
        // stopping: an untraced stopped child is never reported by `waitpid(.., 0)` and would hang the run.
        unsafe {
            let rc = libc::ptrace(
                libc::PTRACE_TRACEME,
                0,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            );
            if rc < 0 {
                libc::_exit(TRACEME_DENIED_EXIT);
            }
            libc::raise(libc::SIGSTOP);
            libc::_exit(0);
        }
    }

    let status = match waitpid_retry(pid) {
        Ok(status) => status,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ClassicControl,
                canary: canary.to_string(),
                pid: Some(pid as u32),
                target_hint: Some(format!("pid:{pid}")),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(err),
            };
        }
    };
    if !libc::WIFSTOPPED(status) {
        // The child already terminated (and has been reaped by the wait above).
        let note = if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == TRACEME_DENIED_EXIT {
            "PTRACE_TRACEME was denied (check kernel.yama.ptrace_scope / seccomp)".to_string()
        } else {
            format!("ptrace child did not enter stopped state (status={status})")
        };
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: Some(pid as u32),
            target_hint: Some(format!("pid:{pid}")),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(note),
        };
    }

    let word_value: libc::c_long = 0x5447_4150; // "TGAP" benign marker word
    // SAFETY: Child is stopped under PTRACE_TRACEME and `target_addr` is a valid aligned stack word inherited across fork.
    let poke_rc = unsafe {
        libc::ptrace(
            libc::PTRACE_POKETEXT,
            pid,
            target_addr as *mut libc::c_void,
            word_value as *mut libc::c_void,
        )
    };
    let poke_err = if poke_rc < 0 {
        Some(format!(
            "PTRACE_POKETEXT failed: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        None
    };

    // SAFETY: Detach and resume traced child so it exits cleanly.
    unsafe {
        libc::ptrace(
            libc::PTRACE_DETACH,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        );
    }
    let exit_res = wait_child(pid);

    ProbeExecution {
        pair_id: SPEC.id.to_string(),
        role: ProbeRole::ClassicControl,
        canary: canary.to_string(),
        pid: Some(pid as u32),
        target_hint: Some(format!("pid:{pid}")),
        syscall_arg: None,
        new_user_ns: false,
        succeeded: poke_err.is_none() && exit_res == Ok(0),
        notes: poke_err.or_else(|| exit_res.err()),
    }
}

#[cfg(target_os = "linux")]
fn run_modern_process_vm_writev(canary: &str) -> ProbeExecution {
    let mut pipe_fds: [libc::c_int; 2] = [-1; 2];
    // SAFETY: `pipe_fds` is a valid 2-element integer array.
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } < 0 {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: None,
            target_hint: None,
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!("pipe failed: {}", std::io::Error::last_os_error())),
        };
    }

    let mut target_buf = [0u8; 64];
    let target_ptr = target_buf.as_mut_ptr();

    // SAFETY: Single-threaded orchestrator; child reads 1 byte from pipe then exits cleanly.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        // SAFETY: Valid pipe descriptors created above.
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: None,
            target_hint: None,
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!("fork failed: {}", std::io::Error::last_os_error())),
        };
    }

    if pid == 0 {
        // SAFETY: Child closes write end, waits for parent's 1-byte go signal, then exits.
        unsafe {
            libc::close(pipe_fds[1]);
            let mut sig = 0u8;
            let _ = libc::read(pipe_fds[0], (&raw mut sig).cast(), 1);
            libc::close(pipe_fds[0]);
            libc::_exit(0);
        }
    }

    // SAFETY: Parent closes read end.
    unsafe { libc::close(pipe_fds[0]) };

    let payload_bytes = canary.as_bytes();
    let copy_len = payload_bytes.len().min(target_buf.len());
    let local_iov = libc::iovec {
        iov_base: payload_bytes.as_ptr().cast_mut().cast(),
        iov_len: copy_len,
    };
    let remote_iov = libc::iovec {
        iov_base: target_ptr.cast(),
        iov_len: copy_len,
    };

    // SAFETY: `local_iov` and `remote_iov` describe valid buffers of `copy_len` bytes in parent and forked child.
    let written = unsafe {
        libc::process_vm_writev(pid, &raw const local_iov, 1, &raw const remote_iov, 1, 0)
    };
    let write_err = if written < 0 {
        Some(format!(
            "process_vm_writev failed: {}",
            std::io::Error::last_os_error()
        ))
    } else if written as usize != copy_len {
        Some(format!(
            "process_vm_writev short write: {written}/{copy_len}"
        ))
    } else {
        None
    };

    let go = 1u8;
    // SAFETY: `pipe_fds[1]` is open and `go` is a valid 1-byte buffer.
    unsafe {
        let _ = libc::write(pipe_fds[1], (&raw const go).cast(), 1);
        libc::close(pipe_fds[1]);
    }
    let exit_res = wait_child(pid);

    ProbeExecution {
        pair_id: SPEC.id.to_string(),
        role: ProbeRole::ModernVariant,
        canary: canary.to_string(),
        pid: Some(pid as u32),
        target_hint: Some(format!("pid:{pid}")),
        syscall_arg: None,
        new_user_ns: false,
        succeeded: write_err.is_none() && exit_res == Ok(0),
        notes: write_err.or_else(|| exit_res.err()),
    }
}

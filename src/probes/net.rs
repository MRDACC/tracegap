// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

#[cfg(target_os = "linux")]
use super::sys::{FD_NET_CLASSIC, move_raw_fd};
#[cfg(target_os = "linux")]
use super::{ACCEPT_TIMEOUT, ProbeExecution, ProbeRole, accept_with_timeout};
use super::{ProbeCategory, ProbeSpec};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "net",
    number: 3,
    category: ProbeCategory::Network,
    classic_label: "socket + connect",
    modern_label: "io_uring (IORING_OP_CONNECT)",
    visibility_risk: "Outbound TCP connection outside __x64_sys_connect",
};

#[cfg(target_os = "linux")]
pub fn run_pair(classic_canary: &str, modern_canary: &str) -> (ProbeExecution, ProbeExecution) {
    let classic = run_classic_connect(classic_canary);
    let modern = run_modern_io_uring_connect(modern_canary);
    (classic, modern)
}

#[cfg(target_os = "linux")]
fn bind_loopback_listener() -> Result<(std::net::TcpListener, std::net::SocketAddr), String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to bind ephemeral loopback listener: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to query listener address: {e}"))?;
    Ok((listener, addr))
}

#[cfg(target_os = "linux")]
fn to_sockaddr_in(addr: std::net::SocketAddr) -> Result<libc::sockaddr_in, String> {
    match addr {
        std::net::SocketAddr::V4(v4) => Ok(libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: v4.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            },
            sin_zero: [0; 8],
        }),
        std::net::SocketAddr::V6(_) => Err("expected IPv4 loopback address".to_string()),
    }
}

#[cfg(target_os = "linux")]
fn run_classic_connect(canary: &str) -> ProbeExecution {
    let (listener, addr) = match bind_loopback_listener() {
        Ok(pair) => pair,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ClassicControl,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: None,
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(err),
            };
        }
    };

    // SAFETY: Valid AF_INET/SOCK_STREAM socket arguments.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if sock < 0 {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ClassicControl,
            canary: canary.to_string(),
            pid: Some(std::process::id()),
            target_hint: Some(addr.to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!(
                "socket() failed: {}",
                std::io::Error::last_os_error()
            )),
        };
    }

    // A fixed, high descriptor number lets fd-only hooks (sys_enter_connect) identify this leg.
    let sock = move_raw_fd(sock, FD_NET_CLASSIC);

    let sa = to_sockaddr_in(addr).expect("IPv4 loopback");
    // SAFETY: `sock` is a valid socket fd and `sa` points to a properly sized `sockaddr_in`.
    let rc = unsafe {
        libc::connect(
            sock,
            (&raw const sa).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let connect_err = if rc < 0 {
        Some(std::io::Error::last_os_error().to_string())
    } else {
        let payload = canary.as_bytes();
        // SAFETY: `sock` is connected and `payload` is valid for `payload.len()` bytes.
        let _ = unsafe { libc::send(sock, payload.as_ptr().cast(), payload.len(), 0) };
        None
    };

    // The kernel completes the loopback handshake and queues the connection on the listener's
    // backlog, so it can be accepted after `connect` returns without a helper thread.
    let accepted = connect_err.is_none() && accept_with_timeout(&listener, ACCEPT_TIMEOUT);
    // SAFETY: `sock` is an open socket fd owned by this function.
    unsafe { libc::close(sock) };

    ProbeExecution {
        pair_id: SPEC.id.to_string(),
        role: ProbeRole::ClassicControl,
        canary: canary.to_string(),
        pid: Some(std::process::id()),
        target_hint: Some(addr.to_string()),
        syscall_arg: Some(i64::from(sock)),
        new_user_ns: false,
        succeeded: connect_err.is_none() && accepted,
        notes: connect_err.or_else(|| {
            (!accepted).then(|| "loopback listener did not receive the connection".to_string())
        }),
    }
}

#[cfg(target_os = "linux")]
fn run_modern_io_uring_connect(canary: &str) -> ProbeExecution {
    use io_uring::{IoUring, opcode, types};

    let (listener, addr) = match bind_loopback_listener() {
        Ok(pair) => pair,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: None,
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(err),
            };
        }
    };

    let mut ring = match IoUring::new(4) {
        Ok(r) => r,
        Err(err) => {
            return ProbeExecution {
                pair_id: SPEC.id.to_string(),
                role: ProbeRole::ModernVariant,
                canary: canary.to_string(),
                pid: Some(std::process::id()),
                target_hint: Some(addr.to_string()),
                syscall_arg: None,
                new_user_ns: false,
                succeeded: false,
                notes: Some(format!("io_uring_setup failed: {err}")),
            };
        }
    };

    // SAFETY: Valid AF_INET/SOCK_STREAM socket arguments.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if sock < 0 {
        return ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(std::process::id()),
            target_hint: Some(addr.to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!(
                "socket() failed: {}",
                std::io::Error::last_os_error()
            )),
        };
    }

    let sa = to_sockaddr_in(addr).expect("IPv4 loopback");
    let connect_e = opcode::Connect::new(
        types::Fd(sock),
        (&raw const sa).cast::<libc::sockaddr>(),
        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
    )
    .build()
    .user_data(1);

    // SAFETY: `sa` remains alive on stack until `submit_and_wait` completes.
    let pushed = unsafe { ring.submission().push(&connect_e).is_ok() };

    // Never wait on an empty ring: with nothing queued `submit_and_wait(1)` would block forever.
    let submit_res = if pushed {
        ring.submit_and_wait(1)
    } else {
        Err(std::io::Error::other("io_uring submission queue full"))
    };
    let cqe_res = ring.completion().next().map(|c| c.result());
    let accepted = cqe_res == Some(0) && accept_with_timeout(&listener, ACCEPT_TIMEOUT);

    // SAFETY: `sock` is an open socket fd owned by this function.
    unsafe { libc::close(sock) };

    match (submit_res, cqe_res) {
        (Ok(_), Some(res)) if res == 0 && accepted => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(std::process::id()),
            target_hint: Some(addr.to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: true,
            notes: None,
        },
        (Ok(_), Some(res)) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(std::process::id()),
            target_hint: Some(addr.to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(if res < 0 {
                format!(
                    "IORING_OP_CONNECT failed: {}",
                    std::io::Error::from_raw_os_error(-res)
                )
            } else {
                "loopback listener did not receive the connection".to_string()
            }),
        },
        (Err(err), _) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(std::process::id()),
            target_hint: Some(addr.to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some(format!("io_uring submit failed: {err}")),
        },
        (_, None) => ProbeExecution {
            pair_id: SPEC.id.to_string(),
            role: ProbeRole::ModernVariant,
            canary: canary.to_string(),
            pid: Some(std::process::id()),
            target_hint: Some(addr.to_string()),
            syscall_arg: None,
            new_user_ns: false,
            succeeded: false,
            notes: Some("missing completion queue entry for CONNECT".to_string()),
        },
    }
}

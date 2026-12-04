// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "send",
    number: 7,
    category: ProbeCategory::Network,
    classic_label: "send (sendto)",
    modern_label: "io_uring (IORING_OP_SEND)",
    visibility_risk: "Data leaving a socket without a send syscall",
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

/// An established loopback connection: the sending descriptor and the receiving end.
#[cfg(target_os = "linux")]
fn connected(
    exec: &mut ProbeExecution,
    fd_number: libc::c_int,
) -> Result<(std::os::fd::OwnedFd, std::net::TcpStream), String> {
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    exec.pid = Some(std::process::id());
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    exec.target_hint = Some(addr.to_string());
    let sender = TcpStream::connect_timeout(&addr, super::ACCEPT_TIMEOUT)
        .map_err(|e| format!("connect failed: {e}"))?;
    let (receiver, _) = listener
        .accept()
        .map_err(|e| format!("accept failed: {e}"))?;
    receiver
        .set_read_timeout(Some(super::ACCEPT_TIMEOUT))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    let sender = super::sys::move_fd(sender.into(), fd_number);
    exec.syscall_arg = Some(i64::from(sender.as_raw_fd()));
    Ok((sender, receiver))
}

#[cfg(target_os = "linux")]
fn expect_payload(mut receiver: std::net::TcpStream, payload: &[u8]) -> Result<(), String> {
    use std::io::Read;
    let mut got = vec![0u8; payload.len()];
    receiver
        .read_exact(&mut got)
        .map_err(|e| format!("loopback receive failed: {e}"))?;
    if got == payload {
        Ok(())
    } else {
        Err("loopback payload mismatch".to_string())
    }
}

#[cfg(target_os = "linux")]
fn classic(exec: &mut ProbeExecution) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let (sender, receiver) = connected(exec, super::sys::FD_SEND_CLASSIC)?;
    let payload = exec.canary.clone().into_bytes();
    // SAFETY: `sender` is a connected socket and `payload` is valid for its length.
    let sent = unsafe {
        libc::send(
            sender.as_raw_fd(),
            payload.as_ptr().cast(),
            payload.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    super::sys::check(sent as i64, "send")?;
    expect_payload(receiver, &payload)
}

#[cfg(target_os = "linux")]
fn modern(exec: &mut ProbeExecution) -> Result<(), String> {
    use io_uring::{IoUring, opcode, types};
    use std::os::fd::AsRawFd;

    let mut ring = IoUring::new(4).map_err(|e| format!("io_uring_setup failed: {e}"))?;
    let (sender, receiver) = connected(exec, super::sys::FD_SEND_MODERN)?;
    let payload = exec.canary.clone().into_bytes();
    let entry = opcode::Send::new(
        types::Fd(sender.as_raw_fd()),
        payload.as_ptr(),
        payload.len() as u32,
    )
    .flags(libc::MSG_NOSIGNAL)
    .build()
    .user_data(1);
    // SAFETY: `payload` and `sender` outlive the submission, which is awaited below.
    unsafe { ring.submission().push(&entry) }.map_err(|e| format!("SQ push failed: {e}"))?;
    ring.submit_and_wait(1)
        .map_err(|e| format!("io_uring submit failed: {e}"))?;
    match ring.completion().next().map(|c| c.result()) {
        Some(n) if n == payload.len() as i32 => expect_payload(receiver, &payload),
        Some(n) if n < 0 => Err(format!(
            "IORING_OP_SEND failed: {}",
            std::io::Error::from_raw_os_error(-n)
        )),
        other => Err(format!("IORING_OP_SEND incomplete: {other:?}")),
    }
}

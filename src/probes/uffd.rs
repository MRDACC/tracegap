// TraceGap — Differential blind-spot profiler for Linux eBPF telemetry.
// Copyright (C) 2026 David Cordeiro
// SPDX-License-Identifier: GPL-3.0-only

use super::{ProbeCategory, ProbeSpec};
#[cfg(target_os = "linux")]
use super::{ProbeExecution, ProbeRole};

pub const SPEC: ProbeSpec = ProbeSpec {
    id: "uffd",
    number: 11,
    category: ProbeCategory::Memory,
    classic_label: "mprotect(PROT_NONE)",
    modern_label: "userfaultfd registration",
    visibility_risk: "Page-fault interception set up outside memory-protection hooks",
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

/// Length of both regions: an unusual page count so `mprotect` hooks can single out this probe.
#[cfg(target_os = "linux")]
const REGION: usize = 11 * 4096;

#[cfg(target_os = "linux")]
const UFFD_USER_MODE_ONLY: libc::c_int = 1;
#[cfg(target_os = "linux")]
const UFFD_API: u64 = 0xAA;
#[cfg(target_os = "linux")]
const UFFDIO_API: u64 = 0xC018_AA3F;
#[cfg(target_os = "linux")]
const UFFDIO_REGISTER: u64 = 0xC020_AA00;
#[cfg(target_os = "linux")]
const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;

#[cfg(target_os = "linux")]
#[repr(C)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct UffdioRegister {
    start: u64,
    len: u64,
    mode: u64,
    ioctls: u64,
}

/// Private anonymous mapping, unmapped on drop.
#[cfg(target_os = "linux")]
struct Region(*mut libc::c_void);

#[cfg(target_os = "linux")]
impl Region {
    fn new() -> Result<Self, String> {
        // SAFETY: anonymous mapping at a kernel-chosen address.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                REGION,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            Err(format!("mmap failed: {}", std::io::Error::last_os_error()))
        } else {
            Ok(Self(addr))
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: the region was mapped with this length and is not referenced after drop.
        unsafe { libc::munmap(self.0, REGION) };
    }
}

#[cfg(target_os = "linux")]
fn classic(exec: &mut ProbeExecution) -> Result<(), String> {
    exec.pid = Some(std::process::id());
    exec.syscall_arg = Some(REGION as i64);
    let region = Region::new()?;
    // SAFETY: the region is mapped, page aligned and never accessed while protected.
    let rc = unsafe { libc::mprotect(region.0, REGION, libc::PROT_NONE) };
    super::sys::check(i64::from(rc), "mprotect")?;
    Ok(())
}

/// Registers a never-touched region with userfaultfd: no fault is ever raised or handled.
#[cfg(target_os = "linux")]
fn modern(exec: &mut ProbeExecution) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    exec.pid = Some(std::process::id());
    let flags = libc::O_CLOEXEC | libc::O_NONBLOCK | UFFD_USER_MODE_ONLY;
    exec.syscall_arg = Some(i64::from(flags));
    let region = Region::new()?;
    // SAFETY: `userfaultfd` only takes flags.
    let raw = unsafe { libc::syscall(libc::SYS_userfaultfd, flags) };
    let uffd = super::sys::owned(raw, "userfaultfd")?;
    let mut api = UffdioApi {
        api: UFFD_API,
        features: 0,
        ioctls: 0,
    };
    // SAFETY: `api` matches `struct uffdio_api`, as encoded in the request number.
    let rc = unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_API as _, &raw mut api) };
    super::sys::check(i64::from(rc), "UFFDIO_API")?;
    let mut register = UffdioRegister {
        start: region.0 as u64,
        len: REGION as u64,
        mode: UFFDIO_REGISTER_MODE_MISSING,
        ioctls: 0,
    };
    // SAFETY: `register` matches `struct uffdio_register` and covers our own mapping.
    let rc = unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_REGISTER as _, &raw mut register) };
    super::sys::check(i64::from(rc), "UFFDIO_REGISTER")?;
    // The descriptor is closed (dropping the registration) before the region is unmapped.
    drop(uffd);
    Ok(())
}

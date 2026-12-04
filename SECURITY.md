# Security & Ethical Use Policy

## Intended Use

**TraceGap** is developed strictly for **authorized security validation, detection engineering, Purple Teaming, and academic research**.

- Every probe in this repository is designed to be **benign** (executing harmless canary binaries, opening temporary test files, or connecting to local loopback targets).
- You must only run TraceGap on Linux hosts, virtual machines, or lab environments that **you own** or where you hold **explicit written authorization**.
- Because TraceGap interacts with privileged eBPF sensors (`CAP_BPF` / `CAP_SYS_ADMIN`) and low-level kernel interfaces (`io_uring`, `memfd_create`, `process_vm_writev`), always run experiments in isolated lab environments or dedicated CI runners rather than production servers.

The author assumes no liability for misuse or for damage caused by running experimental kernel probes or sensor policies on unauthorized or production systems.

## Reporting a Vulnerability

If you discover a security vulnerability in TraceGap itself (for example, unsafe memory handling in FFI/syscall wrappers, command injection in CLI arguments, or path traversal in report export):

1. **Do not open a public GitHub issue** with exploit details.
2. Report it privately using **GitHub Security Advisories** (*Security* tab -> *Report a vulnerability*) on this repository.
3. Include a clear description of the issue, kernel/Rust version, and minimal reproduction steps.

You will receive an acknowledgment as soon as possible, and confirmed fixes will be credited in the release notes unless you prefer to remain anonymous.

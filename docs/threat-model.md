# TraceGap Threat Model & Ethical Boundaries

## Purpose
TraceGap measures **sensor visibility**, not exploitation. It validates whether eBPF / EDR policies observe modern Linux kernel interfaces with the same fidelity as classic syscalls.

## Design Safeguards
- **Zero Malware / Zero Exploits:** `tracegap-canary` performs no network scanning, no privilege escalation, no persistence, and no destructive I/O. It parses CLI arguments and exits `0`.
- **Scoped Targets:**
  - File I/O probes create and immediately remove temporary `.canary` files under `/tmp`.
  - Network probes connect exclusively to an ephemeral `127.0.0.1:0` loopback listener owned by the current process.
  - Memory probes operate only on direct child processes spawned via `fork()` by the same TraceGap invocation.
- **Sanitized Fixtures:** All logs in `testdata/` use synthetic PIDs, `127.0.0.1` addresses, and `/usr/local/bin/tracegap-canary` paths so no personal host metadata enters Git history.

## Out of Scope / Non-Goals
- Bypassing security controls on unauthorized systems.
- Running live eBPF capture in unprivileged containers without `CAP_BPF` / `CAP_SYS_ADMIN`.

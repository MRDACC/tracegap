# TraceGap Threat Model & Ethical Boundaries

## Purpose
TraceGap measures **sensor visibility**, not exploitation. It validates whether eBPF / EDR policies observe modern Linux kernel interfaces with the same fidelity as classic syscalls.

## Design Safeguards
- **Zero Malware / Zero Exploits:** `tracegap-canary` performs no network scanning, no privilege escalation, no persistence, and no destructive I/O. It parses CLI arguments and exits `0`.
- **Scoped Targets:**
  - File I/O probes create and immediately remove temporary `.canary` files under `/tmp`.
  - Network probes connect exclusively to an ephemeral `127.0.0.1:0` loopback listener owned by the current process.
  - Memory probes operate only on direct child processes spawned via `fork()` by the same TraceGap invocation.
- **Captures contain host metadata:** `run --save-capture` drops unrelated processes' events, but the raw events of the run's own process tree still include the hostname (also base64-encoded in exec IDs), working directory and the launching shell's arguments. `scripts/anonymize_capture.py` scrubs these and refuses to write output that still contains any `--forbid` token.
- **Lab sensor API:** the compose lab runs Tetragon with host networking; its gRPC API listens on `localhost:54321` without TLS (Tetragon's default). Stop the lab (`make lab-down`) when not in use on multi-user hosts.
- **Sanitized Fixtures:** The real captures in `testdata/` were passed through `scripts/anonymize_capture.py` (host paths rewritten to `/opt/tracegap` and `/home/user`, hostname to `lab-node`, foreign process arguments blanked, `127.0.0.1`-only network endpoints); the hand-written logs in `testdata/synthetic/` use synthetic PIDs and `/usr/local/bin/tracegap-canary` paths. No personal host metadata enters Git history.

## Out of Scope / Non-Goals
- Bypassing security controls on unauthorized systems.
- Running live eBPF capture in unprivileged containers without `CAP_BPF` / `CAP_SYS_ADMIN`.

# TraceGap Threat Model & Ethical Boundaries

## Purpose
TraceGap measures **sensor visibility**, not exploitation. It validates whether eBPF / EDR policies observe modern Linux kernel interfaces with the same fidelity as classic syscalls.

## Design Safeguards
- **Zero Malware / Zero Exploits:** `tracegap-canary` performs no network scanning, no privilege escalation, no persistence, and no destructive I/O. It parses CLI arguments and exits `0`.
- **Scoped Targets:**
  - File probes (`io`, `openat2`, `splice`) create temporary `.canary` files with `O_EXCL` under the temp directory and remove them.
  - Network probes connect exclusively to an ephemeral `127.0.0.1:0` loopback listener owned by the current process.
  - Memory probes operate only on direct child processes spawned via `fork()` by the same TraceGap invocation, or on TraceGap's own memory.
  - `fdtheft` copies a pipe descriptor from its own idle child; `mmap` maps zero bytes and never executes them; `uffd` registers an untouched region and handles no fault.
- **Captures contain host metadata:** `run --save-capture` drops unrelated processes' events, but the raw events of the run's own process tree still include paths and, for Tetragon, the hostname (also base64-encoded in exec IDs) and the launching shell's arguments. `scripts/anonymize_capture.py` scrubs Tetragon captures and refuses to write output that still contains any `--forbid` token. auditd captures omit `PROCTITLE` records.
- **Sensor logs can hold secrets:** never add `%evt.args` to a Falco `execve` rule; it writes the process environment to the log.
- **Lab sensor access:** the compose lab runs privileged Tetragon with host networking, but its gRPC API is bound to a socket inside the container and the health server is disabled. Stop the lab (`make lab-down`) when not in use.
- **Lab rules replace host rules:** the auditd rule files start with `-D`, which removes the loaded audit rules. Use them on test machines only.
- **Sanitized Fixtures:** Tetragon captures in `testdata/` were passed through the anonymizer; `testdata/vm/` comes from a disposable VM; `testdata/synthetic/` uses synthetic PIDs and paths.

## Out of Scope / Non-Goals
- Bypassing security controls on unauthorized systems.
- Running live eBPF capture in unprivileged containers without `CAP_BPF` / `CAP_SYS_ADMIN`.

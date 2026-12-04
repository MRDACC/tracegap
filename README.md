# TraceGap

**Differential Blind-Spot Profiler for Linux eBPF Telemetry & EDR Sensors**

[![CI](https://github.com/MRDACC/tracegap/actions/workflows/ci.yml/badge.svg)](https://github.com/MRDACC/tracegap/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Language: Rust](https://img.shields.io/badge/Language-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux%205.15%2B-lightgrey.svg)](https://kernel.org/)

TraceGap is a deterministic Linux telemetry validation harness written in **Rust**. It empirically tests whether security sensors (starting with **Cilium Tetragon**) detect modern kernel interfaces or remain blind to them.

Instead of relying on malware samples or static simulations, TraceGap runs **semantically equivalent pairs** of system primitives — a classic monitored syscall against a low-noise modern kernel equivalent — tagged with unique per-run canaries, then correlates real-time sensor telemetry into an auditable visibility matrix (CLI, JSON, and SARIF).

---

## Why TraceGap?

Many Linux detection policies hook classic syscall entry points (e.g., `__x64_sys_execve`, `openat`, `connect`, `ptrace`). Modern kernel interfaces such as `memfd_create` + `execveat`, `io_uring`, `process_vm_writev`, and `clone3` perform equivalent actions while bypassing naive syscall-level hooks. TraceGap proves these blind spots empirically with zero false positives by calibrating every run against a classic control first.

---

## Visual Demo: Naive vs. Hardened Policy

![TraceGap terminal demo comparing naive syscall TracingPolicy blind spots against hardened LSM/kernel-hook detection](./docs/assets/demo.svg)

---

## Architecture Overview

```text
+-----------------------------------------------------------------------+
|                       TraceGap Orchestrator (Rust)                    |
|                                                                       |
|  1. Generate UUID Canary -> 2. Run Classic Control -> 3. Run Variant  |
+-------------------+-----------------------------------+---------------+
                    |                                   |
                    v                                   |
     +-----------------------------+                    | (live tail)
     |   Linux Kernel (5.15+ BTF)  |                    |
     |   Cilium Tetragon (eBPF)    |---> JSONL Stream --+
     +-----------------------------+                    |
                                                        v
                                        +-------------------------------+
                                        |   Differential Correlator     |
                                        |  (INVALID_CONTROL / DETECTED  |
                                        |     / PARTIAL / BLIND_SPOT)   |
                                        +---------------+---------------+
                                                        |
                                                        v
                                        CLI Matrix | JSON | SARIF Report
```

See [docs/architecture.md](./docs/architecture.md) for component details and [docs/adr/0001-differential-control-first.md](./docs/adr/0001-differential-control-first.md) for the control-first design rationale.

---

## Supported Technique Matrix

| # | Category | Classic Control | Modern Variant | Visibility Risk | Support Status |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | Execution | `execve` (disk ELF) | `memfd_create` + `execveat` | High — fileless execution / synthetic `memfd:` path | Supported (`v0.1+`) |
| **2** | File I/O | `openat` + `read`/`write` | `io_uring` (`IORING_OP_OPENAT`/`WRITE`/`READ`) | High — async SQE ring-buffer bypasses syscall hooks | Supported (`v0.2+`) |
| **3** | Network | `socket` + `connect` | `io_uring` (`IORING_OP_CONNECT`) | High — outbound connect outside `__x64_sys_connect` | Supported (`v0.2+`) |
| **4** | Memory | `ptrace` (`PTRACE_POKETEXT`) | `process_vm_writev` | Medium — cross-process writes bypass ptrace hooks | Supported (`v0.2+`) |
| **5** | Process | `fork` + `execve` | `clone3` + namespaces | Medium — process spawn misses legacy `fork`/`clone` filters | Supported (`v0.2+`) |

### Four-State Visibility Classification

- **`DETECTED`** — Both classic control and modern variant captured with equivalent metadata.
- **`PARTIAL`** — Modern variant triggered an event, but critical context (e.g., backing path or arguments) was degraded or synthetic (`memfd:<canary>`).
- **`BLIND_SPOT`** — Classic control was captured, but the modern variant left zero trace in the sensor output.
- **`INVALID_CONTROL`** — Sensor failed to capture even the baseline classic syscall (misconfigured policy or sensor issue; prevents false blind-spot claims).

---

## How to Reproduce Locally

### Target Environment Requirements

- **OS:** Linux (kernel `5.15+` recommended for full `io_uring` and `clone3` support)
- **Kernel BTF:** `/sys/kernel/btf/vmlinux` enabled
- **Container Runtime (for lab):** Docker or Podman
- **Sensor:** Cilium Tetragon (via `deploy/docker-compose.yml` or local privileged binary)
- **Toolchain:** Rust (`stable`, Edition 2024)

### 1. Offline Verification (No Root / Works on Linux, macOS, and CI)

Validate the Tetragon JSONL parser, differential correlator, and SARIF exporter using the anonymized fixtures in `testdata/`:

```bash
# Run full unit & integration test suite
cargo test

# Profile the naive vs. hardened Tetragon captures offline
cargo run -- correlate --input testdata/naive_policy_tetragon.jsonl
cargo run -- correlate --input testdata/hardened_policy_tetragon.jsonl

# Export SARIF v2.1.0 report
cargo run -- correlate --input testdata/naive_policy_tetragon.jsonl --format sarif --output reports/tracegap.sarif
```

### 2. Live Linux Lab (Cilium Tetragon + Probes)

```bash
# Build TraceGap and the benign tracegap-canary binary
cargo build --release

# Start Tetragon with naive policies (requires Linux + BTF + Docker)
make lab-up-naive

# Run all 5 benign canary probe pairs and correlate against Tetragon's JSONL log
sudo ./target/release/tracegap run --events /var/run/cilium/tetragon/tetragon.log

# Switch to hardened policies and re-run to confirm blind spots close
make lab-up-hardened
sudo ./target/release/tracegap run --events /var/run/cilium/tetragon/tetragon.log
```

---

## Known Limitations & Ethical Scope

### Known Limitations

- **eBPF Privilege Dependency:** Live sensor capture requires Linux (`5.15+` with BTF) and privileged capabilities (`CAP_BPF` / `CAP_SYS_ADMIN` or root) to run Cilium Tetragon.
- **Unprivileged / Non-Linux Environments:** On macOS or unprivileged CI runners, live kernel probes and eBPF capture cannot execute; use `cargo test` and `tracegap correlate --input <fixture.jsonl>` to verify correlation, classification, and SARIF generation offline.
- **User Namespace Restrictions:** Pair 5 (`clone3` with `CLONE_NEWUSER`) may be restricted by sysctls (`kernel.unprivileged_userns_clone=0` or AppArmor userns restrictions) on some distros; TraceGap cleanly records the fallback/error rather than crashing.

### Ethical Use & Disclaimer

TraceGap is strictly a **defensive visibility and detection-engineering testing tool**. All probes are benign (executing harmless canary payloads, temporary files, or local loopback connections) and designed solely to verify telemetry coverage on systems you own or have explicit written authorization to test. See [SECURITY.md](./SECURITY.md) for full usage guidelines and vulnerability reporting.

---

## License & Commercial Use

Copyright (C) 2026 David Cordeiro.

This project is licensed under the **GNU General Public License v3.0 (GPLv3)** — see the [LICENSE](./LICENSE) file for details.

- **Open Source Use:** Free to study, test, modify, and share under the terms of GPLv3. Any distributed derivative work must also remain open source under GPLv3.
- **Commercial Licensing:** Organizations wishing to integrate TraceGap into closed-source or proprietary commercial products may contact the author for a separate commercial license.

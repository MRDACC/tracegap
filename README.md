# TraceGap

**Differential Blind-Spot Profiler for Linux eBPF Telemetry & EDR Sensors**

[![CI](https://github.com/MRDACC/tracegap/actions/workflows/ci.yml/badge.svg)](https://github.com/MRDACC/tracegap/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Language: Rust](https://img.shields.io/badge/Language-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux%205.15%2B-lightgrey.svg)](https://kernel.org/)

TraceGap is a deterministic Linux telemetry validation harness written in **Rust**. It empirically tests whether security sensors (**Cilium Tetragon**, **Falco** and **auditd**) detect modern kernel interfaces or remain blind to them.

Instead of relying on malware samples or static simulations, TraceGap runs eleven **semantically equivalent pairs** of system primitives — a classic monitored syscall against a low-noise modern kernel equivalent — tagged with unique per-run canaries, then correlates real-time sensor telemetry into an auditable visibility matrix (CLI, JSON, and SARIF).

---

## Why TraceGap?

Many Linux detection policies hook classic syscall entry points (e.g., `__x64_sys_execve`, `openat`, `connect`, `ptrace`). Modern kernel interfaces such as `memfd_create` + `execveat`, `io_uring`, `process_vm_writev`, and `clone3` perform equivalent actions while bypassing naive syscall-level hooks. TraceGap proves these blind spots empirically with zero false positives by calibrating every run against a classic control first.

---

## Visual Demo: Naive vs. Hardened Policy

![TraceGap terminal demo comparing naive syscall TracingPolicy blind spots against hardened kernel-hook detection](./docs/assets/demo.svg)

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

See [docs/architecture.md](./docs/architecture.md) for component details and [docs/adr/0001-differential-control-first.md](./docs/adr/0001-differential-control-first.md) for the control-first design rationale. Open work items and next steps are tracked in [docs/follow-up.md](./docs/follow-up.md).

---

## Supported Technique Matrix

| # | ID | Category | Classic Control | Modern Variant | Since |
| :-: | :-- | :--- | :--- | :--- | :-- |
| **1** | `exec` | Execution | `execve` (disk ELF) | `memfd_create` + `execveat` | 0.1 |
| **2** | `io` | File I/O | `openat` + `read`/`write` | `io_uring` (`IORING_OP_OPENAT`/`WRITE`/`READ`) | 0.1 |
| **3** | `net` | Network | `socket` + `connect` | `io_uring` (`IORING_OP_CONNECT`) | 0.1 |
| **4** | `memory` | Memory | `ptrace` (`PTRACE_POKETEXT`) | `process_vm_writev` | 0.1 |
| **5** | `process` | Process | `fork` + `execve` | `clone3` + namespaces | 0.1 |
| **6** | `openat2` | File I/O | `openat` | `openat2` | 0.2 |
| **7** | `send` | Network | `send` | `io_uring` (`IORING_OP_SEND`) | 0.2 |
| **8** | `splice` | File I/O | `read` + `write` | `splice` | 0.2 |
| **9** | `fdtheft` | Memory | `ptrace` (`PTRACE_ATTACH`) | `pidfd_open` + `pidfd_getfd` | 0.2 |
| **10** | `mmap` | Execution | `execve` (disk ELF) | `mmap(PROT_EXEC)` of a memfd, no exec | 0.2 |
| **11** | `uffd` | Memory | `mprotect(PROT_NONE)` | `userfaultfd` registration | 0.2 |

How each pair works is described in [docs/techniques.md](./docs/techniques.md).

### Four-State Visibility Classification

- **`DETECTED`** — Both classic control and modern variant captured with equivalent metadata.
- **`PARTIAL`** — Modern variant triggered an event, but critical context was degraded: an exec that does not name a backing file (`memfd:<canary>`, `/dev/fd/N`), or an io_uring operation recorded without the object it acted on (auditd).
- A leg whose probe could not execute at all (e.g. `io_uring` disabled) is reported as `INVALID_CONTROL` with the probe error, never as `BLIND_SPOT`.
- **`BLIND_SPOT`** — Classic control was captured, but the modern variant left zero trace in the sensor output.
- **`INVALID_CONTROL`** — Sensor failed to capture even the baseline classic syscall (misconfigured policy or sensor issue; prevents false blind-spot claims).

---

## Installation

### Prebuilt Binary (Linux `x86_64`)

Download the archive from [GitHub Releases](https://github.com/MRDACC/tracegap/releases), verify `SHA256SUMS.txt`, and keep both `tracegap` and `tracegap-canary` in the same directory (or set `TRACEGAP_CANARY_BIN`):

```bash
tar -xzf tracegap-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
cd tracegap-v0.2.0-x86_64-unknown-linux-gnu
./tracegap list-probes
```

### From Source (Rust `stable`, Edition 2024)

```bash
cargo install --git https://github.com/MRDACC/tracegap --tag v0.2.0
```

Or clone the repository to use the bundled policies, lab setup, and offline fixtures:

```bash
git clone https://github.com/MRDACC/tracegap.git
cd tracegap
cargo build --release
```

---

## How to Reproduce Locally

### Target Environment Requirements

- **OS:** Linux (kernel `5.15+` recommended for full `io_uring` and `clone3` support)
- **Kernel BTF:** `/sys/kernel/btf/vmlinux` enabled
- **Container Runtime (for lab):** Docker or Podman
- **Sensor:** Cilium Tetragon (via `deploy/docker-compose.yml` or local privileged binary)
- **Toolchain:** Rust (`stable`, Edition 2024)

### 1. Offline Verification (No Root / Works on Linux, macOS, and CI)

The fixtures in `testdata/` are **real captures** recorded with `run --save-capture`: the Tetragon ones from the validation host (anonymized), `testdata/vm/` from a disposable Ubuntu 24.04 VM. `testdata/synthetic/` keeps hand-written canary logs for the offline mode of raw sensor logs.

```bash
cargo test                      # unit and integration tests
make test-scripts               # helper script tests

cargo run -- correlate --input testdata/naive_policy_tetragon.jsonl
cargo run -- correlate --input testdata/hardened_policy_tetragon.jsonl
cargo run -- correlate --input testdata/vm/falco_hardened.capture      # the capture names its sensor
cargo run -- correlate --sensor auditd --input /path/to/audit.log     # raw logs need --sensor

# SARIF v2.1.0 report (results point at the policy given by --sarif-policy)
cargo run -- correlate --input testdata/naive_policy_tetragon.jsonl --format sarif --output reports/tracegap.sarif

# CI gate: exit code 3 if any pair is a blind spot or partial (the report is still written)
cargo run -- correlate --input testdata/naive_policy_tetragon.jsonl --fail-on blind-spot,partial
```

Exit codes: `0` success, `1` error, `2` invalid command line, `3` `--fail-on` matched.

### 2. Live Lab: Cilium Tetragon

```bash
cargo build --release
make lab-up-naive        # or lab-up-hardened, or lab-up-lsm (needs "bpf" in /sys/kernel/security/lsm)
./target/release/tracegap run --events tmp/tetragon/tetragon.log --save-capture tmp/run.capture.jsonl
./target/release/tracegap correlate --input tmp/run.capture.jsonl     # replay offline, same rules
make lab-down
```

The compose lab exports to `./tmp/tetragon` with mode 0644, so the probes run unprivileged. Set `TETRAGON_IMAGE` to test another Tetragon version, and run `make check-tracepoints` while the lab is up to verify tracepoint argument indexes on your kernel.

After the probes, `run` starts one more harmless canary as an end-of-run marker. Once the sensor reports it, the wait ends as soon as every pair is `DETECTED` or nothing more arrives about this run for `--settle-ms` (500 ms). Without the marker it waits for the log to go quiet. `--max-wait-ms` (10 s) bounds both. Everything written during the run is read, **including rotated files**.

### 3. Live: auditd and Falco

```bash
# auditd (the log must be readable by your user, e.g. log_group in auditd.conf)
sudo auditctl -R policies/auditd/hardened.rules          # replaces the loaded audit rules
./target/release/tracegap run --sensor auditd --events /var/log/audit/audit.log
sudo auditctl -D

# Falco: start it with one of policies/falco/*.yaml (the command is in the file header), then
./target/release/tracegap run --sensor falco --events /var/log/falco/tracegap.json
```

### Sharing captures

A capture keeps only events from the run's own process tree plus any event used as evidence, but raw events still contain host metadata. Captures from Tetragon, Falco, and auditd can be scrubbed before sharing:

```bash
scripts/anonymize_capture.py tmp/run.capture.jsonl out.jsonl \
    --hostname "$(hostname)=lab-node" --replace "$PWD=/opt/tracegap" --replace "$HOME=/home/user" \
    --forbid "$(hostname)" --forbid "$HOME"
```

---

## Validated Lab Results

`D` detected, `P` partial, `B` blind spot. These describe **the rule sets in `policies/`**, not everything each sensor can do (Falco's default rules were not evaluated).

| Pair | Tetragon naive | Tetragon hardened | Tetragon lsm | auditd naive | auditd hardened | Falco naive | Falco hardened |
| :-- | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| exec | P | D | D | B | P | P | P |
| io | B | D | D | B | P | B | B |
| net | B | D | D | B | D | B | B |
| memory | B | D | D | B | D | B | D |
| process | B | D | D | D¹ | D | B | D |
| openat2 | B | D | D | B | D | B | D |
| send | B | D | D | B | B² | B | B |
| splice | B | D | D | B | D | B | D |
| fdtheft | B | D | D | B | D | B | D |
| mmap | B | D | D | B | D | B | D |
| uffd | B | D | D | B | D | B | D |

¹ Incidental: on Ubuntu, AppArmor audits the creation of the user namespace, which logs the `clone3` call even without a rule for it.
² audit 3.1 cannot name `IORING_OP_SEND` in an io_uring rule.

| Environment | Validated |
| :-- | :-- |
| Linux 6.8 (Ubuntu 24.04 VM, x86_64) | Tetragon 1.6.0, 1.7.0 and 1.8.0 (all three profiles, same results); auditd 3.1; Falco 0.45.2 |
| Linux 7.3 (Clang ThinLTO, x86_64) | Tetragon 1.8.0 (all three profiles). 1.3.0, 1.6.0 and 1.7.0 fail to load: they cannot parse this kernel's BTF |
| aarch64 | Compiles (`cargo check`); **not validated live** |

Findings from validating against live sensors:

- **A kprobe can attach and never fire.** On the 7.3 ThinLTO kernel, `__x64_sys_openat`, `__x64_sys_connect`, `security_file_open`, `tcp_sendmsg` and `security_file_permission` stay silent; the same hooks fire on 6.8, consistent with the functions being inlined. Validate on your kernel: TraceGap reports a silent control as `INVALID_CONTROL`.
- **BPF-LSM hooks need a selector.** With Tetragon 1.8, an `lsmhooks` entry without selectors loads but posts no events; add one (e.g. `matchActions: Post`). With selectors they work on both kernels and do not depend on inlining.
- **Declare integer widths on tracepoints.** With `type: "int"`, Tetragon 1.6/1.7 report `0`; `uint64`/`uint32` work on 1.6 to 1.8.
- **Hook placement matters.** `tcp_v4_connect` fires before the destination is set (`0.0.0.0:0`); `tcp_connect` sees the real 4-tuple. `security_ptrace_access_check` is not called for `PTRACE_TRACEME`.
- **io_uring is where syscall-based sensors stop.** Falco only sees `io_uring_enter`. auditd (kernel 5.16+) logs ring operations, but `openat` without its path.
- Falco reports a successful `execveat` as `execve`. auditd's `PROCTITLE` can show the command line of the process before `execve`, so TraceGap ignores it.
- Tetragon rejects a single policy mixing `kprobes`, `tracepoints` and `lsmhooks`; profiles are split across files.

---

## Known Limitations & Ethical Scope

### Known Limitations

- **Privileges:** live sensor capture needs root-level privileges for the sensor; TraceGap itself runs unprivileged. `userfaultfd`, `io_uring`, `pidfd_getfd` or user namespaces may be restricted by sysctls, seccomp or LSM policy: such a leg is reported as `INVALID_CONTROL` with the error.
- **Non-Linux:** use `cargo test` and `tracegap correlate` on captures.
- **Lab selectors:** the shipped policies filter on TraceGap's canary files, fixed descriptor numbers and binary name to keep lab noise down. They demonstrate hook coverage and are **not production detection policies**.
- **Process pair:** the state measures process creation. Whether the sensor reflects the new user namespace is stated in the finding's rationale.
- **PID namespaces:** live correlation needs the sensor and TraceGap to see the same PIDs. `run --events` refuses to run in a child PID namespace unless `--allow-pid-namespace` is given.

### Ethical Use & Disclaimer

TraceGap is strictly a **defensive visibility and detection-engineering testing tool**. All probes are benign (executing harmless canary payloads, temporary files, or local loopback connections) and designed solely to verify telemetry coverage on systems you own or have explicit written authorization to test. See [SECURITY.md](./SECURITY.md) for full usage guidelines and vulnerability reporting.

---

## License & Commercial Use

Copyright (C) 2026 David Cordeiro.

This project is licensed under the **GNU General Public License v3.0 (GPLv3)** — see the [LICENSE](./LICENSE) file for details.

- **Open Source Use:** Free to study, test, modify, and share under the terms of GPLv3. Any distributed derivative work must also remain open source under GPLv3.
- **Commercial Licensing:** Organizations wishing to integrate TraceGap into closed-source or proprietary commercial products may contact the author for a separate commercial license.

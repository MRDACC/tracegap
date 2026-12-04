# TraceGap Architecture

TraceGap separates probe execution, telemetry ingestion, differential correlation, and reporting into four decoupled components:

1. **Orchestrator & Benign Probes (`src/main.rs`, `src/probes/`, `src/bin/canary.rs`)**
   - Generates a unique UUID-based canary token (`tg-<pair>-<role>-<run_id>`) per execution leg.
   - Executes each pair sequentially: classic baseline control first, followed by the modern kernel equivalent.
   - Confines all `unsafe` raw syscall / FFI boundaries to `src/probes/*.rs`, checking return codes and `errno`.
   - Never blocks indefinitely on a failed leg: loopback probes accept with a timeout (no helper threads, so the orchestrator stays single-threaded across `fork()`), and the ptrace child exits instead of stopping when `PTRACE_TRACEME` is denied.
   - In live mode (`src/live.rs`) only lines written during the run are read: the open handle survives rotation and files rotated away during the run are read too; partially written lines are left for later. A final sentinel canary tells when the sensor has caught up (see the README for the wait rules).
   - `run --save-capture` writes a self-describing capture (`src/capture.rs`): a header line with the probe executions followed by the raw sensor lines of the run's process tree and every evidence event. `correlate` detects the header and replays the live rules, so captures from a real sensor serve as exact regression fixtures.

2. **Sensor Adapters (`src/sensors/`)**
   - Defines the `TelemetrySensor` trait and normalized `TelemetryEvent` struct.
   - `TetragonSensor` (`src/sensors/tetragon.rs`) parses Cilium Tetragon JSONL events (`process_exec`, `process_kprobe`, `process_tracepoint`, `process_lsm`, `process_exit`), extracting PIDs, hook names, file/binprm/socket args, numeric args (`int_arg`, `uint_arg`, `long_arg`, `size_arg`) including kprobe return values, synthetic `memfd:` / `/dev/fd/N` indicators, and embedded canary tokens.
   - `FalcoSensor` (`falco.rs`) reads `output_fields` of Falco's JSON output; `AuditdSensor` (`auditd.rs`) groups the multi-line audit records of one event and turns each syscall or io_uring operation into an event.
   - Tetragon lines are decoded with lenient field-level visitors (unknown fields are skipped without allocating; a field of an unexpected type counts as absent) and large files are streamed in 16 MiB blocks parsed in parallel. A unit test checks this parser against a reference `serde_json::Value` implementation on randomized events.

3. **Differential Correlator (`src/correlator.rs`)**
   - Enforces **control-first verification**: if the classic control has zero matching events, the pair is classified `INVALID_CONTROL` rather than misreporting coverage.
   - Otherwise classifies the modern variant into `DETECTED`, `PARTIAL` (degraded/synthetic metadata without deep hook coverage), or `BLIND_SPOT`.
   - A leg whose probe failed to execute (e.g. io_uring disabled) and produced no events is `INVALID_CONTROL`, never `BLIND_SPOT`, with the probe's error in the rationale.
   - Pair-specific evidence filter: except for `io` and `memory`, only the hook family a pair measures counts, so a canary child loading libraries, or a socket being connected before data is sent, is never mistaken for coverage.
   - Legs running inside the orchestrator are matched by path or endpoint, by the recorded distinctive syscall argument (fixed descriptor, length, flags), or, for io_uring operation records, by being the only leg that submits that operation.
   - Offline correlation of raw logs finds `tg-<pair>-<role>-` tokens in a single pass over the events.
   - Live matching order per leg: exact canary token → path/endpoint hint (for legs with a dedicated child process the event PID must also match, so legs that exec the same `tracegap-canary` binary do not cross-match) → PID fallback, where the event is either emitted by the leg's child or carries the child's PID as a numeric hook argument (e.g. `process_vm_writev(pid, …)` issued by the orchestrator).

4. **Reporters (`src/reports/`)**
   - **Terminal (`terminal.rs`):** Human-readable visibility matrix; ANSI colors only on an interactive terminal (disabled for `--output`, pipes, and when `NO_COLOR` is set).
   - **JSON (`json.rs`):** Machine-readable structured `CorrelationReport`.
   - **SARIF (`sarif.rs`):** SARIF v2.1.0 output mapping `BLIND_SPOT` (`error`), `PARTIAL` (`warning`), and `INVALID_CONTROL` (`note`) for GitHub Code Scanning integration; results are located at `--sarif-policy` (default `policies/naive/syscall-naive-policy.yaml`).
   - `--fail-on <states>` turns any report into a CI gate (exit code `3`).

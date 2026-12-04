# TraceGap Architecture

TraceGap separates probe execution, telemetry ingestion, differential correlation, and reporting into four decoupled components:

1. **Orchestrator & Benign Probes (`src/main.rs`, `src/probes/`, `src/bin/canary.rs`)**
   - Generates a unique UUID-based canary token (`tg-<pair>-<role>-<run_id>`) per execution leg.
   - Executes each pair sequentially: classic baseline control first, followed by the modern kernel equivalent.
   - Confines all `unsafe` raw syscall / FFI boundaries to `src/probes/*.rs`, checking return codes and `errno`.

2. **Sensor Adapters (`src/sensors/`)**
   - Defines the `TelemetrySensor` trait and normalized `TelemetryEvent` struct.
   - `TetragonSensor` (`src/sensors/tetragon.rs`) parses Cilium Tetragon JSONL events (`process_exec`, `process_kprobe`, `process_tracepoint`, `process_lsm`, `process_exit`), extracting PIDs, hook names, file/socket args, synthetic `memfd:` indicators, and embedded canary tokens.

3. **Differential Correlator (`src/correlator.rs`)**
   - Enforces **control-first verification**: if the classic control has zero matching events, the pair is classified `INVALID_CONTROL` rather than misreporting coverage.
   - Otherwise classifies the modern variant into `DETECTED`, `PARTIAL` (degraded/synthetic metadata without deep hook coverage), or `BLIND_SPOT`.

4. **Reporters (`src/reports/`)**
   - **Terminal (`terminal.rs`):** Human-readable ANSI visibility matrix.
   - **JSON (`json.rs`):** Machine-readable structured `CorrelationReport`.
   - **SARIF (`sarif.rs`):** SARIF v2.1.0 output mapping `BLIND_SPOT` (`error`), `PARTIAL` (`warning`), and `INVALID_CONTROL` (`note`) for GitHub Code Scanning integration.

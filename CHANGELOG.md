# Changelog

## 0.2.0 — 2026-12-04

### Added
- Six probe pairs: `openat2`, `send` (io_uring), `splice`, `fdtheft` (`pidfd_getfd`), `mmap`
  (executable memfd mapping) and `uffd` (userfaultfd), for eleven in total.
- Falco and auditd readers (`--sensor falco|auditd`) with naive and hardened rule sets, validated
  on a live Ubuntu 24.04 VM.
- Tetragon `lsm` policy profile built on BPF-LSM hooks.
- `--fail-on` CI gate (exit code 3), `run --save-capture` with offline replay, `--sarif-policy`.
- End-of-run sentinel: the live wait ends as soon as the sensor has caught up, also on busy logs.
- The `process` finding states whether the sensor reflects the new user namespace.
- `scripts/`: lab control, tracepoint index checker, capture anonymizer, parser benchmark.

### Changed
- Tetragon parser rewritten (lenient, streamed, parallel); offline correlation is a single pass.
- Naive and hardened Tetragon policies rebuilt from live validation (Tetragon 1.6, 1.7, 1.8).
- The lab no longer exposes Tetragon's gRPC or health ports on the host network.
- `run --events` refuses to correlate from a child PID namespace (`--allow-pid-namespace`).

### Fixed
- Probes that could hang or leak, and probe failures reported as blind spots.
- Events attributed to the wrong pair or leg; 64-bit hook arguments (JSON strings) ignored.
- Live reading of partially written lines and rotated logs.

## 0.1.0

Initial release: five differential probe pairs correlated against Cilium Tetragon.

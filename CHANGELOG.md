# Changelog

## 0.2.0 — 2026-12-19

### Added
- Six probe pairs: `openat2`, `send` (io_uring), `splice`, `fdtheft` (`pidfd_getfd`), `mmap`
  (executable memfd mapping) and `uffd` (userfaultfd), for eleven in total.
- Falco and auditd readers (`--sensor falco|auditd`) with naive and hardened rule sets, validated
  on a live Ubuntu 24.04 VM.
- Tetragon `lsm` policy profile built on BPF-LSM hooks.
- `--fail-on` CI gate (exit code 3), `run --save-capture` (format v2, backwards-compatible with v1)
  with offline replay, and sensor-aware `--sarif-policy` defaults.
- End-of-run sentinel: the live wait ends as soon as the sensor has caught up, also on busy logs.
- The `process` finding states whether the sensor reflects the new user namespace.
- `scripts/`: lab control, tracepoint index checker, capture anonymizer (Tetragon, Falco, and
  auditd), and parser benchmark.
- Automated Linux `x86_64` GitHub Release packaging workflow (`.github/workflows/release.yml`).

### Changed
- Tetragon parser rewritten (lenient, streamed, parallel); offline correlation is a single pass.
- Naive and hardened Tetragon policies rebuilt from live validation (Tetragon 1.6, 1.7, 1.8).
- The lab no longer exposes Tetragon's gRPC or health ports on the host network.
- `run --events` refuses to correlate from a child PID namespace (`--allow-pid-namespace`).

### Fixed
- Probes that could hang or leak, and probe failures reported as blind spots.
- Events attributed to the wrong pair or leg; 64-bit hook arguments (JSON strings) ignored.
- Live reading of partially written lines, rotated logs (including back-to-back rotations), and
  multi-line `auditd` events split across polls.
- `scripts/check_tracepoints.py` state bleed into `kprobes:`/`lsmhooks:` sections and
  `scripts/anonymize_capture.py` handling of non-object JSON lines.

## 0.1.0

Initial release: five differential probe pairs correlated against Cilium Tetragon.

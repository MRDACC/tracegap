# Contributing to TraceGap

Contributions, bug reports, new kernel probe pairs, and Cilium Tetragon `TracingPolicy` improvements are welcome.

## Guidelines

1. **Keep Probes Benign & Deterministic:** Every new probe pair must be safe to run in an open-source lab, carry a unique per-run canary, and include both a classic control and a modern variant.
2. **Isolate `unsafe` Rust Carefully:** Keep `unsafe` blocks minimal, well-commented, and confined to the `src/probes/` module. Always check return values and `errno` on raw syscalls.
3. **Include Offline Fixtures:** Changes to the Tetragon parser or correlator must include anonymized JSONL fixtures in `testdata/` so `cargo test` passes in CI without root or `CAP_BPF`.
4. **Formatting & Linting:** Run `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test` before opening a Pull Request.

## License Agreement

By submitting a Pull Request to this repository, you agree that your contributions will be licensed under the project's **GNU General Public License v3.0 (GPLv3)**.

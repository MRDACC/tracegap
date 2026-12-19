# Roadmap & Open Work Items

Last updated: 2026-12-19 (`v0.2.0`). See [CHANGELOG.md](../CHANGELOG.md) for what shipped in `0.2.0` and the *Validated Lab Results* section of [README.md](../README.md) for live sensor matrices.

---

## Validation Coverage Gaps

- [ ] **arm64 (`aarch64`):** code compiles (`cargo check`), but policies and rules have not yet been validated live on an `arm64` host.
- [ ] **Additional Linux distributions / kernels:** validate on older LTS kernels (e.g. Debian 12 / Linux 6.1).
- [ ] **Falco and auditd on Linux 7.3:** currently validated live on Ubuntu 24.04 (Linux 6.8).

---

## Planned & Proposed Improvements

- [ ] **Additional probe pairs:** `IORING_OP_RECV` (network read bypass) and `vmsplice` (zero-copy pipe write).
- [ ] **Default sensor rule evaluation:** benchmark Falco's upstream default ruleset and standard community `auditd` rulesets (e.g. Neo23x0) alongside the minimal lab policies.
- [ ] **PID namespace mapping:** translate child-namespace PIDs to host PIDs instead of refusing correlation when running in a non-host PID namespace.
- [ ] **Production-oriented Tetragon policy examples:** templates without lab-specific binary/canary selectors.
- [ ] **Multi-sensor terminal demo:** extend `docs/assets/demo.svg` beyond Tetragon to showcase Falco and auditd comparisons.
- [ ] **Upstream Tetragon reports:** prepare minimal reproducers for (a) `lsmhooks` without selectors loading silently in Tetragon 1.8 and (b) tracepoint `type: "int"` arguments reporting `0` on Tetragon 1.6/1.7.

## Summary
Briefly describe the change and motivation.

## Type of Change
- [ ] Bug fix
- [ ] New probe pair
- [ ] Sensor parser / correlator improvement
- [ ] TracingPolicy / lab environment update
- [ ] Documentation

## Verification Checklist
- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy -- -D warnings` passes
- [ ] `cargo test` passes (including offline JSONL fixture tests)
- [ ] Any new `unsafe` block is minimal and documented with safety invariants
- [ ] Tested on Linux kernel `5.15+` with Cilium Tetragon (if applicable)

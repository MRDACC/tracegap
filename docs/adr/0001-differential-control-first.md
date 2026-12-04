# ADR 0001: Control-First Differential Correlation

## Status
Accepted

## Context
Evaluating a security sensor solely by running a modern kernel primitive (e.g., `io_uring`) creates ambiguity when zero events appear: did the sensor miss the modern primitive, or is the sensor misconfigured / not running / filtering out the test binary altogether?

## Decision
Every TraceGap probe executes a **classic control leg** before the **modern variant leg**, each tagged with a unique canary. The correlator classifies a pair in strict order:
1. If classic control events == 0 -> `INVALID_CONTROL` (refuse to claim a blind spot).
2. Else if modern variant events == 0 -> `BLIND_SPOT`.
3. Else if modern variant produced only synthetic/degraded metadata (e.g., `memfd:` without kprobe/LSM hook) -> `PARTIAL`.
4. Else -> `DETECTED`.

## Consequences
- Eliminates false blind-spot reports caused by broken sensor deployments.
- Makes CI regression gates (`SARIF` output) trustworthy when comparing naive vs. hardened `TracingPolicy` files.

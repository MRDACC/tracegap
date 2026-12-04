---
name: New probe pair proposal
about: Propose a new classic vs. modern Linux kernel telemetry test pair
title: "[PROBE] "
labels: ["enhancement"]
---

## Category
(e.g., Execution, File I/O, Network, Memory, IPC, Process Creation)

## Classic Control Syscall
Which baseline syscall should the sensor definitely detect?

## Modern Kernel Variant
Which kernel interface or syscall bypasses naive hooks?

## Expected Sensor Behavior
- **Naive syscall TracingPolicy:** (e.g., `BLIND_SPOT`)
- **Hardened LSM / low-level TracingPolicy:** (e.g., `DETECTED`)

## Kernel Version / Privilege Requirements
List minimum Linux kernel version or capabilities required.

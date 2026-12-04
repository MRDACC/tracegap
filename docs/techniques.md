# Kernel Technique Pairs

## 1. Execution (`exec`)
- **Classic Control:** `execve` against on-disk `tracegap-canary` ELF.
- **Modern Variant:** `memfd_create` + ELF write + `execveat(memfd, "", argv, envp, AT_EMPTY_PATH)`.
- **Blind-Spot Mechanism:** Policies hooking `__x64_sys_execve` miss `execveat`. Tetragon's baseline `process_exec` may record `/memfd:... (deleted)` without backing file path (`PARTIAL`), whereas hooking `security_bprm_check` captures both paths uniformly (`DETECTED`).

## 2. File I/O (`io`)
- **Classic Control:** `openat` + `write` + `read` on a temporary canary file.
- **Modern Variant:** `io_uring` (`IORING_OP_OPENAT`, `IORING_OP_WRITE`, `IORING_OP_READ`).
- **Blind-Spot Mechanism:** `io_uring` submits SQEs through shared ring buffers (`io_uring_enter`), bypassing `__x64_sys_openat`. Hooking `security_file_open` (or `do_filp_open`) closes the gap.

## 3. Network (`net`)
- **Classic Control:** `socket` + `connect` to an ephemeral `127.0.0.1` listener.
- **Modern Variant:** `io_uring` (`IORING_OP_CONNECT`) to an ephemeral `127.0.0.1` listener.
- **Blind-Spot Mechanism:** `__x64_sys_connect` is never entered for async SQE connects. Hooking `tcp_v4_connect` or `security_socket_connect` restores visibility.

## 4. Memory (`memory`)
- **Classic Control:** `ptrace(PTRACE_TRACEME)` + `PTRACE_POKETEXT` on a direct child process.
- **Modern Variant:** `process_vm_writev` targeting a direct child process buffer.
- **Blind-Spot Mechanism:** Policies monitoring only `__x64_sys_ptrace` miss cross-process writes via `process_vm_writev`. Hooking `security_ptrace_access_check` or `__x64_sys_process_vm_writev` detects both.

## 5. Process (`process`)
- **Classic Control:** `fork` + `execve` of `tracegap-canary`.
- **Modern Variant:** `clone3` (attempting `CLONE_NEWUSER`, falling back cleanly if restricted by sysctl/LSM) + `execve`.
- **Blind-Spot Mechanism:** Policies hooked exclusively to `__x64_sys_clone` or `__x64_sys_fork` miss `clone3`. Subscribing to the `sched:sched_process_fork` tracepoint captures all process creation paths.

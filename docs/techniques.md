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

## 6. File open (`openat2`)
- **Classic Control:** `openat` creating a canary file.
- **Modern Variant:** `openat2` with `struct open_how`.
- **Blind-Spot Mechanism:** entry hooks on `openat` never see `openat2`. `fd_install` or the `file_open` LSM hook cover both.

## 7. Data transfer (`send`)
- **Classic Control:** `send` over an established loopback TCP connection.
- **Modern Variant:** `IORING_OP_SEND` on the same kind of connection.
- **Blind-Spot Mechanism:** no send syscall is issued. `tcp_sendmsg_locked` or the `socket_sendmsg` LSM hook cover both.

## 8. Zero-copy write (`splice`)
- **Classic Control:** `read` + `write` into a canary file.
- **Modern Variant:** `splice` from a memfd through a pipe into the file.
- **Blind-Spot Mechanism:** file contents arrive without any `write`. `iter_file_splice_write` or the `file_permission` LSM hook see it.

## 9. Descriptor theft (`fdtheft`)
- **Classic Control:** `PTRACE_ATTACH` + `PTRACE_DETACH` on an idle direct child.
- **Modern Variant:** `pidfd_open` + `pidfd_getfd`, duplicating a descriptor of that kind of child.
- **Blind-Spot Mechanism:** policies on `ptrace` miss that another process's descriptors can be copied without it.

## 10. Executable mapping (`mmap`)
- **Classic Control:** `fork` + `execve` of `tracegap-canary`.
- **Modern Variant:** `mmap(PROT_READ|PROT_EXEC)` of a memfd holding zero bytes; nothing is executed.
- **Blind-Spot Mechanism:** reflective loading creates executable memory without an exec event. `security_mmap_file` / `mmap_file` see it.

## 11. Fault interception (`uffd`)
- **Classic Control:** `mprotect(PROT_NONE)` on a private anonymous region.
- **Modern Variant:** `userfaultfd` registration of such a region; no fault is raised or handled.
- **Blind-Spot Mechanism:** memory-protection monitoring does not include userfaultfd.

## Attribution
Legs that run inside the orchestrator cannot be told apart by PID. They use a distinctive path or endpoint, a fixed descriptor number (700, 720/721, 730/731, 740; see `src/probes/sys.rs`), a mapping length of 11 pages (`uffd`) or the call's flags, which TraceGap records with each execution.

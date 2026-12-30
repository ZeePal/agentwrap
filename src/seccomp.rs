//! Zero-dependency classic BPF seccomp filter compiled directly into an anonymous `memfd`.
//!
//! Security contract (`x86_64` and `aarch64`):
//! - Default-deny allowlist returning `Errno(EPERM)` for all unlisted syscalls.
//! - Enforces native `AUDIT_ARCH` (blocking 32-bit compat / `int 0x80`) and rejects `x32` ABI
//!   syscalls (`nr & 0x4000_0000 != 0`) on `x86_64`.
//! - Argument-filters `ioctl` (blocking `TIOCSTI` and `TIOCLINUX`), `socket` (blocking
//!   `AF_VSOCK`), `kcmp` (allowing only `KCMP_FILE` with upper-32-bit zero check for Mesa DRM
//!   FD deduplication), and `setns` (allowing only `CLONE_NEWUSER`, `CLONE_NEWNET`, or
//!   `CLONE_NEWUSER | CLONE_NEWNET` with upper-32-bit zero check for nested namespace attachers
//!   such as `bwrap --userns`, `nsenter`, and `slirp4netns`).
//! - Permits nested userns/mount syscalls (`clone`, `clone3`, `unshare`, `mount`, `mount_setattr`,
//!   `umount2`, `pivot_root`, `sethostname`) so inner harness sandboxes (`codex`, `claude`, `agy`)
//!   function inside `agentwrap`'s outer mount/net/seccomp/`NoNewPrivs` boundary.
//! - Compresses contiguous allowlisted syscall ranges into a balanced BST (~95 instructions,
//!   depth <= 7) to keep kernel `seccomp_cache_prepare()` and BPF JIT overhead minimal.

use std::ffi::CString;
use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};

use crate::error::{Error, Result};

const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;
const AF_VSOCK: u32 = 40;
const KCMP_FILE: u32 = 0;
const SETNS_CLONE_NEWUSER: u32 = libc::CLONE_NEWUSER as u32;
const SETNS_CLONE_NEWNET: u32 = libc::CLONE_NEWNET as u32;
const SETNS_CLONE_NEWUSER_NET: u32 = SETNS_CLONE_NEWUSER | SETNS_CLONE_NEWNET;

// Linux 5.12+ mount_setattr syscall number (same on x86_64 and aarch64).
const SYS_MOUNT_SETATTR: i64 = 442;

// Classic BPF instruction opcodes (linux/filter.h).
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

// struct seccomp_data field byte offsets (little-endian x86_64 / aarch64).
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0_LO: u32 = 16;
const OFF_ARG1_LO: u32 = 24;
const OFF_ARG1_HI: u32 = 28;
const OFF_ARG2_LO: u32 = 32;
const OFF_ARG2_HI: u32 = 36;

// Seccomp filter return values (linux/seccomp.h).
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

#[cfg(target_arch = "x86_64")]
const NATIVE_AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const NATIVE_AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(not(target_endian = "little"))]
compile_error!("agentwrap seccomp BPF argument offsets assume little-endian architecture");

/// Classic Linux BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Compiles the default-deny allowlist seccomp BPF filter into an anonymous memfd
/// ready for `bwrap --seccomp <fd>`.
pub fn build_seccomp_fd() -> Result<OwnedFd> {
    let program = compile_bpf_program()?;
    let byte_len = std::mem::size_of_val(program.as_slice());
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(program.as_ptr() as *const u8, byte_len) };
    create_memfd_with_bytes("agentwrap-seccomp", bytes)
}

/// Compiles a compact, balanced range-BST classic BPF filter for the host architecture.
///
/// Uses a default-deny (`Errno(EPERM)`) container baseline allowlist with argument
/// filters for `ioctl` (blocking `TIOCSTI`/`TIOCLINUX`), `socket` (blocking `AF_VSOCK`),
/// `kcmp` (allowing strictly `KCMP_FILE`), and `setns` (allowing strictly `CLONE_NEWUSER`,
/// `CLONE_NEWNET`, or `CLONE_NEWUSER | CLONE_NEWNET`).
/// Enforces native `AUDIT_ARCH` (rejecting 32-bit compat / `int 0x80`) and rejects x32 ABI
/// syscalls on `x86_64`. Compressing contiguous syscall ranges into a binary search tree
/// cuts the filter from ~1,500 linear instructions to ~95 (depth <= 7), accelerating Linux
/// `seccomp_cache_prepare()` and BPF JIT at sandbox launch.
pub fn compile_bpf_program() -> Result<Vec<SockFilter>> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err(Error::runtime(
        "unsupported CPU architecture for agentwrap seccomp filter",
    ));

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut insns = Vec::with_capacity(128);

        // 1. Enforce native AUDIT_ARCH (reject i386 / compat ABIs with EPERM).
        insns.push(bpf_stmt(BPF_LD_W_ABS, OFF_ARCH));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, NATIVE_AUDIT_ARCH, 1, 0));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));

        // 2. Load syscall number; on x86_64 reject x32 ABI (nr & 0x40000000 != 0).
        insns.push(bpf_stmt(BPF_LD_W_ABS, OFF_NR));
        #[cfg(target_arch = "x86_64")]
        {
            insns.push(bpf_jump(BPF_JMP_JSET_K, X32_SYSCALL_BIT, 0, 1));
            insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));
        }

        // 3. Argument-filtered syscalls: ioctl (deny TIOCSTI/TIOCLINUX), socket (deny AF_VSOCK),
        //    kcmp (allow strictly KCMP_FILE == 0 across all 64 bits of arg2), and setns (allow
        //    strictly CLONE_NEWUSER, CLONE_NEWNET, or both across all 64 bits of arg1).
        let ioctl_nr = u32::try_from(libc::SYS_ioctl)
            .map_err(|_| Error::runtime("invalid SYS_ioctl number"))?;
        insns.push(bpf_jump(BPF_JMP_JEQ_K, ioctl_nr, 0, 5));
        insns.push(bpf_stmt(BPF_LD_W_ABS, OFF_ARG1_LO));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, TIOCSTI, 2, 0));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, TIOCLINUX, 1, 0));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));

        let socket_nr = u32::try_from(libc::SYS_socket)
            .map_err(|_| Error::runtime("invalid SYS_socket number"))?;
        insns.push(bpf_jump(BPF_JMP_JEQ_K, socket_nr, 0, 4));
        insns.push(bpf_stmt(BPF_LD_W_ABS, OFF_ARG0_LO));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, AF_VSOCK, 1, 0));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));

        let kcmp_nr = u32::try_from(libc::SYS_kcmp)
            .map_err(|_| Error::runtime("invalid SYS_kcmp number"))?;
        insns.push(bpf_jump(BPF_JMP_JEQ_K, kcmp_nr, 0, 6));
        insns.push(bpf_stmt(BPF_LD_W_ABS, OFF_ARG2_LO));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, KCMP_FILE, 0, 3));
        insns.push(bpf_stmt(BPF_LD_W_ABS, OFF_ARG2_HI));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 1));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));

        let setns_nr = u32::try_from(libc::SYS_setns)
            .map_err(|_| Error::runtime("invalid SYS_setns number"))?;
        insns.push(bpf_jump(BPF_JMP_JEQ_K, setns_nr, 0, 8));
        insns.push(bpf_stmt(BPF_LD_W_ABS, OFF_ARG1_HI));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, 5));
        insns.push(bpf_stmt(BPF_LD_W_ABS, OFF_ARG1_LO));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, SETNS_CLONE_NEWUSER, 2, 0));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, SETNS_CLONE_NEWNET, 1, 0));
        insns.push(bpf_jump(BPF_JMP_JEQ_K, SETNS_CLONE_NEWUSER_NET, 0, 1));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));

        // 4. Balanced range-BST over sorted partition segments of unconditional allowed syscalls.
        let allowed = collect_sorted_allowed_syscalls()?;
        let segments = build_partition_segments(&allowed);
        let bst_base = insns.len();
        let internal_nodes = segments.len().saturating_sub(1);
        let allow_idx = bst_base + internal_nodes;
        let deny_idx = allow_idx + 1;

        emit_range_bst(&segments, &mut insns, allow_idx, deny_idx)?;
        debug_assert_eq!(insns.len(), allow_idx);
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
        insns.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_EPERM));

        Ok(insns)
    }
}

/// Collects, validates, sorts, and deduplicates all unconditionally allowed syscall numbers.
fn collect_sorted_allowed_syscalls() -> Result<Vec<u32>> {
    let mut nrs = Vec::with_capacity(COMMON_ALLOWED_SYSCALLS.len() + 64);
    for &nr in COMMON_ALLOWED_SYSCALLS {
        nrs.push(nr);
    }
    #[cfg(target_arch = "x86_64")]
    for &nr in X86_64_ALLOWED_SYSCALLS {
        nrs.push(nr);
    }
    #[cfg(target_arch = "aarch64")]
    for &nr in AARCH64_ALLOWED_SYSCALLS {
        nrs.push(nr);
    }

    let mut out = Vec::with_capacity(nrs.len());
    for nr in nrs {
        if nr == libc::SYS_ioctl
            || nr == libc::SYS_socket
            || nr == libc::SYS_kcmp
            || nr == libc::SYS_setns
        {
            return Err(Error::runtime(
                "argument-filtered syscall must not appear in unconditional allowlist",
            ));
        }
        let u = u32::try_from(nr)
            .map_err(|_| Error::runtime(format!("invalid negative syscall number {nr}")))?;
        out.push(u);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Partitions `[0, u32::MAX]` into contiguous `(start_nr, allowed)` segments from sorted `allowed`.
fn build_partition_segments(allowed: &[u32]) -> Vec<(u32, bool)> {
    let mut segs: Vec<(u32, bool)> = Vec::new();
    let mut cursor: u64 = 0;

    let mut i = 0;
    while i < allowed.len() {
        let start = allowed[i] as u64;
        let mut end = start;
        while i + 1 < allowed.len() && allowed[i + 1] as u64 == end + 1 {
            i += 1;
            end = allowed[i] as u64;
        }
        if cursor < start {
            segs.push((cursor as u32, false));
        }
        segs.push((start as u32, true));
        cursor = end + 1;
        i += 1;
    }

    if cursor <= u32::MAX as u64 {
        segs.push((cursor as u32, false));
    }
    segs
}

/// Emits a balanced binary search tree of `BPF_JMP_JGE_K` nodes into `out`, returning the
/// instruction index that evaluates `segs` (either a new node or `allow_idx`/`deny_idx`).
fn emit_range_bst(
    segs: &[(u32, bool)],
    out: &mut Vec<SockFilter>,
    allow_idx: usize,
    deny_idx: usize,
) -> Result<usize> {
    if segs.len() == 1 {
        return Ok(if segs[0].1 { allow_idx } else { deny_idx });
    }

    let mid = segs.len() / 2;
    let pivot = segs[mid].0;
    let cur_idx = out.len();
    // Reserve slot for this internal JGE node before emitting children so jumps go strictly forward.
    out.push(bpf_stmt(0, 0));

    let left_idx = emit_range_bst(&segs[..mid], out, allow_idx, deny_idx)?;
    let right_idx = emit_range_bst(&segs[mid..], out, allow_idx, deny_idx)?;

    let jt = jump_offset(cur_idx, right_idx)?;
    let jf = jump_offset(cur_idx, left_idx)?;
    out[cur_idx] = bpf_jump(BPF_JMP_JGE_K, pivot, jt, jf);
    Ok(cur_idx)
}

fn jump_offset(from_idx: usize, target_idx: usize) -> Result<u8> {
    let delta = target_idx
        .checked_sub(from_idx + 1)
        .ok_or_else(|| Error::runtime("seccomp BPF jump target does not advance forward"))?;
    u8::try_from(delta).map_err(|_| {
        Error::runtime(format!(
            "seccomp BPF relative jump offset {delta} exceeds u8::MAX"
        ))
    })
}

/// Architecture-common container baseline allowlist (`name_to_handle_at` excluded;
/// `ioctl` and `socket` are filtered separately). Includes nested userns/mount syscalls
/// (`clone`, `clone3`, `unshare`, `mount`, `mount_setattr`, `umount2`, `pivot_root`,
/// `sethostname`) required by inner harness sandboxes (`bwrap`, Codex, Pi, Antigravity).
const COMMON_ALLOWED_SYSCALLS: &[i64] = &[
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_bind,
    libc::SYS_brk,
    libc::SYS_capget,
    libc::SYS_capset,
    libc::SYS_chdir,
    libc::SYS_clock_getres,
    libc::SYS_clock_gettime,
    libc::SYS_clock_nanosleep,
    libc::SYS_clone,
    libc::SYS_clone3,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_connect,
    libc::SYS_copy_file_range,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_eventfd2,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_fadvise64,
    libc::SYS_fallocate,
    libc::SYS_fanotify_mark,
    libc::SYS_fchdir,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fchown,
    libc::SYS_fchownat,
    libc::SYS_fcntl,
    libc::SYS_fdatasync,
    libc::SYS_fgetxattr,
    libc::SYS_flistxattr,
    libc::SYS_flock,
    libc::SYS_fremovexattr,
    libc::SYS_fsetxattr,
    libc::SYS_fstat,
    libc::SYS_fstatfs,
    libc::SYS_fsync,
    libc::SYS_ftruncate,
    libc::SYS_futex,
    libc::SYS_futex_waitv,
    libc::SYS_getcpu,
    libc::SYS_getcwd,
    libc::SYS_getdents64,
    libc::SYS_getegid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getgroups,
    libc::SYS_getitimer,
    libc::SYS_getpeername,
    libc::SYS_getpgid,
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_getpriority,
    libc::SYS_getrandom,
    libc::SYS_getresgid,
    libc::SYS_getresuid,
    libc::SYS_getrlimit,
    libc::SYS_get_robust_list,
    libc::SYS_getrusage,
    libc::SYS_getsid,
    libc::SYS_getsockname,
    libc::SYS_getsockopt,
    libc::SYS_gettid,
    libc::SYS_gettimeofday,
    libc::SYS_getuid,
    libc::SYS_getxattr,
    libc::SYS_inotify_add_watch,
    libc::SYS_inotify_init1,
    libc::SYS_inotify_rm_watch,
    libc::SYS_io_cancel,
    libc::SYS_io_destroy,
    libc::SYS_io_getevents,
    libc::SYS_ioprio_get,
    libc::SYS_ioprio_set,
    libc::SYS_io_setup,
    libc::SYS_io_submit,
    libc::SYS_kill,
    libc::SYS_landlock_add_rule,
    libc::SYS_landlock_create_ruleset,
    libc::SYS_landlock_restrict_self,
    libc::SYS_lgetxattr,
    libc::SYS_linkat,
    libc::SYS_listen,
    libc::SYS_listxattr,
    libc::SYS_llistxattr,
    libc::SYS_lremovexattr,
    libc::SYS_lseek,
    libc::SYS_lsetxattr,
    libc::SYS_madvise,
    libc::SYS_membarrier,
    libc::SYS_memfd_create,
    libc::SYS_memfd_secret,
    libc::SYS_mincore,
    libc::SYS_mkdirat,
    libc::SYS_mknodat,
    libc::SYS_mlock,
    libc::SYS_mlock2,
    libc::SYS_mlockall,
    libc::SYS_mmap,
    libc::SYS_mount,
    SYS_MOUNT_SETATTR,
    libc::SYS_mprotect,
    libc::SYS_mq_getsetattr,
    libc::SYS_mq_notify,
    libc::SYS_mq_open,
    libc::SYS_mq_timedreceive,
    libc::SYS_mq_timedsend,
    libc::SYS_mq_unlink,
    libc::SYS_mremap,
    libc::SYS_msgctl,
    libc::SYS_msgget,
    libc::SYS_msgrcv,
    libc::SYS_msgsnd,
    libc::SYS_msync,
    libc::SYS_munlock,
    libc::SYS_munlockall,
    libc::SYS_munmap,
    libc::SYS_nanosleep,
    libc::SYS_newfstatat,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_send_signal,
    libc::SYS_pipe2,
    libc::SYS_pivot_root,
    libc::SYS_pkey_alloc,
    libc::SYS_pkey_free,
    libc::SYS_pkey_mprotect,
    libc::SYS_ppoll,
    libc::SYS_prctl,
    libc::SYS_pread64,
    libc::SYS_preadv,
    libc::SYS_preadv2,
    libc::SYS_prlimit64,
    libc::SYS_process_mrelease,
    libc::SYS_pselect6,
    libc::SYS_pwrite64,
    libc::SYS_pwritev,
    libc::SYS_pwritev2,
    libc::SYS_read,
    libc::SYS_readahead,
    libc::SYS_readlinkat,
    libc::SYS_readv,
    libc::SYS_recvfrom,
    libc::SYS_recvmmsg,
    libc::SYS_recvmsg,
    libc::SYS_remap_file_pages,
    libc::SYS_removexattr,
    libc::SYS_renameat2,
    libc::SYS_restart_syscall,
    libc::SYS_rseq,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigpending,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_rt_tgsigqueueinfo,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_getattr,
    libc::SYS_sched_getparam,
    libc::SYS_sched_get_priority_max,
    libc::SYS_sched_get_priority_min,
    libc::SYS_sched_getscheduler,
    libc::SYS_sched_rr_get_interval,
    libc::SYS_sched_setaffinity,
    libc::SYS_sched_setattr,
    libc::SYS_sched_setparam,
    libc::SYS_sched_setscheduler,
    libc::SYS_sched_yield,
    libc::SYS_seccomp,
    libc::SYS_semctl,
    libc::SYS_semget,
    libc::SYS_semop,
    libc::SYS_semtimedop,
    libc::SYS_sendfile,
    libc::SYS_sendmmsg,
    libc::SYS_sendmsg,
    libc::SYS_sendto,
    libc::SYS_setfsgid,
    libc::SYS_setfsuid,
    libc::SYS_setgid,
    libc::SYS_setgroups,
    libc::SYS_sethostname,
    libc::SYS_setitimer,
    libc::SYS_setpgid,
    libc::SYS_setpriority,
    libc::SYS_setregid,
    libc::SYS_setresgid,
    libc::SYS_setresuid,
    libc::SYS_setreuid,
    libc::SYS_setrlimit,
    libc::SYS_set_robust_list,
    libc::SYS_setsid,
    libc::SYS_setsockopt,
    libc::SYS_set_tid_address,
    libc::SYS_setuid,
    libc::SYS_setxattr,
    libc::SYS_shmat,
    libc::SYS_shmctl,
    libc::SYS_shmdt,
    libc::SYS_shmget,
    libc::SYS_shutdown,
    libc::SYS_sigaltstack,
    libc::SYS_signalfd4,
    libc::SYS_socketpair,
    libc::SYS_splice,
    libc::SYS_statfs,
    libc::SYS_statx,
    libc::SYS_symlinkat,
    libc::SYS_sync,
    libc::SYS_sync_file_range,
    libc::SYS_syncfs,
    libc::SYS_sysinfo,
    libc::SYS_tee,
    libc::SYS_tgkill,
    libc::SYS_timer_create,
    libc::SYS_timer_delete,
    libc::SYS_timer_getoverrun,
    libc::SYS_timer_gettime,
    libc::SYS_timer_settime,
    libc::SYS_timerfd_create,
    libc::SYS_timerfd_gettime,
    libc::SYS_timerfd_settime,
    libc::SYS_times,
    libc::SYS_tkill,
    libc::SYS_truncate,
    libc::SYS_umask,
    libc::SYS_umount2,
    libc::SYS_uname,
    libc::SYS_unlinkat,
    libc::SYS_unshare,
    libc::SYS_utimensat,
    libc::SYS_vmsplice,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_write,
    libc::SYS_writev,
];

#[cfg(target_arch = "x86_64")]
const X86_64_ALLOWED_SYSCALLS: &[i64] = &[
    libc::SYS_access,
    libc::SYS_alarm,
    libc::SYS_arch_prctl,
    libc::SYS_chmod,
    libc::SYS_chown,
    libc::SYS_creat,
    libc::SYS_dup2,
    libc::SYS_epoll_create,
    libc::SYS_epoll_wait,
    libc::SYS_eventfd,
    libc::SYS_fork,
    libc::SYS_futimesat,
    libc::SYS_getdents,
    libc::SYS_getpgrp,
    libc::SYS_inotify_init,
    libc::SYS_link,
    libc::SYS_lstat,
    libc::SYS_mkdir,
    libc::SYS_mknod,
    libc::SYS_open,
    libc::SYS_pause,
    libc::SYS_pipe,
    libc::SYS_poll,
    libc::SYS_readlink,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_rmdir,
    libc::SYS_select,
    libc::SYS_signalfd,
    libc::SYS_stat,
    libc::SYS_symlink,
    libc::SYS_time,
    libc::SYS_unlink,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_vfork,
    // Modern Linux x86_64 syscalls (kernel 4.18+ / 6.5+ / glibc 2.39+):
    333, // io_pgetevents
    451, // cachestat
    452, // fchmodat2
    453, // map_shadow_stack
    454, // futex_wake
    455, // futex_wait
    456, // futex_requeue
    457, // statmount
    458, // listmount
    462, // mseal
];

#[cfg(target_arch = "aarch64")]
const AARCH64_ALLOWED_SYSCALLS: &[i64] = &[
    libc::SYS_renameat,
    // Modern Linux aarch64 syscalls (kernel 4.18+ / 6.5+ / glibc 2.39+):
    292, // io_pgetevents
    451, // cachestat
    452, // fchmodat2
    454, // futex_wake
    455, // futex_wait
    456, // futex_requeue
    457, // statmount
    458, // listmount
    462, // mseal
];

/// Creates an anonymous `memfd` populated with `bytes` and rewound to offset 0.
pub fn create_memfd_with_bytes(name: &str, bytes: &[u8]) -> Result<OwnedFd> {
    let c_name = CString::new(name).map_err(|_| Error::runtime("invalid memfd name"))?;
    let raw_fd = unsafe { libc::memfd_create(c_name.as_ptr(), libc::MFD_CLOEXEC) };
    if raw_fd < 0 {
        return Err(Error::runtime(format!(
            "memfd_create failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
    file.write_all(bytes)
        .map_err(|e| Error::runtime(format!("failed writing to memfd: {e}")))?;
    let rc = unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) };
    if rc < 0 {
        return Err(Error::runtime(format!(
            "lseek on memfd failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(file.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Minimal classic BPF evaluator matching Linux seccomp_data semantics for exhaustive testing.
    fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        for (i, arg) in args.iter().enumerate() {
            let off = 16 + i * 8;
            data[off..off + 8].copy_from_slice(&arg.to_ne_bytes());
        }

        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        for _ in 0..=prog.len() {
            let insn = prog[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    let off = insn.k as usize;
                    acc = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap());
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    pc += 1 + usize::from(if acc == insn.k { insn.jt } else { insn.jf });
                }
                BPF_JMP_JGE_K => {
                    pc += 1 + usize::from(if acc >= insn.k { insn.jt } else { insn.jf });
                }
                BPF_JMP_JSET_K => {
                    pc += 1 + usize::from(if (acc & insn.k) != 0 { insn.jt } else { insn.jf });
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected BPF opcode 0x{other:x}"),
            }
        }
        panic!("BPF program did not terminate");
    }

    #[test]
    fn compiles_compact_range_bst_and_matches_allowlist_exhaustively() {
        let program = compile_bpf_program().unwrap();
        assert!(!program.is_empty());
        // Range-BST stays ~100 instructions (down from ~1,500 linear instructions).
        assert!(
            program.len() < 200,
            "expected compact range-BST (<200 insns), got {}",
            program.len()
        );

        let allowed_set: HashSet<u32> = collect_sorted_allowed_syscalls()
            .unwrap()
            .into_iter()
            .collect();
        let ioctl_nr = libc::SYS_ioctl as u32;
        let socket_nr = libc::SYS_socket as u32;
        let kcmp_nr = libc::SYS_kcmp as u32;
        let setns_nr = libc::SYS_setns as u32;

        // Exhaustively verify every syscall number 0..=512 on native architecture.
        for nr in 0u32..=512 {
            if nr == ioctl_nr || nr == socket_nr || nr == kcmp_nr || nr == setns_nr {
                continue;
            }
            let got = eval_bpf(&program, NATIVE_AUDIT_ARCH, nr, [0; 6]);
            let expected = if allowed_set.contains(&nr) {
                SECCOMP_RET_ALLOW
            } else {
                SECCOMP_RET_EPERM
            };
            assert_eq!(got, expected, "mismatch for syscall nr={nr}");
        }

        // Spot-check blocked dangerous syscalls.
        for blocked in [
            libc::SYS_ptrace as u32,
            libc::SYS_bpf as u32,
            libc::SYS_chroot as u32,
            libc::SYS_userfaultfd as u32,
            425, // io_uring_setup
        ] {
            assert_eq!(
                eval_bpf(&program, NATIVE_AUDIT_ARCH, blocked, [0; 6]),
                SECCOMP_RET_EPERM
            );
        }

        // Wrong architecture (i386) fails closed on every syscall.
        const AUDIT_ARCH_I386: u32 = 0x4000_0003;
        for nr in [
            0,
            1,
            libc::SYS_read as u32,
            ioctl_nr,
            socket_nr,
            kcmp_nr,
            setns_nr,
        ] {
            assert_eq!(
                eval_bpf(&program, AUDIT_ARCH_I386, nr, [0; 6]),
                SECCOMP_RET_EPERM
            );
        }

        // x32 ABI fails closed on x86_64.
        #[cfg(target_arch = "x86_64")]
        for nr in [
            0,
            libc::SYS_read as u32,
            libc::SYS_getpid as u32,
            ioctl_nr,
            socket_nr,
            kcmp_nr,
            setns_nr,
        ] {
            assert_eq!(
                eval_bpf(&program, NATIVE_AUDIT_ARCH, X32_SYSCALL_BIT | nr, [0; 6]),
                SECCOMP_RET_EPERM
            );
        }

        // ioctl blocks TIOCSTI and TIOCLINUX (including upper-32-bit bypass attempts) and allows TCGETS.
        assert_eq!(
            eval_bpf(&program, NATIVE_AUDIT_ARCH, ioctl_nr, [0, TIOCSTI as u64, 0, 0, 0, 0]),
            SECCOMP_RET_EPERM
        );
        assert_eq!(
            eval_bpf(
                &program,
                NATIVE_AUDIT_ARCH,
                ioctl_nr,
                [0, (1u64 << 32) | (TIOCSTI as u64), 0, 0, 0, 0]
            ),
            SECCOMP_RET_EPERM
        );
        assert_eq!(
            eval_bpf(&program, NATIVE_AUDIT_ARCH, ioctl_nr, [0, TIOCLINUX as u64, 0, 0, 0, 0]),
            SECCOMP_RET_EPERM
        );
        assert_eq!(
            eval_bpf(&program, NATIVE_AUDIT_ARCH, ioctl_nr, [0, 0x5401, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );

        // socket blocks AF_VSOCK (including upper-32-bit bypass) and allows AF_UNIX/AF_INET/AF_INET6/AF_NETLINK.
        assert_eq!(
            eval_bpf(&program, NATIVE_AUDIT_ARCH, socket_nr, [AF_VSOCK as u64, 1, 0, 0, 0, 0]),
            SECCOMP_RET_EPERM
        );
        assert_eq!(
            eval_bpf(
                &program,
                NATIVE_AUDIT_ARCH,
                socket_nr,
                [(1u64 << 32) | (AF_VSOCK as u64), 1, 0, 0, 0, 0]
            ),
            SECCOMP_RET_EPERM
        );
        for fam in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK] {
            assert_eq!(
                eval_bpf(&program, NATIVE_AUDIT_ARCH, socket_nr, [fam as u64, 1, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW
            );
        }

        // kcmp allows strictly KCMP_FILE (0) across all 64 bits of arg2; blocks all other types
        // (KCMP_VM..=KCMP_EPOLL_TFD) and upper-32-bit bypass attempts.
        assert_eq!(
            eval_bpf(&program, NATIVE_AUDIT_ARCH, kcmp_nr, [1, 1, KCMP_FILE as u64, 3, 4, 0]),
            SECCOMP_RET_ALLOW
        );
        for kcmp_type in 1u64..=7 {
            assert_eq!(
                eval_bpf(&program, NATIVE_AUDIT_ARCH, kcmp_nr, [1, 1, kcmp_type, 0, 0, 0]),
                SECCOMP_RET_EPERM,
                "kcmp type {kcmp_type} must return EPERM"
            );
        }
        for bypass_arg2 in [1u64 << 32, (1u64 << 32) | 1, (0xFFFF_FFFFu64 << 32), u64::MAX] {
            assert_eq!(
                eval_bpf(&program, NATIVE_AUDIT_ARCH, kcmp_nr, [1, 1, bypass_arg2, 0, 0, 0]),
                SECCOMP_RET_EPERM,
                "kcmp upper-32-bit bypass 0x{bypass_arg2:x} must return EPERM"
            );
        }

        // setns allows strictly CLONE_NEWUSER, CLONE_NEWNET, or CLONE_NEWUSER|CLONE_NEWNET across
        // all 64 bits of arg1; blocks nstype==0, all other CLONE_NEW* types, mixed masks, and
        // upper-32-bit bypass attempts.
        for allowed_nstype in [
            SETNS_CLONE_NEWUSER as u64,
            SETNS_CLONE_NEWNET as u64,
            SETNS_CLONE_NEWUSER_NET as u64,
        ] {
            assert_eq!(
                eval_bpf(&program, NATIVE_AUDIT_ARCH, setns_nr, [3, allowed_nstype, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW,
                "setns nstype 0x{allowed_nstype:x} must be allowed"
            );
        }
        for blocked_nstype in [
            0u64,
            libc::CLONE_NEWNS as u64,
            libc::CLONE_NEWPID as u64,
            libc::CLONE_NEWIPC as u64,
            libc::CLONE_NEWUTS as u64,
            libc::CLONE_NEWCGROUP as u64,
            0x0000_0080u64, // CLONE_NEWTIME
            (libc::CLONE_NEWUSER | libc::CLONE_NEWNS) as u64,
            (libc::CLONE_NEWNET | libc::CLONE_NEWPID) as u64,
            (libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS) as u64,
            (1u64 << 32) | (SETNS_CLONE_NEWUSER as u64),
            (1u64 << 32) | (SETNS_CLONE_NEWNET as u64),
            (1u64 << 32) | (SETNS_CLONE_NEWUSER_NET as u64),
            1u64 << 32,
            u64::MAX,
        ] {
            assert_eq!(
                eval_bpf(&program, NATIVE_AUDIT_ARCH, setns_nr, [3, blocked_nstype, 0, 0, 0, 0]),
                SECCOMP_RET_EPERM,
                "setns nstype 0x{blocked_nstype:x} must return EPERM"
            );
        }

        let _fd = build_seccomp_fd().unwrap();
    }
}

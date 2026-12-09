# References

## The technique

**GhostLock — `rt_sigreturn` stack spray.** The primitive used here was published
by natsuu233 together with a working implementation and a step-by-step tutorial
for the Huawei MatePad 11 (DBY-W09):

- natsuu233, *GhostLock-MatePad11* — <https://github.com/natsuu233/GhostLock-MatePad11>
  (`docs/GhostLock-DBY教程.md`, §2–§3.4)

This repository is an independent port of that technique to the Samsung Galaxy
A71's shipped 4.14 kernel. The code is not a copy: the tutorial describes the
primitive, and every constant here was re-measured from this phone's own kernel
image. Where the port departs from upstream, `docs/how-it-works.md §6` says so
and why.

The `perfleak` idea — inferring `_text` from sampled kernel IPs when
`perf_event_open` still hands callchains to uid 2000 — follows the
`perf_leak_sd720g.c` approach from the 4.14.190-perf+ Snapdragon port, as noted
in `perfleak.c`'s header. The A71 implementation, the frame-pair fingerprinting
and the scorer in `slide.c` are specific to this work.

## The kernel bug

`remove_waiter()` in `kernel/locking/rtmutex.c` clears `current->pi_blocked_on`
instead of `waiter->task->pi_blocked_on`. Upstream fix:

- Linux kernel commit `3bfdc63936dd` — history of
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/log/kernel/locking/rtmutex.c>

This vendor tree (4.14.190, `abA715FXXSBDXB1`) predates the fix; line 1079 of the
shipped source still has the wrong field. No CVE identifier is claimed here — we
did not find one assigned to this specific vendor build.

## Platform interfaces used

- `perf_event_open(2)` — <https://man7.org/linux/man-pages/man2/perf_event_open.2.html>
- `rt_sigreturn(2)`, `struct rt_sigframe`, `struct user_fpsimd_state` —
  `arch/arm64/kernel/signal.c`, `arch/arm64/include/asm/signal.h`
- `FUTEX_CMP_REQUEUE_PI` — `kernel/futex.c`, `kernel/locking/rtmutex.c`
- `rb_erase_cached()` and `__rb_erase_augmented()` — `lib/rbtree.c`
- `ashmem` and `struct file_operations` — `drivers/staging/android/ashmem.c`
- `core_pattern` pipe handler — `fs/coredump.c`
- AArch64 `BL` immediate encoding — Arm Architecture Reference Manual, A64
  instruction set

## Firmware and source

- Samsung open source release for this kernel:
  <https://opensource.samsung.com>
- The phone's own `boot` partition is the authoritative image used for every
  offset in [OFFSETS.md](OFFSETS.md): `magiskboot unpack` → gzip →
  48,998,416-byte arm64 `Image`, link base `_text = 0xffffff8008080000`.

## How to cite this work

See [CITATION.cff](../CITATION.cff). A plain-text citation:

```
Milix (Miladhssni). a71-temp-root: temporary uid 0 on a locked-bootloader
Galaxy A71 (SM-A715F, A715FXXSBDXB1). 2026.
https://github.com/Miladhssni/a71-temp-root
```

If you build on the primitive itself, cite GhostLock as well as this port.

# Firmware-specific offsets

Every constant in `l11.c` is a property of **one** kernel image:

```
SM-A715F (a71naxx)   Linux 4.14.190-27200287-abA715FXXSBDXB1
bootloader A715FXXSBDXB1   4 KB pages   39-bit VA
_text (link) = 0xffffff8008080000
```

Runtime addresses are computed as:

```
KADDR(offset) = 0xffffff8008080000 + offset + slide
```

The slide is per boot and is recovered as described in [KASLR.md](KASLR.md).

## The numbers

### Kernel data and text

| Macro | Offset | What it is |
|---|---|---|
| `KTEXT_LINK` | `0xffffff8008080000` | link-time `_text` |
| `OFF_INIT_TASK` | `0x2ba9780` | `init_task` |
| `OFF_LOCK` | `0x2baa070` | `init_task.pi_waiters` (searched, not used) |
| `OFF_MODPROBE` | `0x2bbb058` | `modprobe_path` |
| `OFF_CORE` | `0x2be7378` | `core_pattern[128]` |
| `OFF_CORE_NAME_SIZE` | `0x2be73f8` | `core_name_size` |
| `OFF_CORE_PIPE_LIMIT` | `0x2ef4910` | `core_pipe_limit` |
| `OFF_CORE_USES_PID` | `0x2ef4914` | `core_uses_pid` |
| `OFF_SELINUX_ENFORCING` | `0x2f7cfb0` | the `int` consulted by `selinux_is_enforcing()` — *not* `selinux_state.enforcing` |
| `OFF_INIT_CRED` | `0x23b90d0` | `init_cred` (KDP read-only, not used) |
| `OFF_INIT_SEC` | `0x23b91e0` | `init_cred.security` (`__kdp_ro`, readable) |
| `OFF_ROOT_USER` | `0x2bb95d8` | `root_user` |
| `OFF_INIT_USER_NS` | `0x2bb9420` | `init_user_ns` |
| `OFF_INIT_GROUPS` | `0x2bbab08` | `init_groups` |

### ashmem (the read/write gateway)

| Macro | Offset | What it is |
|---|---|---|
| `OFF_ASHMEM_MISC` | `0x2d98d30` | `struct miscdevice`; `fops` at `+0x10` |
| `OFF_ASHMEM_FOPS` | `0x1ae1b20` | the real `ashmem_fops` table |
| `OFF_ASHMEM_LLSEEK` | `0x11ea980` | `ashmem_llseek` |
| `OFF_ASHMEM_READ_ITER` | `0x11eaa28` | `ashmem_read_iter` |
| `OFF_ASHMEM_IOCTL` | `0x11eaae0` | `ashmem_ioctl` |
| `OFF_COMPAT_ASHMEM_IOCTL` | `0x11eb318` | `compat_ashmem_ioctl` |
| `OFF_ASHMEM_MMAP` | `0x11eb368` | `ashmem_mmap` |
| `OFF_ASHMEM_OPEN` | `0x11eb4d0` | `ashmem_open` |
| `OFF_ASHMEM_RELEASE` | `0x11eb548` | `ashmem_release` |
| `OFF_CONFIGFS_READ` | `0x2a1698` | `configfs_read_file` (arbitrary read) |
| `OFF_CONFIGFS_WRITE` | `0x2a17b8` | `configfs_write_file` (arbitrary write) |

The rest of the clone table is `owner = 0`, `read = NULL`, `write = NULL` except
while the gateway is open.

### Stack geometry

| Macro | Value | Why this value |
|---|---|---|
| `WAITER_IDX` | `28` | `(0x3d50 - 0x3c70) / 8`: futex `q->rt_waiter` minus the sigreturn copy destination |
| `SPRAY_QWORDS` | `64` | the whole 512-byte `vregs` block |
| `WANT_PGOFF` | `0xF60` | forced by the page-fault window: `uc_stack` at `frame+0x90` must straddle the punched page, `uc_sigmask` and `vregs` must not |
| `LIDX_LOCK` / `RBROOT` / `LEFTMOST` / `OWNER` | `0`–`3` | fake `rt_mutex` inside the spray |

Measured frame offsets (see [how-it-works.md §2](how-it-works.md#2-frame-geometry-own-build)):

| quantity | value |
|---|---|
| EL0 syscall entry `sp` | `stack+0x3ee0` |
| sigreturn copy destination | `stack+0x3c70` |
| `futex_wait_requeue_pi` `q` | `stack+0x3d50` |
| `struct rt_mutex_waiter` | `0x50` on this tree |

## How each number was obtained

**[derived]** `_text`, symbol offsets, and the ashmem handler offsets come from
the kallsyms table inside the phone's own `Image` (`boot` partition →
`magiskboot unpack` → gzip → 48,998,416-byte arm64 `Image`). Nothing was read
from a MatePad/DBY writeup.

**[derived]** The `ashmem_fops` layout cannot be read from file bytes at the
symbol's virtual address: `.data` contents are not in the raw `Image`, only
relocations are. The table was reconstructed from **`.rela.dyn` records**, which
is why the clone is complete rather than approximate.

**[derived]** Frame geometry comes from compiling `arch/arm64/kernel/signal.o`
and `kernel/futex.o` from a mirror of the same source **with the phone's own
`config.gz`**, then reading DWARF member offsets. Two panics during the port
showed which assumptions were wrong; the corrected numbers are the ones in the
table.

**[derived]** `blmap.bin` is generated from the same `Image` by `mkblmap.py`:
every `bl` site whose encoded target also lands inside `.text`, packed as
`(u32 site, u32 target)`.

## Doing this for another firmware

This is the honest scope of that work — not a supported feature.

1. **Get the kernel image** for the target build. From the device's own `boot`
   partition (root required) or from the firmware package, then unpack to a raw
   arm64 `Image`.
2. **Build a symbol map.** Either extract kallsyms from `Image`, or build the
   matching Samsung source with the device's `config.gz`. You need at least:
   `init_task`, `modprobe_path`, `core_pattern`, `core_name_size`,
   `core_pipe_limit`, `core_uses_pid`, `selinux_enforcing`, `ashmem_misc`, the
   `ashmem_*` handlers and `configfs_read_file` / `configfs_write_file`.
3. **Regenerate the `bl` map:** `python3 mkblmap.py Image blmap.bin`.
4. **Recompute stack geometry** from `signal.o` / `futex.o` for that build: entry
   `sp`, sigreturn copy destination, futex `q` offset, `struct rt_mutex_waiter`
   size. `WAITER_IDX` and `WANT_PGOFF` follow from those.
5. **Confirm the bug is still present.** Search the tree for
   `current->pi_blocked_on = NULL;` in `remove_waiter()`. If the tree contains
   `3bfdc63936dd`, stop — there is nothing to exploit.
6. **Reconstruct the fops clone** from that image's `.rela.dyn`.
7. **Test in the documented order:** `l11 calib` → `l11 stack` → only then
   `l11 fops`. Never go straight to the endgame with unverified numbers.
8. **Expect panics.** Each one is a wrong constant, and `pstore` is empty on this
   ROM, so record what you see on screen and the last line of
   `/data/local/tmp/l11.out` before the box goes down.

If you do this for a build that is not `A715FXXSBDXB1`, open a
[firmware port request](https://github.com/Miladhssni/a71-temp-root/issues/new?template=firmware_port_request.md)
rather than a blind pull request — the measurements are the review.

## What must never change without re-measurement

- any `OFF_*` value
- `WAITER_IDX`, `SPRAY_QWORDS`, `WANT_PGOFF`
- `KTEXT_LINK`
- `blmap.bin` (must come from the same image as the offsets)

A constant that is merely "close" is a kernel panic, not a degraded exploit.

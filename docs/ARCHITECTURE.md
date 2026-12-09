# Architecture

Five moving parts. One of them is the phone's own kernel.

![Component map](../.github/assets/architecture.png)

The design goal was narrow: get from an ordinary `adb shell` (uid 2000, SELinux
enforcing) to a usable uid 0 shell, on a device that will never be unlocked, with
nothing written to flash. Every component exists because something else failed
without it.

## Components

| Component | Runs as | Where | Responsibility |
|---|---|---|---|
| `rootshell.cmd` | your user | PC | Orchestrates everything: push, slide derivation, staging, exploit launch, health check, connection. |
| `perfleak` | uid 2000 | phone | Samples `perf_event_open` callchains containing kernel instruction pointers. |
| `slide` | uid 2000 | phone | Scores callchain frame pairs against `blmap.bin` and prints the KASLR slide. |
| `l11` | uid 2000 | phone | The exploit. Four modes: `calib`, `stack`, `shot`, `fops`. |
| `rsh` | uid 0 | phone | The root shell server (pty). Started by the kernel helper. |
| `root.sh` | uid 0 | phone | Kernel helper: installs the server, binds it over a `/system/bin` path, writes the receipt. |

`rsh`, `root.sh` and `l11` are all static aarch64 binaries with no loader
dependency, because they run on bionic with nothing else guaranteed.

## End-to-end flow

```mermaid
flowchart TB
    subgraph PC["PC (Windows)"]
        D["rootshell.cmd"]
    end

    subgraph S["Phone · uid 2000 · SELinux enforcing"]
        P["perfleak"]
        SL["slide + blmap.bin"]
        L["l11 fops"]
    end

    subgraph K["Kernel · 4.14.190"]
        RT["rt_mutex pi-chain walk<br/>one 8-byte write"]
        AS["ashmem fops swap<br/>arbitrary R/W"]
        CP["core_pattern → helper"]
    end

    subgraph R["Phone · uid 0 · kernel_t"]
        H["root.sh"]
        N["rsh on 127.0.0.1:27183"]
    end

    D -->|"adb push"| P
    P --> SL
    D -->|"L11_SLIDE=0x…"| L
    L --> RT
    RT --> AS
    AS --> CP
    CP -->|"usermodehelper"| H
    H -->|"bind-mount over /system/bin/logcat"| N
    D -->|"adb shell nc 127.0.0.1 27183"| N
```

Note what is *not* there: no PC-side listener, no `adb forward`, no TCP across
USB. The last connection is made by the phone to itself.

## Sequence, with the parts that can fail

```mermaid
sequenceDiagram
    autonumber
    participant D as rootshell.cmd
    participant S as shell (uid 2000)
    participant K as kernel
    participant H as root.sh (uid 0)

    D->>S: push l11, slide, perfleak, blmap.bin, root.sh
    D->>S: CHAINS=1 ./perfleak
    S-->>D: callchains
    D->>S: ./slide chains.txt blmap.bin
    S-->>D: SLIDE 0x… score=… margin=…
    Note over D: second independent sample must agree,<br/>otherwise abort
    D->>S: push rsh.<random> → /data/.l11
    D->>S: L11_SLIDE=0x… ./l11 fops
    S->>K: futex CMP_REQUEUE_PI → -EDEADLK, arm waiter
    S->>K: rt_sigreturn → 512 B fpsimd spray
    S->>K: sched_setattr → prio-chain walk
    K->>K: 8-byte write, fake lock consumed
    K->>K: ashmem fops swapped, read/write gateway
    K->>K: selinux_enforcing = 0, core_pattern = helper
    K->>H: execute helper
    H->>K: mount --bind rsh over /system/bin/logcat
    H->>K: setsid, umount -l
    H-->>D: /data/.l11/ready + root-id
    D->>S: /system/bin/nc 127.0.0.1 27183
    S-->>D: root shell (kernel_t)
```

## Why each piece is shaped the way it is

### The scratch directory is `/data/.l11`, not `/data/local/tmp`

The kernel helper starts with an empty environment and no credentials for
credential-encrypted storage: reading `/data/local/tmp` returns `ENOKEY`. So the
shell user creates `/data/.l11`, makes it world-writable, and re-labels it
`shell_data_file` before the trigger. Everything the helper must read or write
lives there.

### The server is bind-mounted before it is executed

Samsung's DEFEX (Safeplace) kills any uid 0 `exec` of a binary on a writable
filesystem — `/data` and `/dev` both return `rc=137`. So `rsh` is bind-mounted
over a dormant `/system/bin/logcat`, executed through that path, and the mount is
lazily detached immediately afterwards. DEFEX inspects the path; the path says
`/system/bin`.

If the mount fails, `root.sh` falls back to `nc -L` around `/system/bin/sh`: no
tty, but no writable-filesystem exec either.

```mermaid
flowchart LR
    A["/data/.l11/rsh.12345<br/>writable fs · DEFEX kills"] -->|"mount --bind"| B["/system/bin/logcat<br/>system path · DEFEX allows"]
    B -->|"setsid + exec"| C["rsh process<br/>uid 0, kernel_t"]
    C -->|"umount -l"| D["/system/bin/logcat restored"]
```

### The staging filename changes every run

A reused `/data/.l11/rsh` acquired `u:object_r:system_data_file:s0` at some
point; with SELinux enforcing, `adb push` onto that inode is denied while a
brand-new file in the same 0777 directory is accepted. A random suffix also
guarantees a stale root-owned copy can never block the push.

### The exploit process parks instead of exiting

The exploited thread still holds a dangling `pi_blocked_on` and is the owner of
a fake lock chain. `do_exit()` would wake the other end of that chain and take
the kernel down. `l11` therefore sleeps forever, by design. The supported cleanup
is a reboot; `-r` reattaches to the server while it lives.

## Failure boundaries

| Stage | If it fails | Consequence |
|---|---|---|
| push | `adb` error | nothing happens |
| perfleak / slide | no confident slide | driver aborts **before** any kernel write |
| `l11 fops` with a wrong slide | wild 8-byte kernel write | kernel panic, phone reboots, no data loss |
| helper start | `core_pattern` unusable | exploit may still have R/W; no shell |
| bind mount | mount denied | pipe shell fallback, no tty |
| `nc` connect | server did not start | inspect `/data/.l11/root-id` and `mnt.err` |

The only destructive failure mode is the wrong slide, and it is why the driver
insists on two agreeing samples.

## Repository layout

```
rootshell.cmd          driver: push, derive slide, stage, launch, connect
root.sh                kernel helper that installs and starts the server
nc-run.sh              one-shot wrapper that feeds commands to the root shell
l11.c                  exploit core (~2000 lines, mostly measured constants)
rsh.c                  pty root-shell server
slide.c                KASLR scorer over callchain frame pairs
perfleak.c             unprivileged callchain sampler
mkblmap.py             regenerates blmap.bin from a kernel Image
blmap.bin              precomputed map of `bl` call sites (494,385 entries)
build.sh               docker + aarch64-linux-gnu-gcc, static, no PIE
docs/                  derivation, methodology, reproduction, troubleshooting
```

## Scope boundary

This is one firmware, one kernel, one device. The architecture above is
device-independent in shape, but every number in `l11.c` is not: offsets,
geometry and the branch-link map are all build-specific. See
[OFFSETS.md](OFFSETS.md) for what would have to be redone for another build.

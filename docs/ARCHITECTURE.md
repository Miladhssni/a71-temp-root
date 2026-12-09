# Architecture

Five moving parts, and one of them is the phone's own kernel.

## The pieces

| File | Runs on | What it is |
|---|---|---|
| `rootshell.cmd` | your PC | The driver. Pushes, derives the slide, starts the exploit, waits, connects. |
| `slide` / `perfleak` | phone, uid 2000 | `perfleak` reads callchains out of `perf_event_open`; `slide` scores them against `blmap.bin` and prints the KASLR slide. |
| `l11` | phone, uid 2000 | The exploit. Four modes: `calib`, `stack`, `shot`, `fops`. `fops` is the one the driver uses. |
| `rsh` | phone, uid 0 | The root shell server. It is bind-mounted over a dormant `/system/bin` path, started, and the mount is detached. |
| `root.sh` | phone, uid 0 | The helper the kernel runs. Installs the server, falls back to a pipe shell if the mount fails, writes the receipt. |

There is no client binary on the PC. Once the server is up, the driver runs
`/system/bin/nc 127.0.0.1 <port>` *on the phone* through `adb shell`, so the
socket never crosses USB and nothing on the PC needs to listen.

## The run, end to end

```
  PC                            phone (uid 2000)                  kernel
  ───────────────────────────────────────────────────────────────────────
  rootshell.cmd
    │ push l11, slide, blmap.bin, perfleak
    │ push root.sh → /data/local/tmp/root.sh
    │
    ├─ perfleak ─────────────────► read perf_event callchains
    ├─ slide ────────────────────► score against blmap.bin
    │    two samples must agree, or abort
    │
    ├─ push rsh.<random> ────────► /data/.l11/          (cd /data/.l11)
    │
    ├─ expect L11_SLIDE=0x… ─────► l11 fops
    │                                 │ corrupt ashmem fops → arbitrary R/W
    │                                 │ clear selinux_enforcing
    │                                 │ point core_pattern at the helper
    │                                 ▼
    │                              kernel runs the helper as uid 0
    │                                 │ root.sh
    │                                 │ bind-mount rsh over /system/bin/logcat
    │                                 │ setsid it, umount -l, write receipt
    │                                 ▼
    ├─ wait for /data/.l11/ready ◄── health check file
    ├─ print /data/.l11/root-id
    └─ adb shell nc 127.0.0.1:27183 ──────────────► interactive root shell
```

## Why it is shaped like this

**Why an encryption-free scratch dir (`/data/.l11`).** The kernel helper starts
with an empty environment and cannot read `/data/local/tmp` — it gets `ENOKEY`,
because the directory is on credential-encrypted storage and the helper has no
key. `/data/.l11` is created by the shell user and made world-writable before
the trigger, so the helper can use it.

**Why the server is bind-mounted.** Samsung's DEFEX (Safeplace) kills any uid 0
exec of a binary that lives on a writable filesystem — `/data` and `/dev` both
return `rc=137`. So `rsh` is bind-mounted over a dormant `/system/bin/logcat`,
executed through that path, and the mount is lazily detached immediately after.
DEFEX checks the path, and the path says `/system/bin`.

**Why the filename is random every run.** A reused `/data/.l11/rsh` picked up
`u:object_r:system_data_file:s0` at some point, and with SELinux enforcing
`adb push` onto that inode is denied while a brand-new file in the same 0777
directory is accepted. A fresh name also means a stale root-owned copy can never
block the push.

**Why the slide has to be sampled twice.** A wrong slide is not a miss, it is a
wild kernel write. The scorer accepts a candidate only when two independent
`perfleak` runs produce the same answer, because a wrong slide still scores
300–400 out of ~3300 pairs by chance (about one `bl` pair in sixteen lands on a
call site), while the true slide scores about 54%. The floor is relative, not
absolute: `max(600, 30% of observed pairs)`.

**Why the process parks instead of exiting.** The exploit thread's
`pi_blocked_on` is dangling. `do_exit` would tear down a waiter that is still on
the priority-inheritance chain and take the box with it. So `l11` sleeps forever
and you reboot to clean up.

## Repository layout

```
rootshell.cmd     the driver
root.sh           the uid 0 helper the kernel runs
nc-run.sh         one-shot wrapper: feeds commands to the root shell's nc
l11.c             the exploit (4 modes, ~2000 lines, most of it measured)
rsh.c             the root shell server
slide.c           KASLR scorer
perfleak.c        the callchain sampler that slide scores
mkblmap.py        regenerates blmap.bin from a kernel Image
blmap.bin         precomputed map of branch-link call sites
build.sh          docker + aarch64-linux-gnu-gcc, static, no PIE
l11 rsh slide perfleak
                  prebuilt static aarch64 binaries, see SHA256SUMS
docs/             the derivation and the build notes
```

## The short version of the bug

`remove_waiter()` in this kernel clears `current->pi_blocked_on` instead of
`waiter->task->pi_blocked_on`. A `FUTEX_CMP_REQUEUE_PI` that rolls back with
`-EDEADLK` therefore leaves a thread with a dangling `pi_blocked_on` aimed at its
own kernel stack. `rt_sigreturn` then copies the 512-byte FP/SIMD register file
onto that same stack offset, so the stale `rt_mutex_waiter` becomes
attacker-controlled. `sched_setattr()` walks the prio chain and does one
controlled 8-byte write. The rest is turning one write into read/write, and
read/write into uid 0.

Upstream fixed the root cause in `3bfdc63936dd`. Any 4.14 tree that predates it
has the same shape.

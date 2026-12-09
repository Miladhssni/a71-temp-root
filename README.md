![a71-temp-root](.github/assets/banner.png)

# a71-temp-root

**Temporary uid 0 on a stock, locked-bootloader Samsung Galaxy A71 — one boot,
nothing flashed, gone after reboot.**

[![License: MIT](https://img.shields.io/badge/license-MIT-2ea043?style=flat-square)](LICENSE)
[![Device: SM-A715F](https://img.shields.io/badge/device-SM--A715F-1f6feb?style=flat-square)](#supported-device-and-firmware)
[![Firmware: A715FXXSBDXB1](https://img.shields.io/badge/firmware-A715FXXSBDXB1-1f6feb?style=flat-square)](#supported-device-and-firmware)
[![Kernel: 4.14.190](https://img.shields.io/badge/kernel-4.14.190-8957e5?style=flat-square)](#supported-device-and-firmware)
[![Arch: arm64](https://img.shields.io/badge/arch-arm64-8957e5?style=flat-square)](#technical-architecture)
[![Status: research](https://img.shields.io/badge/status-research-9e6a03?style=flat-square)](#safety-and-limitations)

A port of the GhostLock `rt_sigreturn` stack-spray technique to the A71's shipped
4.14 kernel. It takes an ordinary `adb shell` (uid 2000, SELinux enforcing) to a
uid 0 shell in the `kernel` domain, without unlocking anything.

Every offset was measured from this phone's own kernel image. Nothing was copied
from another device's numbers.

> **Research code.** One device, one firmware, one kernel. Read
> [Safety and limitations](#safety-and-limitations) before running it on hardware
> you care about.

---

## What you get

```
$ rootshell.cmd -c "id; getenforce"

uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
u:r:kernel:s0
0
```

A real root shell over the same USB cable, on a device that has never been
unlocked. SELinux permissive for the rest of the boot so the channel keeps
working. Read `/data`, inspect the kernel, and run the maintenance commands that
normally need `su`.

There is no PC-side listener and no `adb forward`: the last hop is the phone
connecting to itself with `/system/bin/nc`.

## Key features

- **No unlock, no Odin, no flash.** Nothing is written to any partition.
- **Nothing persists.** Reboot is the complete cleanup; there is nothing to
  uninstall.
- **Unprivileged start.** The whole leak stage runs as uid 2000. The exploit
  never needs a privileged helper to bootstrap.
- **Blind KASLR bypass.** The slide is scored from `perf_event_open` callchains
  and cross-checked against ~494k branch-link sites, with no `su` and no
  `/proc/iomem`.
- **DEFEX-aware.** The uid 0 server is bind-mounted over a `/system/bin` path so
  Samsung Safeplace cannot kill it.
- **Refuses to guess.** The driver will not touch the kernel until two
  independent slide samples agree — because a wrong slide is a panic, not a miss.
- **Reproducible binaries.** `l11`, `rsh`, `slide` and `perfleak` rebuild byte
  for byte from the committed source and the documented toolchain.

## Supported device and firmware

| | |
|---|---|
| Device | Samsung Galaxy A71 `SM-A715F`, board `a71naxx` |
| Android | 13 (SDK 33), stock ROM |
| Kernel | `4.14.190-27200287-abA715FXXSBDXB1` |
| Bootloader | `A715FXXSBDXB1` |
| Memory model | 4 KB pages, 39-bit VA |
| Link base | `_text = 0xffffff8008080000` |

Check before anything else:

```sh
adb shell getprop ro.product.device    # a71naxx
adb shell getprop ro.bootloader        # A715FXXSBDXB1
adb shell uname -r                     # 4.14.190-27200287-abA715FXXSBDXB1
```

## Compatibility warning

**This works on exactly one firmware, and no other.**

The constants in `l11.c` are address-of-symbol offsets from `A715FXXSBDXB1`'s own
`Image`. On any other build they point somewhere else, and the first
address-dependent write lands in live kernel memory. The phone reboots.

There is no attempt at compatibility detection, and no "close enough" mode. If
your three `getprop`/`uname` values do not match the table above, stop.
Porting to another build is documented in [docs/OFFSETS.md](docs/OFFSETS.md) —
it is real work, not a parameter change.

## Requirements

- `SM-A715F` on firmware `A715FXXSBDXB1`
- USB debugging enabled, device authorised
- `adb` on `PATH`
- **Windows** for the driver (`rootshell.cmd`, plain batch — no PowerShell)
- Docker only if you want to rebuild the binaries

A POSIX driver does not exist yet. It is the most useful contribution you could
make — see [CONTRIBUTING.md](CONTRIBUTING.md).

The driver is batch on purpose. Every step prints a line, failures stay on screen
instead of scrolling past, and there is nothing between you and `adb`. A
PowerShell rewrite would add an execution-policy question and a second quoting
layer for no gain.

## Installation and quick start

```sh
git clone https://github.com/Miladhssni/a71-temp-root
cd a71-temp-root
rootshell.cmd -c "id; getenforce"
```

First run takes 1–3 minutes: the driver samples KASLR twice and refuses to
continue unless both samples agree. Later runs in the same boot reuse the cached
slide and are much faster.

| Command | What it does |
|---|---|
| `rootshell.cmd` | interactive root console |
| `rootshell.cmd -c "id"` | one command, prints the receipt first |
| `rootshell.cmd -r` | attach to a server that is already running |
| `rootshell.cmd -f` | ignore the cached slide for this boot |
| `rootshell.cmd -e` | restore SELinux enforcing after the helper starts |
| `rootshell.cmd -slide 0x108000` | force a slide (expert override) |
| `rootshell.cmd -s <serial>` | pick a device when several are attached |
| `rootshell.cmd -p 27190` | use another port |

## Expected successful output

```
device : <serial>  (a71naxx)
selinux: enforce=1
slide  : deriving from perf callchains...
         sample 1: SLIDE 0xb8000 score=1973 (needs a confirming sample)
         sample 2: SLIDE 0xb8000 score=1822 (confirmed)
slide  : 0xb8000
rsh    : pushing /data/.l11/rsh.1234512345
exploit: l11 fops  slide=0xb8000  port=27183
         attempt 1: the root script ran
receipt:
uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
u:r:kernel:s0
0
```

The serial, slide, score, attempt number and random suffix legitimately differ
between runs. `context=u:r:kernel:s0` and `uid=0(root)` do not.

## Technical architecture

Five components, one of which is the phone's kernel.

![Component map](.github/assets/architecture.png)

```mermaid
flowchart LR
    D["rootshell.cmd<br/>PC"] -->|"adb push"| P["perfleak<br/>uid 2000"]
    P --> S["slide<br/>+ blmap.bin"]
    D -->|"L11_SLIDE=0x…"| L["l11 fops<br/>uid 2000"]
    L --> K["kernel<br/>one 8-byte write"]
    K --> A["ashmem fops<br/>arbitrary R/W"]
    A --> CP["core_pattern<br/>helper"]
    CP --> H["root.sh<br/>uid 0, kernel_t"]
    H --> N["rsh<br/>127.0.0.1:27183"]
    D -->|"adb shell nc"| N
```

| Component | Runs as | Responsibility |
|---|---|---|
| `rootshell.cmd` | your user | orchestration, slide verification, health check |
| `perfleak` | uid 2000 | samples kernel IPs out of `perf_event_open` callchains |
| `slide` | uid 2000 | scores candidates against `blmap.bin`, prints the slide |
| `l11` | uid 2000 | the exploit (`calib`, `stack`, `shot`, `fops`) |
| `rsh` / `root.sh` | uid 0 | root server and the kernel helper that installs it |

Details, diagrams and the reason behind each design choice:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Every page is listed in the
[documentation index](docs/README.md).

## Exploit chain

`remove_waiter()` in this tree clears `current->pi_blocked_on` instead of
`waiter->task->pi_blocked_on`. Upstream fixed it in `3bfdc63936dd`; this vendor
kernel predates the fix.

1. **Arm.** A `FUTEX_CMP_REQUEUE_PI` that rolls back with `-EDEADLK` leaves
   thread W with a stale `pi_blocked_on` pointing into its own kernel stack.
2. **Reclaim.** W takes a signal; `rt_sigreturn` copies the 512-byte FP/SIMD
   register file onto that same stack offset, making the stale
   `rt_mutex_waiter` attacker-controlled. A punched-out page in `uc_stack` buys
   the timing window.
3. **Consume.** `sched_setattr()` walks the priority-inheritance chain and
   performs one controlled 8-byte write.
4. **Escalate.** That write repoints `ashmem_misc.fops` at a cloned table in a
   slab object, giving arbitrary kernel read/write. From there,
   `selinux_enforcing = 0` and a `core_pattern` pipe run the helper as
   `u:r:kernel:s0`.

Credential patching is deliberately not attempted: `CONFIG_RKP_KDP=y` makes it
panic. The full derivation, including the panics and the dead ends, is
[docs/how-it-works.md](docs/how-it-works.md); the organised version is
[docs/EXPLOIT.md](docs/EXPLOIT.md).

## Research status

What has actually been observed, and what has not:

| | State |
|---|---|
| Write primitive, fops swap, `core_pattern` helper, uid 0 shell | **verified** on a stock, locked, unrooted A71 |
| Slide from perf with no `su` | **verified**, cross-checked against root's `/proc/iomem` |
| Reproducible build (four binaries, byte for byte) | **verified** against `SHA256SUMS` |
| Second full run in one boot | **open** — reboot instead |
| Any other firmware or device | **not attempted** |

Full list, including what was never tested: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Safety and limitations

> **SELinux stays permissive for the rest of the boot** unless you pass `-e`.
>
> **Root is visible.** Banking apps, Samsung Pay and some games will refuse to
> run while the shell exists. Reboot and they are normal again.
>
> **A wrong slide hard-resets the phone.** The driver prevents this by requiring
> two agreeing samples. `-slide` bypasses that protection; do not use it unless
> you measured the slide independently.
>
> **Do not kill the parked `l11` process.** Exiting tears down a waiter that is
> still on the priority-inheritance chain and takes the kernel down. Reboot.

It never writes to flash, so it is not the same operation as flashing with Odin.
It does hand you uid 0, and anything that looks for that can see it.

This project is for **authorized research on devices you own or are explicitly
permitted to test**. Running it against hardware you do not own may be a criminal
offence where you live.

What it deliberately does not do: no persistence, no bootloader unlock, no Magisk,
no modules, no `su` for other apps, no kernel module.

## Build

Prebuilt static aarch64 binaries are checked in and covered by `SHA256SUMS`. To
rebuild them:

```sh
docker build -t a71kbuild - <<'EOF'
FROM ubuntu:20.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc-aarch64-linux-gnu libc6-dev-arm64-cross ca-certificates && \
    rm -rf /var/lib/apt/lists/*
EOF

sh build.sh          # l11, rsh, slide, perfleak
sh build.sh clean    # same, with -Werror
```

The base image matters: Ubuntu 20.04 ships GCC 9.4.0 / binutils 2.34, and with it
the four binaries rebuild bit-identically. A newer toolchain usually still
produces working binaries, but different bytes.

`blmap.bin` is generated offline from the kernel `Image` and checked in, so
runtime scoring needs neither Python nor the 49 MB image:

```sh
python3 mkblmap.py Image blmap.bin
```

## Verification

```sh
sha256sum -c SHA256SUMS
```

Expected: `l11: OK`, `rsh: OK`, `slide: OK`, `perfleak: OK`, `blmap.bin: OK`.

`perfleak` and `slide` are unprivileged and write nothing — you can run them on
their own at any time:

```sh
adb push perfleak slide blmap.bin /data/local/tmp/   # see docs/KASLR.md
```

A step-by-step reproduction guide, including the exact toolchain and a checklist
to attach to a bug report: [docs/REPRODUCING.md](docs/REPRODUCING.md).

## Troubleshooting

| Symptom | Cause |
|---|---|
| `could not confirm the KASLR slide` | phone too busy to sample; let it settle and retry |
| `rsh push failed` | stale SELinux label on a reused inode; the driver uses a fresh name, reboot clears it |
| `the exploit never reached the root script` | read `/data/local/tmp/l11.out` |
| phone rebooted on its own | wrong slide — the documented destructive failure |
| shell connects, no output | stdin EOF through `adb shell`; use `nc-run.sh` |
| `(pipe)` instead of a pty | bind mount failed; see `/data/.l11/mnt.err` |

Full table with recovery steps: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Credits and upstream references

- **natsuu233** — [GhostLock-MatePad11](https://github.com/natsuu233/GhostLock-MatePad11),
  the technique and its tutorial. This port would not exist without it.
- The `perfleak` approach follows `perf_leak_sd720g.c` from the 4.14.190-perf+
  Snapdragon port, as noted in the source header.
- Linux kernel commit `3bfdc63936dd` for the `rtmutex` fix that this kernel
  predates.

Full citations, including how to cite this work: [docs/REFERENCES.md](docs/REFERENCES.md)
and [CITATION.cff](CITATION.cff).

## Contributing

The most valuable contributions are a POSIX driver and ports to other firmware.
Ground rules, and the one thing that will get a PR rejected (changing a constant
without a measurement): [CONTRIBUTING.md](CONTRIBUTING.md).

If you have a different build, open a
[firmware port request](https://github.com/Miladhssni/a71-temp-root/issues/new?template=firmware_port_request.md).

## License

MIT — see [LICENSE](LICENSE). No warranty. It is a kernel exploit; use it on
hardware you own.

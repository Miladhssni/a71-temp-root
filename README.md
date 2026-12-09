# Temporary root for the Galaxy A71

A root shell on a stock Galaxy A71 — locked bootloader, stock recovery, no Magisk —
that lasts until you reboot.

You plug the phone in, run one command, and a minute later you are `uid=0(root)`
over the same USB cable. Nothing is flashed. Nothing is unlocked. Nothing
survives a reboot, which is the whole point.

This is a port of the GhostLock `rt_sigreturn` stack-spray technique to the A71's
shipped 4.14 kernel. Every offset in `l11.c` was measured from this phone's own
kernel image, not copied from another device.

## What you actually get

A root shell in the `kernel` SELinux domain, reached through `/system/bin/nc` on
the phone itself — so there is no `adb forward`, no listener on the PC and
nothing to firewall:

```
rootshell.cmd
```

That is uid 0 on a device that has never been unlocked. From there you can read
`/data`, remount things, set properties, poke at whatever you like. SELinux is
permissive for the rest of the boot so the shell keeps working.

## What it is not

| Question | Answer |
|---|---|
| Survives a reboot? | No. One boot, then it is gone. |
| Needs the bootloader unlocked? | No. That is the point. |
| Writes anything to flash? | No. Not `/system`, not `boot`, not the modem. |
| Gives me Magisk? | No. No modules, no Zygisk, no `su` for other apps. |
| Works on any A71? | No. One firmware, listed below. |

Because nothing is written to flash, this does not do what Odin does to your
warranty bit. It does still hand you uid 0, and anything that looks for that can
see it — see [the parts that bite](#the-parts-that-bite).

## Requirements

- Galaxy A71, `SM-A715F` (`a71naxx`), on firmware **`A715FXXSBDXB1`**
- USB debugging enabled
- adb on your PATH
- Windows, because the driver is a `.cmd` (see [why](#why-cmdexe))

Check the three things that must match before you touch anything:

```
adb shell getprop ro.product.device     # a71naxx
adb shell getprop ro.bootloader         # A715FXXSBDXB1
adb shell uname -r                      # 4.14.190-27200287-abA715FXXSBDXB1
```

If any of those is different, stop. The offsets are address-of-symbol constants
for that exact build, and using them on a different kernel means writing to the
wrong place in kernel memory.

## Install and run

```
git clone https://github.com/Miladhssni/a71-temp-root
cd a71-temp-root
rootshell.cmd -c "id; getenforce"
```

The first run takes one to three minutes: the driver samples KASLR twice and
refuses to proceed unless both samples agree. Later runs in the same boot skip
that and are quick, because the slide is cached against the boot id.

For an interactive shell:

```
rootshell.cmd
```

For a second look at a session that is already running (after closing the window,
say):

```
rootshell.cmd -r
```

## What success looks like

```
device : <serial>  (a71naxx)
selinux: enforce=1
slide  : deriving from perf callchains...
         sample 1: SLIDE 0xb8000 score 1973 (needs a confirming sample)
         sample 2: SLIDE 0xb8000 score 1822 (confirmed)
slide  : 0xb8000
rsh    : pushing /data/.l11/rsh.1234512345
exploit: l11 fops  slide=0xb8000  port=27183
         attempt 1: the root script ran
receipt:
uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
u:r:kernel:s0
0
```

The trailing `0` is SELinux in permissive mode. That is intentional: the root
channel is a shadowed `/system/bin` binary and it is happier that way.

## Usage

```
rootshell.cmd                       interactive root console
rootshell.cmd -c "id; getenforce"   one command, prints the receipt first
rootshell.cmd -r                    attach to a server already running
rootshell.cmd -f                    ignore the cached slide for this boot
rootshell.cmd -e                    put SELinux back to enforcing afterwards
rootshell.cmd -slide 0x108000       force a slide you know
rootshell.cmd -s <serial>           pick a device when several are attached
rootshell.cmd -p 27190              use another port
```

## The parts that bite

**A wrong KASLR slide is a hard reset, not a miss.** The first slide-dependent
thing `l11` does is an 8-byte write into kernel data, and with the wrong slide
that lands on something live. The phone dies instantly and reboots. You lose
unsaved work in whatever was open; you do not lose the phone. The driver only
uses a slide after two independent samples agree on it, which is exactly why the
first run is slow. Do not "speed it up" by passing `-slide` unless you have
measured the slide some other way.

**Do not kill the `l11` process.** It is parked in a futex wait on purpose —
exiting tears down a waiter that is still on the priority-inheritance chain, and
the box goes down. Reboot when you are done. `-r` is fine while the server lives.

**SELinux stays permissive until you reboot.** Pass `-e` if you want it switched
back to enforcing the moment the root script has run.

**Root is visible.** Banking apps, Samsung Pay, Knox-flavoured things and some
games check. They will complain while the shell exists. Reboot and they are
normal again.

## Cleaning up

Reboot. That is the entire cleanup, and it is why this is safe to keep in a
drawer.

If you care about the staging files, remove them from the root shell before you
reboot:

```
rm -rf /data/local/tmp/l11* /data/local/tmp/perf*.txt /data/local/tmp/root.sh \
       /data/local/tmp/nc-run.sh /data/local/tmp/blmap.bin /data/local/tmp/slide \
       /data/local/tmp/rin.txt /data/local/tmp/rout.txt /data/local/tmp/l11.out \
       /data/.l11
```

`/data/.l11` is root-owned once the helper has run, so delete it from the root
shell rather than from `adb shell`.

## How it works, in four lines

1. `remove_waiter()` in this kernel clears `current->pi_blocked_on` instead of
   `waiter->task->pi_blocked_on`. A `FUTEX_CMP_REQUEUE_PI` that rolls back with
   `-EDEADLK` therefore leaves a thread holding a dangling `pi_blocked_on` that
   points into its own kernel stack.
2. That thread takes a signal. `rt_sigreturn` copies the 512-byte FP/SIMD
   register file onto the same kernel stack offset, so the stale
   `rt_mutex_waiter` becomes attacker-controlled data.
3. `sched_setattr()` on that thread walks the priority-inheritance chain and
   performs one controlled 8-byte write.
4. That write hijacks `ashmem`'s `file_operations`, which gives arbitrary kernel
   read/write; from there `selinux_enforcing` and `core_pattern` give a uid 0
   helper.

The full derivation — frame geometry, every offset, the two dead ends, the
scorer that decides the slide — is in [docs/how-it-works.md](docs/how-it-works.md).
It is long and it is the interesting part.

## Firmware that differs

The A71 shipped a lot of builds and this is one of them. If yours is not
`A715FXXSBDXB1`, the constants are wrong and the exploit will fault. Making it
work on another build is real work: you need the kernel image from
`/dev/block/by-name/boot`, the offset of each symbol in that image, and a fresh
`blmap.bin` from `mkblmap.py`. [docs/how-it-works.md](docs/how-it-works.md)
records how each constant was obtained, so the same procedure applies.

## Building it yourself

Prebuilt static aarch64 binaries are checked in, with `SHA256SUMS` so you can
verify what you got:

```sh
sha256sum -c SHA256SUMS
```

To rebuild from source, all you need is Docker:

```
sh build.sh
```

It builds `l11`, `rsh`, `slide` and `perfleak` in a throwaway `debian:stable-slim`
container with the cross toolchain. `blmap.bin` is generated offline from the
kernel image and is checked in, so scoring at runtime needs neither Python nor the
49 MB image.

## Why `cmd.exe`

The driver is plain batch on purpose. An earlier PowerShell version hid three
separate failure modes: pipeline input bound to `param`, `adb shell` dropping
stdin at EOF, and `nc` hanging up when *its* stdin hit EOF. Batch made all of
them visible. There is no PowerShell anywhere in the run path, and clicking the
file works the same as calling it.

## Credits

- **natsuu233** for [GhostLock-MatePad11](https://github.com/natsuu233/GhostLock-MatePad11)
  — the technique, the tutorial, and the proof it could be done at all.
- The kernel side was fixed upstream in `3bfdc63936dd` (`rtmutex: Fix
  pi_blocked_on ...`); any 4.14 tree that predates it has the same bug.

## License

MIT — see [LICENSE](LICENSE). No warranty. It is a kernel exploit; use it on
hardware you own, and check what your local law says about that.

Contributions are welcome, especially ports to other A71 firmware and a POSIX
driver — see [CONTRIBUTING.md](CONTRIBUTING.md).

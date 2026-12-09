# Limitations

## Scope

One device. One firmware. One kernel.

| | |
|---|---|
| Supported | `SM-A715F` (`a71naxx`), firmware `A715FXXSBDXB1` |
| Not supported | every other build, including other A71 variants and other Android versions |

There is no compatibility matrix, because a matrix would imply we tried. We did
not. The offsets are address-of-symbol constants for one image; on a different
kernel the first write lands somewhere else and the phone reboots.

**This is not a universal Galaxy A71 root.** If your build differs, see
[OFFSETS.md](OFFSETS.md) for what a port requires.

## What it deliberately does not do

- **No persistence.** One boot. Rebooting removes everything.
- **No bootloader unlock.** It never needs one, and never performs one.
- **No Magisk.** No modules, no Zygisk, no `su` binary, no root for other apps.
- **No flash writes.** Not `/system`, not `boot`, not the modem.
- **No credential patching.** RKP/KDP blocks it on this device by design; the
  escalation goes around `cred` instead, which is why it cannot be made "proper"
  root.
- **No kernel module.** Nothing loads, nothing stays resident.

## What was not tested

Listed so nobody has to guess:

- any firmware other than `A715FXXSBDXB1`
- any device other than one `SM-A715F`
- an A71 that already has Magisk, a custom kernel or an unlocked bootloader
- multi-user devices, work profiles, or a second Android user
- a **second full exploit run in one boot** — an open item; the driver tells you
  to reboot instead, and `-r` reattaches to the existing server
- the `|/data/.l11/r` re-entry path — observed once, not a supported route
- long sessions: the shell has been used for maintenance, not as a daily driver
- Play Integrity, banking apps, Knox-dependent apps under an active root shell
- thermal or battery behaviour during repeated runs
- behaviour under memory pressure while the exploit window is open

Where the project is unsure, the code says so and the docs say so. Panics during
development were diagnosed rather than retried until they passed.

## Safety

Read this before running it.

- **SELinux is permissive** for the rest of the boot unless you pass `-e`.
  Permissive means the kernel logs policy violations and does not enforce them.
- **Root is visible.** Anything that checks for uid 0, a missing `su`, a
  permissive SELinux state or unusual process context can see it. Banking apps,
  Samsung Pay and some games will refuse to run while the shell exists.
- **A wrong slide hard-resets the phone.** The driver prevents this by requiring
  two agreeing samples, but `-slide` bypasses that protection.
- **The exploit process parks and cannot be killed.** Rebooting is the only
  cleanup, and it is a complete cleanup.
- **Do not run this on a device you do not own**, or on a device holding data you
  cannot lose. It is a kernel exploit; a panic during a write is a realistic
  failure mode.

Nothing here is a warranty of fitness. It is research code that works on one
phone.

## Authorized use

This project is published for **authorized security research on devices you own
or are explicitly permitted to test**. Depending on where you live, running it on
hardware you do not own, or using it to bypass another person's device security,
may be a criminal offence. Rooting your own phone is your call and your risk;
check the law where you are.

The exploit is a port of a publicly documented technique, applied to a 2019
device kernel that predates the upstream fix. It is published so A71 owners can
maintain their own hardware, and so the technique can be studied. It is not a
tool for attacking other people's phones.

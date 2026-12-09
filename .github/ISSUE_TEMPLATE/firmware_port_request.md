---
name: Firmware port request
about: Ask for this exploit to be ported to a different A71 build or another device
title: '[PORT] <device> / <firmware build>'
labels: port-request
assignees: ''
---

## Read this first

This repository supports **one** firmware: `A715FXXSBDXB1` on `SM-A715F`. A port
is not a configuration change — it is a measurement project. Please open this
request rather than submitting a pull request full of guessed constants.

If your build is different, the current code will panic the kernel on the first
write. Do not test it "to see what happens" on a phone whose data you need.

## Target device

- Model (exact, e.g. `SM-A715F`):
- Board / device codename (`ro.product.device`):
- Samsung firmware build (`ro.build.display.id`):
- Bootloader (`ro.bootloader`):
- Android version / SDK:
- Kernel (`uname -r`):
- Bootloader state (locked / unlocked):
- Root present (Magisk / none):

## What you can provide

Tick what you actually have. A port needs most of these.

- [ ] The raw kernel `Image` from this build's `boot` partition
- [ ] The matching `config.gz` (`/proc/config.gz` or from the source release)
- [ ] Matching Samsung kernel source (link)
- [ ] Output of `sha256sum` of the `Image`
- [ ] Confirmation that `remove_waiter()` still has
      `current->pi_blocked_on = NULL;` (i.e. predates `3bfdc63936dd`)
- [ ] Willingness to test `l11 calib`, then `l11 stack`, then `l11 fops` in that
      order, and to report panics with the last lines of `/data/local/tmp/l11.out`

## Notes

Anything unusual about the build: vendor forks, KNOX version, `CONFIG_RKP_KDP`,
DEFEX differences, 16 KB pages, a different `_text` link address.

## Acknowledgement

- [ ] I own this device, or I have explicit permission to test it.
- [ ] I understand a wrong offset is a kernel panic, and that this is research
      code without warranty.

---
name: Bug report
about: Something is wrong on a supported device (SM-A715F / A715FXXSBDXB1)
title: '[BUG] '
labels: bug
assignees: ''
---

## Before you paste anything

Remove your serial number, your adb key, and any file paths that identify you.
The serial is printed by the driver on its first line and by `adb devices`.

## Device check

Run these and paste the output:

```sh
adb shell getprop ro.product.device
adb shell getprop ro.bootloader
adb shell getprop ro.build.display.id
adb shell uname -r
```

- [ ] `ro.product.device` is `a71naxx`
- [ ] `ro.bootloader` is `A715FXXSBDXB1`
- [ ] `uname -r` is `4.14.190-27200287-abA715FXXSBDXB1`

If any of those do not match, this is a
[firmware port request](https://github.com/Miladhssni/a71-temp-root/issues/new?template=firmware_port_request.md),
not a bug.

## What happened

- Command you ran (`rootshell.cmd …`):
- First run in this boot, or a repeat?
- Did the phone reboot by itself?
- Driver output (the whole block, serial redacted):

```
paste here
```

## Files from the phone

```sh
adb shell tail -40 /data/local/tmp/l11.out
adb shell cat /data/.l11/root-id
adb shell cat /data/.l11/mnt.err
```

```
paste here
```

## Integrity

- [ ] `sha256sum -c SHA256SUMS` passes
- [ ] or: I rebuilt with `sh build.sh` and the hashes match

## Environment

- Host OS and shell (`cmd.exe` / other):
- Docker version, if you rebuilt:
- adb version:

## Anything else

Screen messages, whether the device was busy, other apps competing for perf,
multi-user setup, and so on.

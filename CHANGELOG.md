# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Because the exploit is firmware-specific, the supported build is part of the
version contract: a version number only ever describes `A715FXXSBDXB1`.

## [Unreleased]

Nothing yet.

## [1.0.0] - 2026-12-09

First public release. Supported firmware: `A715FXXSBDXB1` on `SM-A715F`
(`a71naxx`), kernel `4.14.190-27200287-abA715FXXSBDXB1`.

### Added

- `l11`: the GhostLock `rt_sigreturn` stack spray ported to this kernel. Every
  offset, the waiter geometry and the frame alignment were measured from the
  phone's own `Image`, not borrowed from another device. Four modes: `calib`,
  `stack`, `shot`, `fops`.
- `perfleak`: an unprivileged KASLR probe using `perf_event_open` callchain
  sampling.
- `slide`: an on-device scorer that fingerprints consecutive callchain frame
  pairs against the kernel's `bl` sites, with a relative acceptance floor
  (`max(600, 30 % of pairs)`) and a required margin over the runner-up.
- `blmap.bin` and `mkblmap.py`: the precomputed branch-link map (494,385 sites)
  and the tool that regenerates it from a kernel `Image`.
- `rootshell.cmd`: a batch driver that refuses to run until two independent
  slide samples agree, stages the server, launches the exploit, polls the
  receipt, and connects over the phone's own `nc`. No PowerShell, no PC-side
  listener.
- `root.sh`: the uid 0 helper, including the DEFEX workaround that bind-mounts
  the server over a dormant `/system/bin` path and detaches the mount.
- Prebuilt static aarch64 binaries for all four tools, covered by `SHA256SUMS`.
- A reproducible build: `build.sh` plus a pinned `ubuntu:20.04` toolchain image,
  verified to rebuild all four binaries byte for byte.
- Documentation: architecture, exploit walkthrough, KASLR methodology, offset
  derivation, reproduction checklist, troubleshooting, limitations, references,
  and the original development derivation in `docs/how-it-works.md`.
- MIT license, Contributor Covenant, security policy, issue and pull-request
  templates including a firmware port request.

### Known limitations

- One firmware only. No compatibility detection and no "close enough" mode.
- A wrong KASLR slide is a kernel panic, by design of the write primitive.
- A second full exploit run in one boot is not supported; reboot instead.
- The driver is Windows batch only.
- SELinux stays permissive for the rest of the boot unless `-e` is passed.

[Unreleased]: https://github.com/Miladhssni/a71-temp-root/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Miladhssni/a71-temp-root/releases/tag/v1.0.0

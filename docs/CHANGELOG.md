# Changelog

## Unreleased

Nothing yet.

## 1.0.0 — 2026-12-09

First public release, for firmware `A715FXXSBDXB1` only.

- `l11`: the lane11 `rt_sigreturn` stack spray, ported to the A71's shipped
  4.14.190 kernel. Every offset measured from that image, not borrowed.
- `slide`: on-device KASLR scorer over `perf_event_open` callchains, with a
  relative acceptance floor (`max(600, 30% of pairs)`) and a required margin.
- `rootshell.cmd`: a batch driver that refuses to run until two independent
  slide samples agree, stages the server, and connects over the phone's own
  `nc`. No PowerShell, no listener on the PC.
- `root.sh` plus the bind-mount trick for DEFEX: a uid 0 server started through
  a `/system/bin` path, mount detached immediately afterwards.
- Prebuilt static aarch64 binaries, with `SHA256SUMS`.
- `docs/how-it-works.md`: the full derivation, including the two dead ends.

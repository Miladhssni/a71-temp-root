# Roadmap

This is a research repository pinned to one firmware. Most "features" would be
dishonest to promise, so the list below is deliberately short and separates work
that is wanted from work that is out of scope.

## Now (1.0.x)

Documentation and packaging only. The exploit is frozen at 1.0.0.

- [x] Verified, byte-for-byte reproducible build documented and pinned to
      `ubuntu:20.04` / GCC 9.4.0
- [x] `SHA256SUMS` covering all four binaries and `blmap.bin`
- [x] Derivation split into readable pages (architecture, exploit, KASLR,
      offsets, reproduction, troubleshooting, limitations)
- [x] Firmware port request template, so ports start from evidence
- [ ] Fill in the GitHub social preview from [`.github/assets/social-preview.png`](../.github/assets/social-preview.png)

## Next (1.1, wanted)

- [ ] **A POSIX driver.** The only real portability problem in the project.
      `rootshell.cmd` is batch by requirement; a `sh` driver that does the same
      two-sample check, staging, health poll and `nc` handoff would open the
      project to Linux and macOS hosts. It must not weaken the two-sample rule.
- [ ] **A second-run path.** Today a full second exploit in one boot is open;
      the supported answer is a reboot. If a safe re-entry can be characterised,
      document it; otherwise keep saying reboot.
- [ ] **Better failure capture.** `pstore` is empty on this ROM, so a wrong slide
      leaves nothing behind. Any cheap, non-invasive way to record the last
      moments would improve port work. This is research, not a promise.

## Later (no version)

- [ ] Ports to other A71 builds. Each is a separate measurement effort and goes
      through the port-request template. No blanket compatibility is claimed.
- [ ] Ports to other Samsung 4.14 devices with the same `rtmutex` bug. Same
      caveat: offsets and geometry are per image.

## Out of scope, permanently

These are not "not yet" — they conflict with the project's design.

- **Persistence.** No boot image patching, no `su` binary, no surviving a reboot.
- **Bootloader unlock or Knox tripping.** The technique exists to avoid both.
- **Credential patching.** `CONFIG_RKP_KDP=y` makes it panic on this device.
- **A universal root tool.** Every constant is build-specific; pretending
  otherwise would hurt people's phones.
- **Bypassing another person's device security.** The project is for owners and
  authorized testers.

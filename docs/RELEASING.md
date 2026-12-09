# Releasing

## The version contract

A version number here means: *the exploit, the offsets and the prebuilt binaries
for `A715FXXSBDXB1`, as a single tested set.* Do not bump the major version for
a documentation change, and do not cut a release that implies support for a
firmware nobody measured.

| Change | Version |
|---|---|
| docs, templates, CI, no runtime file touched | patch |
| driver behaviour that does not change the exploit (e.g. a POSIX driver added beside the batch one) | minor |
| any change to `l11.c`, `slide.c`, `perfleak.c`, `blmap.bin` or a checked-in binary | major, plus a re-run on the device |

If a new firmware is ever supported, it gets its own release line. It does not
share a version with `A715FXXSBDXB1`.

## Before tagging

1. `sh build.sh clean` and confirm it is warning-free.
2. Rebuild in the pinned image and confirm the four binaries match `SHA256SUMS`
   byte for byte:

   ```sh
   docker run --rm -v "$PWD:/src" a71kbuild sh -c '
     cd /src && sh build.sh clean >/dev/null && sha256sum -c SHA256SUMS'
   ```

   The pinned image is the one in the README (`ubuntu:20.04`, GCC 9.4.0). A
   different toolchain will normally still build working binaries with different
   bytes — that is not a release blocker, but the checksums must be regenerated
   and the change called out.
3. Run `l11 calib` and `l11 stack` on a device, then one full `rootshell.cmd`
   run on a fresh boot. Record the slide, both scores and the attempt count.
4. Update [CHANGELOG.md](../CHANGELOG.md) — move items out of `Unreleased`,
   describe symptoms as well as changes.
5. Regenerate the docs index if pages were added or renamed.

## Tagging

```sh
git tag -a v1.0.0 -m "a71-temp-root 1.0.0 (A715FXXSBDXB1)"
git push origin main --tags
```

Then create the GitHub release from the tag, attach the notes below, and set the
social preview from `.github/assets/social-preview.png` (GitHub does not expose
that through the API; it is a repository setting).

## Release notes: 1.0.0

> **Temporary uid 0 on a stock, locked Galaxy A71 — one boot, nothing flashed.**
>
> A port of the GhostLock `rt_sigreturn` stack-spray technique to the A71's
> shipped 4.14.190 kernel. From an ordinary `adb shell` to `uid=0(root)` in the
> `kernel` domain, no bootloader unlock and no Magisk.
>
> **Supported:** `SM-A715F` (`a71naxx`) on firmware `A715FXXSBDXB1`, kernel
> `4.14.190-27200287-abA715FXXSBDXB1`. Nothing else. Check the three `getprop`
> values in the README before you run it.
>
> **What is inside**
>
> - `l11` — the exploit, four modes, every constant measured from this image
> - `perfleak` + `slide` + `blmap.bin` — blind KASLR recovery over
>   `perf_event_open` callchains, no `su`, no `/proc/iomem`
> - `rootshell.cmd` — driver that refuses to touch the kernel until two
>   independent slide samples agree
> - `root.sh` — uid 0 helper with the DEFEX bind-mount workaround
> - prebuilt static aarch64 binaries, with `SHA256SUMS`, built reproducibly
> - documentation: architecture, exploit stages, KASLR method, offsets,
>   reproduction checklist, troubleshooting, limitations, and the original
>   derivation
>
> **Verified:** write primitive, ashmem fops gateway, `core_pattern` helper and
> the uid 0 shell on a stock locked device; slide cross-checked against root's
> own `/proc/iomem`; all four binaries rebuild byte for byte.
>
> **Not tested:** any other firmware or device, a second full run in one boot,
> daily-driver use.
>
> **Read before running:** a wrong slide is a kernel panic. SELinux is
> permissive for the rest of the boot unless you pass `-e`. Root is visible to
> anything that checks. Research code, no warranty, devices you own only.
>
> MIT licensed.

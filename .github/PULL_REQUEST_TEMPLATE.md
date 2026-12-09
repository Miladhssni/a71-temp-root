## What this changes

One paragraph. If it fixes a failure, describe the symptom, not just the fix —
that is the part nobody can rediscover later.

## Related issue

Fixes #

## Scope check

- [ ] No `OFF_*`, `WAITER_IDX`, `SPRAY_QWORDS`, `WANT_PGOFF`, `KTEXT_LINK` or
      `blmap.bin` change — or a measurement is attached and explained below
- [ ] No change to the two-sample KASLR rule, the SELinux default, or the
      "reboot is the cleanup" design
- [ ] No new dependency on the PC side (no PowerShell, no extra tools)

## How it was tested

- [ ] `sh build.sh clean` is warning-free
- [ ] `sha256sum -c SHA256SUMS` passes, or checksums are updated for a rebuild
- [ ] Run on a real `SM-A715F` / `A715FXXSBDXB1` — say which mode
      (`calib`, `stack`, `shot`, `fops`) and what the phone did
- [ ] `l11.c` / `slide.c` / `perfleak.c` change: the slide, both sample scores
      and the attempt count are pasted below

```
paste driver output here, serial removed
```

## Docs

- [ ] README or docs updated where behaviour changed
- [ ] If a claim is now different, it is marked verified / derived / open
      consistently with `docs/README.md`

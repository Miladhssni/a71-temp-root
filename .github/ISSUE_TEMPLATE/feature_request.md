---
name: Improvement or research suggestion
about: A change that is not a port and not a bug
title: '[IDEA] '
labels: enhancement
assignees: ''
---

## What would improve the project

Describe the problem, the gap, or the question. Examples that fit here:

- a POSIX / Linux driver to replace `rootshell.cmd`
- better recovery when the helper never starts
- a cleaner way to reset the parked process without a reboot
- additional measurement or verification tooling
- documentation corrections that require new evidence

## What it would change

Which files or docs are involved, and whether it touches exploit primitives.
Anything that changes an `OFF_*`, `WAITER_IDX`, `WANT_PGOFF`, `KTEXT_LINK` or
`blmap.bin` needs a measurement attached — see
[docs/OFFSETS.md](https://github.com/Miladhssni/a71-temp-root/blob/main/docs/OFFSETS.md).

## What you already tried

Evidence beats ideas. If you tested something, say what the phone did.

## Scope check

- [ ] This does not claim compatibility with a firmware other than
      `A715FXXSBDXB1` (ports go through the port-request template).
- [ ] This does not weaken a safety check such as the two-sample slide rule.

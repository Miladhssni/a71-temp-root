# Documentation

Start with the README for the practical path. These pages are the long form.

| Page | Read it when |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | you want the components, the flow, and why each piece is shaped the way it is |
| [EXPLOIT.md](EXPLOIT.md) | you want the chain stage by stage, marked verified / derived / open |
| [KASLR.md](KASLR.md) | you want to understand or debug the slide recovery |
| [OFFSETS.md](OFFSETS.md) | you are checking a constant, or considering a port |
| [REPRODUCING.md](REPRODUCING.md) | you are about to run it and want the checklist |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | something failed and you have a message |
| [LIMITATIONS.md](LIMITATIONS.md) | you need to know what was never tested, or you are deciding whether to run it |
| [REFERENCES.md](REFERENCES.md) | you are citing the technique or this port |
| [ROADMAP.md](ROADMAP.md) | you want to know what is planned and what is explicitly out of scope |
| [CHANGELOG.md](../CHANGELOG.md) | you want the version history |
| [RELEASING.md](RELEASING.md) | you are cutting a release |
| [DEVELOPMENT.md](DEVELOPMENT.md) | you are modifying the code |
| [how-it-works.md](how-it-works.md) | you want the original derivation, with panics and dead ends intact |

## Reading order for a newcomer

1. README — what it does, whether your phone qualifies, what happens if it does not.
2. [LIMITATIONS.md](LIMITATIONS.md) — what it does not do, and the safety rules.
3. [REPRODUCING.md](REPRODUCING.md) — the exact environment and the checklist.
4. [ARCHITECTURE.md](ARCHITECTURE.md) — how the parts fit.
5. [EXPLOIT.md](EXPLOIT.md) — the bug and each stage.

## Evidence convention

Where a claim can be checked, the docs mark it:

- **verified** — observed on the device described in [REPRODUCING.md](REPRODUCING.md)
- **derived** — established from the shipped kernel image or its source, not from a live run
- **open** — expected, never exercised

If a statement has no marker, treat it as explanation, not as evidence. The
original derivation in [how-it-works.md](how-it-works.md) is dated and keeps its
own measurements inline.

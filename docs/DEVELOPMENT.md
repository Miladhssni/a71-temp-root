# Development

Everything lives flat in the repository root because `rootshell.cmd` looks for
its assets next to itself. Keep it that way unless you also update the driver.

## Building

You need Docker and nothing else. Create the toolchain image once:

```sh
docker build -t a71kbuild - <<'EOF'
FROM ubuntu:20.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc-aarch64-linux-gnu libc6-dev-arm64-cross ca-certificates && \
    rm -rf /var/lib/apt/lists/*
EOF
```

Then:

```sh
sh build.sh          # normal warnings
sh build.sh clean    # -Werror; the tree is clean today
```

It writes `l11`, `rsh`, `slide` and `perfleak` next to the sources. The flags are
`-O2 -static -fno-pie -no-pie -pthread` (`perfleak` gets the same set without
`-pthread`, because it has no threads and the flag changes its bytes): everything
is pushed to the phone and run there as uid 2000 (or uid 0 for `rsh`), so nothing
may depend on a loader.

`blmap.bin` is generated offline from the kernel image and checked in, so a
runtime run needs neither Python nor the 49 MB image:

```sh
python3 mkblmap.py Image blmap.bin
```

## Testing a change without wrecking the phone

`l11` has four modes, deliberately ordered from harmless to final:

| Mode | What it does | Risk |
|---|---|---|
| `l11 calib` | measures the frame offset, no futex, no spray | none |
| `l11 stack` | full chain plus spray and the D-state window, no consume | low |
| `l11 shot <layout> <victim> <payload>` | the write, manually aimed | you choose the target |
| `l11 fops` | the whole thing: arbitrary R/W, SELinux, helper | the real one |

Start at `calib` after any change to offsets, and do not jump straight to `fops`.

Logs to read afterwards, all on the phone:

```
/data/local/tmp/l11.out     exploit progress, unbuffered once detached
/data/.l11/root-id          the receipt the helper wrote: id, context, enforce
/data/.l11/mnt.err          why the bind mount failed, if it did
```

If the phone reboots on its own during a run, the slide was wrong. That is not a
bug in the run, it is the failure mode described in the README.

## Environment variables `l11` understands

The driver sets the first three. The rest are for experiments.

```
L11_SLIDE=<hex>        runtime _text - link _text, mandatory for most modes
L11_BOOT=1             stock boot: expect a pre-made 0777 dir at /data/.l11
L11_DETACH=1           fork to the background, log to /data/local/tmp/l11.out
L11_ROOT_SH=<path>     install that file as /data/.l11/r and run it
L11_KEEP_PERMISSIVE=1  leave SELinux permissive after the helper starts
L11_HOLD=0             exit instead of parking -- UNSAFE, see below
L11_NODUMP=1           everything except crashing the victim
L11_CORE=<path>        override the helper path written into core_pattern
```

`L11_HOLD=0` makes `l11` exit after the write. It releases a waiter that is
still on the priority-inheritance chain, and the kernel usually dies. Use it
only when you already know the box is coming down.

## Things that silently break on Windows

- **`rootshell.cmd` needs CRLF.** A `.cmd` saved with LF endings still runs but
  mis-parses labels, parenthesised blocks and `%~dp0`.
- **`root.sh`, `nc-run.sh` and `build.sh` need LF.** They are run by `sh` on the
  phone or by bash in the container, where CRLF turns the shebang into an error.
- **`shift` rotates `%0`.** Capture `%~dp0` before the argument loop, or every
  asset path becomes relative to the current directory.

`.gitattributes` pins all of the above. Do not remove those lines.

## The slide cache

`%TEMP%\a71-root\slide.txt` holds `<boot_id> <slide>`. The slide is per boot, so
a cache hit only counts when the boot id matches. `-f` ignores the cache for one
run, which is what you want after a reboot if something looks odd.

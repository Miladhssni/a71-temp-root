#!/bin/sh
# Build every phone-side binary in this directory.
#
# The toolchain lives in a docker image (aarch64-linux-gnu-gcc, static), so this
# works on a clean machine with nothing but docker:
#
#   docker build -t a71kbuild - <<'EOF'
#   FROM ubuntu:20.04
#   ENV DEBIAN_FRONTEND=noninteractive
#   RUN apt-get update && apt-get install -y --no-install-recommends \
#         gcc-aarch64-linux-gnu libc6-dev-arm64-cross ca-certificates && \
#       rm -rf /var/lib/apt/lists/*
#   EOF
#
# That base matters: it ships GCC 9.4.0 / binutils 2.34, and with it the four
# binaries rebuild byte for byte (see SHA256SUMS). A newer toolchain may produce
# working but different bytes, so the checksums would no longer match.
#
# Usage (from anywhere):
#   sh build.sh          # build, normal warnings
#   sh build.sh clean    # same, with -Werror (the tree is clean)
#
# Produces, next to this script:
#   l11       the GhostLock kernel R/W exploit (the deliverable)
#   rsh       the pty root-shell server the exploit starts as uid 0
#   slide     the on-device KASLR scorer (perfleak chains + blmap.bin)
#   perfleak  the unprivileged callchain sampler the slide scorer reads
#
# Notes
#  * -static -fno-pie -no-pie: everything is pushed to /data/local/tmp and run
#    as uid 2000 (l11, slide) or uid 0 (rsh) on a 4.14 bionic system; nothing
#    may depend on the loader.
#  * blmap.bin is generated from the kernel Image by mkblmap.py and checked in,
#    so scoring needs neither the 49 MB Image nor python at run time.
set -eu

here=$(cd "$(dirname "$0")" && { pwd -W 2>/dev/null || pwd; })
flags="-O2 -static -fno-pie -no-pie -pthread -Wall"
# perfleak does not use threads; building it with -pthread changes the binary
# for no reason, so it gets its own flag set.
plainflags="-O2 -static -fno-pie -no-pie -Wall"
[ "${1:-}" = "clean" ] && { flags="$flags -Werror"; plainflags="$plainflags -Werror"; }

docker run --rm -v "$here:/src" a71kbuild bash -lc "
set -e
cd /src
aarch64-linux-gnu-gcc $flags -o /tmp/l11 l11.c
aarch64-linux-gnu-gcc $flags -o /tmp/rsh rsh.c -lutil
aarch64-linux-gnu-gcc $flags -o /tmp/slide slide.c
aarch64-linux-gnu-gcc $plainflags -o /tmp/perfleak perfleak.c
cp /tmp/l11 /tmp/rsh /tmp/slide /tmp/perfleak /src/
ls -l /src/l11 /src/rsh /src/slide /src/perfleak
"

echo "built: $here/{l11,rsh,slide,perfleak}"
echo "run:   $here/rootshell.cmd"

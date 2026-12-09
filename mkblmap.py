"""Generate tools/a71/blmap.bin from the phone's kernel Image.

Every AArch64 `bl` encodes its target as pc + imm26*4.  The slide scorer only
needs (site offset in .text, target offset) for the sites whose target also
lands inside .text, so the 49 MB Image collapses into ~4 MB that can live in the
repo - and the phone can score its own slide without python or the Image.

Usage:  python mkblmap.py <Image> [out.bin]
"""
import struct
import sys

TEXTLEN = 0x1980000          # .text span for this kernel (A715FXXSBDXB1)

src = sys.argv[1] if len(sys.argv) > 1 else "Image"
dst = sys.argv[2] if len(sys.argv) > 2 else "blmap.bin"

img = open(src, "rb").read()
pairs = []
for off in range(0, TEXTLEN, 4):
    w = struct.unpack_from("<I", img, off)[0]
    if (w >> 26) != 0x25:                       # BL opcode
        continue
    imm = w & 0x3FFFFFF
    if imm & 0x2000000:                          # sign-extend imm26
        imm -= 0x4000000
    t = off + imm * 4
    if 0 <= t < TEXTLEN:
        pairs.append((off, t))

pairs.sort()
out = bytearray(b"BLM1")
out += struct.pack("<II", TEXTLEN, len(pairs))
for off, t in pairs:
    out += struct.pack("<II", off, t)
open(dst, "wb").write(out)
print("wrote %s: %d sites, %d bytes" % (dst, len(pairs), len(out)))

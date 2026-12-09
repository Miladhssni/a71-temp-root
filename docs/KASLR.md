# KASLR: finding the slide without root

The exploit needs one number it cannot derive by itself: how far Samsung's
KASLR moved the kernel image this boot.

```
KADDR(offset) = 0xffffff8008080000 + offset + slide
```

Everything in `l11.c` is an offset from `_text`. Without the slide, the first
address-dependent write is a wild write.

## Why the obvious routes are closed

| Route | Why not |
|---|---|
| `/proc/iomem` `Kernel code` | mode `-r--------`, root only |
| `/proc/kallsyms` | addresses masked to 0 for uid 2000 |
| `/sys/kernel/notes`, `kallsyms` in a module | not readable / no module |
| `dmesg` | restricted on this build |

## The route that works: perf callchains **[verified]**

`perf_event_open()` succeeds for uid 2000 on this build with:

```c
a.type        = PERF_TYPE_SOFTWARE;
a.config      = PERF_COUNT_SW_CPU_CLOCK;
a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_CALLCHAIN;
```

The sample records contain **kernel instruction pointers**. `perfleak` collects
those callchains and writes them out; nothing is interpreted on the phone.

The insight that makes it precise: every AArch64 `bl` encodes its destination as

```
target = site + imm26 * 4
```

so a **consecutive frame pair** in a callchain — inner frame = call target,
outer frame = call site + 4 — is a fingerprint of the slide. Score a candidate
slide by how many sampled pairs line up with a real `bl` at the implied site:

```
predicted_site   = frame_outer - 4 - slide
predicted_target = frame_inner     - slide
```

`blmap.bin` is the offline half: every `bl` site in `.text` whose target also
lands in `.text`, packed as `(u32 site, u32 target)` pairs. On this build that is
**494,385 sites over a `.text` of 0x1980000 bytes**, which is why the 49 MB
`Image` collapses to about 4 MB that can live in the repository.

## Why one sample is not enough

A wrong slide still lands *some* pair on a `bl` by chance — roughly one pair in
sixteen. Measured on this phone, with about 3,300 observed pairs:

| candidate | score | note |
|---|---|---|
| true slide | ~1,700–2,100 | ~54 % of pairs |
| best wrong slide | 300–400 | ~6–12 %, pure noise |

An absolute floor of 200 was therefore useless: noise cleared it. The scorer now
requires both

```c
score  >= max(600, 30 % of observed pairs)
score  / runner_up >= 3.0
```

and the **driver refuses to proceed until two independent `perfleak` runs agree**
on the same slide, up to 8 attempts.

## Validation against ground truth

Independent confirmation from `root`'s own `/proc/iomem`, on a boot where the
scorer had already spoken:

```
slide from perf   : 0xb8000   (score 1973, then 1822)
  80138000-826b7fff : Kernel code   ->  0x80138000 - 0x80080000 = 0xb8000
```

Two samples, same answer, and the kernel disagrees with nobody.

## When it goes wrong: a hard reset, not a miss

This is the most important operational fact in the project.

`mode_fops()` writes a pointer into `ashmem_misc.fops` at `KADDR(0x2d98d30)`.
With the wrong slide, that write lands on live kernel data. There is no read-first
check available, because arbitrary read only exists *after* that write. The phone
dies instantly:

```
error: closed
device '<serial>' not found   (× 8)
```

On the recorded run the phone came back with `uptime 87`, an **empty
`/sys/fs/pstore`**, and the receipt from the previous boot — the kernel died
before the root script ever ran.

That is why `-slide` is an expert override, not a shortcut, and why the driver
spends a minute on sampling before it touches anything.

## Slide lifetime

The slide is per boot. `/proc/sys/kernel/random/boot_id` identifies the boot, and
the driver caches `boot_id → slide` in `%TEMP%\a71-root\slide.txt`. A cache hit is
only used when the boot id matches; `-f` ignores the cache for one run.

The kernel command line says `nokaslr`, and it is wrong: Samsung's own
`kaslr_early_init` path still randomises the image every boot.

## Operating `perfleak` and `slide` by hand

Both are unprivileged and write nothing — they are safe to run on their own:

```sh
adb push perfleak slide blmap.bin /data/local/tmp/
adb shell 'cd /data/local/tmp && chmod 755 perfleak slide &&
           CHAINS=1 ./perfleak > chains.txt &&
           ./slide chains.txt blmap.bin'
```

Output is one machine-readable line:

```
SLIDE 0x130000 score=1689 runner_up=0x91000 score=344 margin=4.9
```

or a refusal, which is the correct answer when the phone is too busy to sample:

```
SLIDE too-weak best=0x… score=… need=… of … pairs
```

`CHAINS` is the number of chains to keep — `1` is what the driver uses and is
enough for a confident score; raising it slows the run without changing the
answer.

## Files

| File | Role |
|---|---|
| `perfleak.c` | samples `perf_event_open` callchains, prints them |
| `slide.c` | scores all candidates against `blmap.bin` |
| `mkblmap.py` | builds `blmap.bin` from a kernel `Image` |
| `blmap.bin` | the precomputed `bl` map for this firmware |

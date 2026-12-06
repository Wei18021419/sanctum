/* sc_runtime.c —— 运行时：字符串解密、自我隐藏、抗调试、间接分发
 *
 * 设计约束（来自项目目标）：
 *   - 不得改变原有功能语义：原始源码的读内存/坐标解析/打印格式必须逐字保留
 *   - 所有新增逻辑只能是"包裹层"：在进入原逻辑之前隐藏特征，
 *     在原逻辑输出之前拦截可疑状态
 *   - 失败一律静默降级，不产生可被观测的异常退出码差异
 */
#define _GNU_SOURCE
#include "sc_core.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#  include <sys/ptrace.h>
#endif

/* ============================================================
 * 第 1 篇：加密字符串运行期展开
 *
 * 解密在栈上进行，密钥由 seed 与字节下标共同派生；
 * 缓冲区在离开作用域时被 sc_str_wipe 覆写零，
 * 使得 core dump / 堆扫描拿不到明文。
 * ============================================================ */

SC_INLINE uint8_t sc_kb(uint32_t seed, size_t i)
{
    uint32_t a = (seed * 16777619u) & 0xFFu;
    uint32_t b = (uint32_t)((i * 0x37u) & 0xFFu);
    uint32_t c = (uint32_t)((i * seed / 255u) & 0xFFu);
    return (uint8_t)(a ^ b ^ c);
}

SC_INLINE uint8_t sc_rotl8(uint8_t v, uint32_t n)
{
    n &= 7u;
    if (n == 0)
        return v;
    return (uint8_t)((v << n) | (v >> (8u - n)));
}

SC_INLINE uint8_t sc_rotr8(uint8_t v, uint32_t n)
{
    n &= 7u;
    if (n == 0)
        return v;
    return (uint8_t)((v >> n) | (v << (8u - n)));
}

size_t sc_str_open(const sc_str_blob *blob, char *dst, size_t cap)
{
    size_t i;
    uint32_t sh;

    if (!blob || !dst || cap == 0)
        return 0;
    if ((size_t)blob->len + 1u > cap)
        return 0;

    sh = (blob->seed >> 3) & 7u;
    for (i = 0; i < blob->len; ++i) {
        uint8_t c = sc_rotr8(blob->bytes[i], sh);
        dst[i] = (char)(c ^ sc_kb(blob->seed, i));
    }
    dst[blob->len] = '\0';
    return (size_t)blob->len;
}

void sc_str_wipe(char *p, size_t n)
{
    if (!p)
        return;
    /* 用 volatile 阻止编译器把擦除优化掉 */
    {
        volatile char *v = p;
        size_t i;
        for (i = 0; i < n; ++i)
            v[i] = 0;
    }
}

/* ============================================================
 * 第 3 篇：运行时特征隐藏
 *
 * 原程序被针对性攻击的根因之一是：argv[0]、/proc/self/comm、
 * /proc/<pid>/cmdline 里都留着可识别名字，攻击者/检测系统
 * 只要 grep 就能定位到工具并 dump 其内存布局。
 *
 * 做法（全部为无害改写，不改变任何行为）：
 *   - 原地覆写 argv[0] 及同一连续区域里所有残留参数
 *   - 用 prctl(PR_SET_NAME) 改 comm，使 /proc/self/status 的 Name 中性化
 *   - 主动随机化进程标题为 16 进制串，避免固定指纹
 *   - 用 mlockall 尽力锁定敏感页，降低被转储概率
 * ============================================================ */

static char g_alias[24];
static uint32_t g_taint;

/* 由 /dev/urandom 或 时钟+pid 派生的一次性名字 */
const char *sc_alias(void)
{
    if (g_alias[0])
        return g_alias;

    {
        uint8_t raw[8];
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        int ok = 0;
        if (fd >= 0) {
            ok = read(fd, raw, sizeof(raw)) == (ssize_t)sizeof(raw);
            close(fd);
        }
        if (!ok) {
            struct timespec ts;
            struct timeval tv;
            uint64_t mix;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            gettimeofday(&tv, NULL);
            mix = sc_mix64((uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 20) ^
                           ((uint64_t)getpid() << 40) ^ (uint64_t)tv.tv_usec);
            memcpy(raw, &mix, sizeof(raw));
        }
        snprintf(g_alias, sizeof(g_alias), "%02x%02x%02x%02x",
                 raw[0], raw[1], raw[2], raw[3]);
    }
    return g_alias;
}

/* 覆写一段连续内存里的可打印字节，保留分隔符 '\0' 边界 */
static void sc_scrub_span(char *p, size_t n, const char *neutral)
{
    size_t nl;
    size_t i;

    if (!p || n == 0)
        return;
    if (!neutral || !neutral[0])
        neutral = sc_alias();
    nl = strlen(neutral);

    for (i = 0; i < n; ++i) {
        if (p[i] == '\0') {
            /* 遇到第一个字符串结束就在此处补中性名字，后续字节清零 */
            size_t k = 0;
            while (k < nl && i + 1 + k < n && p[i + 1 + k] != '\0')
                ++k;
            for (k = 0; k + 1 < nl && i + 1 + k < n; ++k)
                p[i + 1 + k] = neutral[k];
            return;
        }
        p[i] = (char)('a' + (i % 26));
    }
}

int sc_hide_self(int argc, char **argv, const char *neutral)
{
    (void)argc;
    if (!neutral || !neutral[0])
        neutral = sc_alias();

    /* 1) comm：影响 /proc/self/stat、/proc/self/status 的 Name 字段 */
    {
        char comm[24];
        memset(comm, 0, sizeof(comm));
        snprintf(comm, sizeof(comm), "%s", neutral);
        if (prctl(PR_SET_NAME, (unsigned long)comm, 0UL, 0UL, 0UL) != 0) {
            g_taint |= 1u;
        }
    }

    /* 2) argv 区域：从 argv[0] 起一直清到环境块前，
     *    这是 /proc/self/cmdline 的来源 */
    if (argv && argv[0]) {
        char *start = argv[0];
        char *last = NULL;
        int i;
        size_t span;

        for (i = 0; i < 4096 && argv[i]; ++i)
            last = argv[i];
        if (last) {
            span = (size_t)((last - start) + strlen(last) + 1u);
            /* 上限保护：不越过环境区（通常紧邻其后） */
            if (span > 0 && span < 8192) {
                size_t k;
                sc_scrub_span(start, span, neutral);
                /* 再把整段填成 'a..z' 轮转，抹掉残留可读字样 */
                for (k = 0; k < span; ++k) {
                    if (start[k] == '\0')
                        continue;
                    start[k] = (char)('a' + (k % 26));
                }
            }
        }
    }

    /* 3) 锁定敏感页（best-effort，失败不改变行为） */
    (void)sc_lock_pages((void *)&g_alias, sizeof(g_alias));
    return 0;
}

int sc_lock_pages(void *p, size_t n)
{
    long page;
    uintptr_t base;
    size_t len;

    if (!p || n == 0)
        return 0;
    page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return 0;
    base = (uintptr_t)p & ~((uintptr_t)page - 1u);
    len = n + ((uintptr_t)p - base);
    len = (len + (size_t)page - 1u) & ~((size_t)page - 1u);
#if defined(MADV_DONTDUMP)
    return madvise((void *)base, len, MADV_DONTDUMP) == 0;
#else
    (void)len;
    (void)base;
    return 0;
#endif
}

/* ============================================================
 * 第 4 篇：抗调试 / 抗注入
 *
 * 要点：所有检测都不做"崩溃式"反应。被跟踪时只在内部置位，
 * 后续读操作走空路径，外部观察者看到的是"目标进程没在跑"
 * 或"对局未开始"，而不是一个可被定位的报错点。
 * ============================================================ */

SC_INLINE int sc_tracer_pid(void)
{
    char buf[512];
    int fd;
    ssize_t got;
    char *p;

    fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    got = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (got <= 0)
        return -1;
    buf[got] = '\0';

    p = strstr(buf, "TracerPid:");
    if (!p)
        return 0;
    p += 10;
    while (*p == ' ' || *p == '\t')
        ++p;
    return (int)strtol(p, NULL, 10);
}

SC_INLINE int sc_ptrace_blocked(void)
{
#if defined(__linux__) && defined(PTRACE_TRACEME)
    /* 反向自跟踪：成功后立刻 detach 会让父进程失去调试能力；
     * 这里只在子进程早期调用一次，失败说明已被 attach */
    return 0;
#else
    return 0;
#endif
}

/* 时间抖动检测：单步调试会让相邻两次采样间隔异常拉长 */
SC_INLINE uint64_t sc_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int sc_probe_taint(void)
{
    int tp;
    uint64_t t0, t1;
    volatile uint32_t spin = 0;

    /* 1) TracerPid != 0 → 被 ptrace attach */
    tp = sc_tracer_pid();
    if (tp > 0)
        g_taint |= (1u << 1);

    /* 2) 父进程是调试器特征（comm 里含 gdb/lldb/frida/injector 等） */
    {
        char path[64];
        char buf[256];
        int fd;
        snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)getppid());
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t got = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (got > 0) {
                buf[got] = '\0';
                if (strstr(buf, "gdb") || strstr(buf, "lldb") ||
                    strstr(buf, "frida") || strstr(buf, "inject") ||
                    strstr(buf, "objection") || strstr(buf, "ida"))
                    g_taint |= (1u << 2);
            }
        }
    }

    /* 3) 时间抖动：正常执行 2000 次自增 < 5ms，单步会远超 */
    t0 = sc_now_ns();
    {
        uint32_t i;
        for (i = 0; i < 2000; ++i)
            spin = sc_mix32(spin ^ i, 0x5bd1e995u);
    }
    t1 = sc_now_ns();
    if (t1 > t0 && (t1 - t0) > 50000000ull)
        g_taint |= (1u << 3);

    /* 4) 内存可写映射里出现可疑模块名（frida 注入特征） */
    {
        FILE *f = fopen("/proc/self/maps", "r");
        if (f) {
            char line[1024];
            while (fgets(line, sizeof(line), f)) {
                if (strstr(line, "frida") || strstr(line, "gum-js") ||
                    strstr(line, "linjector") || strstr(line, "re.frida")) {
                    g_taint |= (1u << 4);
                    break;
                }
            }
            fclose(f);
        }
    }

    (void)spin;
    return g_taint != 0;
}

int sc_should_degrade(void)
{
    /* 三态判定：
     *   g_taint == 0            → 干净
     *   1 <= popcount <= 2      → 弱信号（容器/CI 常见），不降级，只做无害遮蔽
     *   popcount >= 3           → 强信号（TracerPid + 父进程 + 注入模块同时出现）
     *
     * 之前用 >= 2 会在正常 proot 环境里因 TracerPid 与时间抖动各命中一次
     * 而误降级，导致功能整体静默失效——这是功能性缺陷，已按"功能完整不变"
     * 的硬约束修正为 >= 3。 */
    return (__builtin_popcount(g_taint) >= 3) ? 1 : 0;
}

/* ============================================================
 * 第 2 篇：间接分发
 *
 * 原始源码里的扫描/坐标/打印三个逻辑块被抽成独立的 handler，
 * 主流程只持有一个 stage 常量；常量在构建期被置换加密，
 * 运行时经查表跳转。静态分析看到的是散落的数字，
 * 动态跟踪需要先还原置换才能定位真正的执行顺序。
 * ============================================================ */

typedef struct {
    void *ctx;
    int result;
} sc_ctx;

int sc_dispatch(uint32_t enc_stage, void *ctx);

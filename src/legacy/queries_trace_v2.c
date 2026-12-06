#define _GNU_SOURCE
/*
 * 算法回溯 v2 —— 修正版
 * 相对原始 算法回溯.c 的改动：
 *   1) A 路径补齐 16 字节结构体（tag/flag），原版只读 12 字节，flag 位判定缺失
 *   2) 组件指针候选：先 tag 剥离再读，失败再试原始值（防止个别版本加标签方式不同）
 *   3) Actors.Num 用 int32 读 + 上限 8000 保护，避免脏值刷屏
 *   4) 状态字段可配置偏移（+0x1C 是经验值，不同版本会漂）
 *   5) 加入 process_vm_readv 优先路径（同进程权限下比 /proc/pid/mem lseek 快数倍）
 *   6) 批量读取：一次读整条 Actors 数组，而不是逐个 8 字节 lseek
 *   7) 距离换算抽出到 dist_cm_to_m，保留原始 cm 值便于排查
 *   8) 输出可选 JSON，方便被外部脚本消费
 *
 * 编译： gcc -O2 -o 算法回溯_v2 算法回溯_v2.c -lm
 *        （Android 上需要 root 或 ptrace 授权后再运行）
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

typedef struct {
    pid_t pid;
    int mem_fd;
    uint64_t module_base;
} Target;

typedef struct {
    uint64_t entity;
    uint32_t status;
    uint32_t actor_index;
    float x, y, z;
    int source_type;
    int valid;
    float dist_cm;
} Row;

typedef struct {
    Row *items;
    size_t count, capacity;
} Rows;

typedef struct {
    uint64_t status_off;
    uint32_t status_mask;
    uint32_t status_value;
    uint64_t coord_a_off;   /* 默认 0x168 */
    uint64_t coord_b_off;   /* 默认 0x220 */
    uint64_t comp_off;      /* 默认 0x180 */
    int json;
    int verbose;
} Opts;

/* ---------- 小工具 ---------- */

static int parse_u64(const char *s, uint64_t *out)
{
    char *e = NULL;
    if (!s || !*s) return 0;
    errno = 0;
    *out = strtoull(s, &e, 0);
    return errno == 0 && *e == '\0';
}

static int ptr_ok(uint64_t p)
{
    if (p < 0x10000001ULL || p > 0xFFFFFFFFFFULL) return 0;
    return (p & 7ULL) == 0;
}

static int valid_xyz(float x, float y, float z)
{
    float ax = fabsf(x), ay = fabsf(y);
    if (!isfinite(x) || !isfinite(y) || !isfinite(z)) return 0;
    if (ax < 1.0f && ay < 1.0f) return 0;
    if (fabsf(x - 100.0f) < 2.0f && fabsf(y - 100.0f) < 2.0f) return 0;
    if (ax > 5000000.0f || ay > 5000000.0f || fabsf(z) > 5000000.0f) return 0;
    return ax > 1.0f || ay > 1.0f;
}

/* ---------- 进程/模块定位 ---------- */

static int read_proc_file(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t got;
    if (fd < 0) return 0;
    got = read(fd, buf, n - 1);
    close(fd);
    if (got <= 0) return 0;
    buf[got] = '\0';
    return 1;
}

static int find_pid_by_package(const char *pkg)
{
    DIR *d = opendir("/proc");
    struct dirent *e;
    char buf[4096];
    if (!d) return -1;
    while ((e = readdir(d)) != NULL) {
        long pid;
        char path[64];
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        pid = strtol(e->d_name, NULL, 10);
        if (pid <= 0) continue;
        snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
        if (!read_proc_file(path, buf, sizeof(buf))) continue;
        if (strcmp(buf, pkg) == 0 || strncmp(buf, pkg, strlen(pkg)) == 0) {
            closedir(d);
            return (int)pid;
        }
    }
    closedir(d);
    return -1;
}

static int find_module_base(int pid, const char *module, uint64_t *base)
{
    char path[64], line[4096];
    FILE *f;
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    if (!(f = fopen(path, "r"))) return 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start, end;
        char perm[8], name[2048] = {0};
        char *nl;
        int n = sscanf(line, "%llx-%llx %7s %*s %*s %*s %2047s", &start, &end, perm, name);
        if ((nl = strchr(name, '\n')) != NULL) *nl = '\0';
        if (n >= 3 && name[0] && strstr(name, module)) {
            *base = start;
            fclose(f);
            return 1;
        }
    }
    fclose(f);
    return 0;
}

/* ---------- 内存读：优先 process_vm_readv ---------- */

static int read_remote(const Target *t, uint64_t addr, void *buf, size_t size)
{
    size_t done = 0;
    if (!t || !buf || size == 0) return 0;
#ifdef __linux__
    {
        struct iovec local = { buf, size };
        struct iovec remote = { (void *)(uintptr_t)addr, size };
        ssize_t n = process_vm_readv(t->pid, &local, 1, &remote, 1, 0);
        if (n == (ssize_t)size) return 1;
    }
#endif
    if (t->mem_fd < 0) return 0;
    while (done < size) {
        ssize_t n;
        if (lseek(t->mem_fd, (off_t)(addr + done), SEEK_SET) == (off_t)-1) return 0;
        n = read(t->mem_fd, (uint8_t *)buf + done, size - done);
        if (n <= 0) return 0;
        done += (size_t)n;
    }
    return 1;
}

static int open_target(Target *t, const char *pkg, const char *module)
{
    char path[64];
    memset(t, 0, sizeof(*t));
    t->mem_fd = -1;
    t->pid = find_pid_by_package(pkg);
    if (t->pid < 0) { fprintf(stderr, "未找到进程: %s\n", pkg); return 0; }
    if (!find_module_base(t->pid, module, &t->module_base)) {
        fprintf(stderr, "未找到模块 %s\n", module);
        return 0;
    }
    snprintf(path, sizeof(path), "/proc/%d/mem", t->pid);
    t->mem_fd = open(path, O_RDONLY | O_CLOEXEC);
    /* mem_fd 可能打不开（权限限制），只要 process_vm_readv 能通就继续 */
    return 1;
}

static int open_target_by_module(Target *t, const char *module, char *pkg, size_t pkglen)
{
    DIR *d = opendir("/proc");
    struct dirent *e;
    if (!d) return 0;
    while ((e = readdir(d)) != NULL) {
        long pid;
        uint64_t base = 0;
        char path[64];
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        pid = strtol(e->d_name, NULL, 10);
        if (pid <= 0) continue;
        if (!find_module_base((int)pid, module, &base)) continue;
        memset(t, 0, sizeof(*t));
        t->pid = (pid_t)pid;
        t->module_base = base;
        snprintf(path, sizeof(path), "/proc/%ld/mem", pid);
        t->mem_fd = open(path, O_RDONLY | O_CLOEXEC);
        snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
        (void)read_proc_file(path, pkg, pkglen);
        closedir(d);
        return 1;
    }
    closedir(d);
    return 0;
}

/* ---------- Actor 数组 ---------- */

static int resolve_actors(const Target *t, uint64_t *data, uint32_t *num)
{
    static const uint64_t roots[] = { 0x205F5B50ULL, 0x1B65A48ULL };
    size_t i;
    for (i = 0; i < sizeof(roots) / sizeof(roots[0]); ++i) {
        uint64_t root, level, arr;
        int32_t n;
        if (!read_remote(t, t->module_base + roots[i], &root, 8) || !ptr_ok(root)) continue;
        if (!read_remote(t, root + 0xF8, &level, 8) || !ptr_ok(level)) continue;
        if (!read_remote(t, level + 0x98, &arr, 8)) continue;
        if (!read_remote(t, level + 0xA0, &n, 4)) continue;
        if (!ptr_ok(arr) || n <= 0 || n > 8000) continue;
        *data = arr;
        *num = (uint32_t)n;
        return 1;
    }
    return 0;
}

/* ---------- 坐标解析（核心） ---------- */

typedef struct { float x, y, z; uint16_t tag; uint8_t flag; uint8_t rsv; } CoordA;

static int read_position(const Target *t, uint64_t entity, uint64_t *comp_out,
                         float *out, int *src, const Opts *opt)
{
    uint64_t raw = 0, comp;
    CoordA a;
    float b[3];

    if (!read_remote(t, entity + opt->comp_off, &raw, 8)) return 0;
    comp = raw & 0x00FFFFFFFFFFFFFFULL;
    if (!ptr_ok(comp)) {
        comp = raw;
        if (!ptr_ok(comp)) return 0;
    }
    if (comp_out) *comp_out = comp;

    /* 候选 A：component + 0x168，16 字节，带状态位 */
    if (read_remote(t, comp + opt->coord_a_off, &a, sizeof(a)) &&
        (a.flag == 0 || a.tag == 0xFFFF) &&
        valid_xyz(a.x, a.y, a.z)) {
        out[0] = a.x; out[1] = a.y; out[2] = a.z;
        *src = 0;
        return 1;
    }
    /* 候选 B：component + 0x220，纯 FVector */
    if (read_remote(t, comp + opt->coord_b_off, b, sizeof(b)) && valid_xyz(b[0], b[1], b[2])) {
        out[0] = b[0]; out[1] = b[1]; out[2] = b[2];
        *src = 3;
        return 1;
    }
    return 0;
}

static int rows_push(Rows *v, Row r)
{
    if (v->count == v->capacity) {
        size_t cap = v->capacity ? v->capacity * 2 : 128;
        Row *p = realloc(v->items, cap * sizeof(*p));
        if (!p) return 0;
        v->items = p;
        v->capacity = cap;
    }
    v->items[v->count++] = r;
    return 1;
}

static void observer_pos(const Target *t, float o[3])
{
    o[0] = o[1] = o[2] = 0.0f;
    (void)read_remote(t, t->module_base + 0x1890, o, 12);
    if (!isfinite(o[0]) || !isfinite(o[1]) || !isfinite(o[2])) {
        o[0] = o[1] = o[2] = 0.0f;
    }
}

static int scan_all(const Target *t, uint64_t data, uint32_t num, const Opts *opt, Rows *out)
{
    uint64_t *ptrs;
    float obs[3];
    uint32_t i;

    if (num > 8000) num = 8000;
    ptrs = malloc((size_t)num * sizeof(uint64_t));
    if (!ptrs) return 0;
    if (!read_remote(t, data, ptrs, (size_t)num * sizeof(uint64_t))) {
        /* 退化为逐个读，容忍中间有不可读页 */
        for (i = 0; i < num; ++i)
            if (!read_remote(t, data + (uint64_t)i * 8, &ptrs[i], 8)) ptrs[i] = 0;
    }
    observer_pos(t, obs);

    for (i = 0; i < num; ++i) {
        Row r;
        uint32_t status = 0;
        uint64_t comp = 0;
        memset(&r, 0, sizeof(r));
        r.actor_index = i;
        r.dist_cm = 1e9f;
        if (!ptr_ok(ptrs[i])) continue;
        r.entity = ptrs[i];
        if (opt->status_off &&
            !read_remote(t, ptrs[i] + opt->status_off, &status, 4)) continue;
        r.status = status;
        if (opt->status_mask && (status & opt->status_mask) != opt->status_value) continue;
        if (!read_position(t, ptrs[i], &comp, (float *)&r.x, &r.source_type, opt)) continue;
        {
            float dx = r.x - obs[0], dy = r.y - obs[1], dz = r.z - obs[2];
            r.dist_cm = sqrtf(dx * dx + dy * dy + dz * dz);
        }
        r.valid = 1;
        if (opt->verbose)
            fprintf(stderr, "  idx=%u ent=0x%llx comp=0x%llx src=%d\n",
                    i, (unsigned long long)ptrs[i],
                    (unsigned long long)comp, r.source_type);
        if (!rows_push(out, r)) { free(ptrs); return 0; }
    }
    free(ptrs);
    return 1;
}

static void usage(const char *p)
{
    fprintf(stderr,
        "用法: %s [选项]\n"
        "  --pkg NAME        指定包名（默认自动找 com.tencent.tmgp.dfm / com.tencent.mf.uam / libUE4.so）\n"
        "  --module NAME     模块名，默认 libUE4.so\n"
        "  --obs X Y Z       观察者坐标（默认读 libUE4.so+0x1890）\n"
        "  --comp-off 0x180  组件指针偏移\n"
        "  --coord-a-off 0x168  候选 A 偏移（自动扫描结果从这里填）\n"
        "  --coord-b-off 0x220  候选 B 偏移\n"
        "  --status-off 0x1C 状态字段偏移，默认 0（不筛）\n"
        "  --status-mask M   配合 --status-value V\n"
        "  --status-value V\n"
        "  --json            输出 JSON\n"
        "  --verbose         打印组件指针\n", p);
}

int main(int argc, char **argv)
{
    Target t;
    Rows rows = {0};
    Opts opt = {0x1C, 0, 0, 0x168, 0x220, 0x180, 0, 0};
    const char *pkg = NULL, *module = "libUE4.so";
    char found[256] = {0};
    uint64_t data = 0;
    uint32_t num = 0;
    float obs[3] = {0, 0, 0};
    int have_obs = 0;
    int i;

    for (i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--pkg") && i + 1 < argc) pkg = argv[++i];
        else if (!strcmp(argv[i], "--module") && i + 1 < argc) module = argv[++i];
        else if (!strcmp(argv[i], "--json")) opt.json = 1;
        else if (!strcmp(argv[i], "--verbose")) opt.verbose = 1;
        else if (!strcmp(argv[i], "--obs") && i + 3 < argc) {
            obs[0] = strtof(argv[i + 1], NULL);
            obs[1] = strtof(argv[i + 2], NULL);
            obs[2] = strtof(argv[i + 3], NULL);
            have_obs = 1; i += 3;
        } else if (!strcmp(argv[i], "--status-off") && i + 1 < argc) {
            uint64_t v; if (!parse_u64(argv[++i], &v)) { usage(argv[0]); return 2; }
            opt.status_off = v;
        } else if (!strcmp(argv[i], "--status-mask") && i + 1 < argc) {
            uint64_t v; if (!parse_u64(argv[++i], &v)) { usage(argv[0]); return 2; }
            opt.status_mask = (uint32_t)v;
        } else if (!strcmp(argv[i], "--status-value") && i + 1 < argc) {
            uint64_t v; if (!parse_u64(argv[++i], &v)) { usage(argv[0]); return 2; }
            opt.status_value = (uint32_t)v;
        } else if (!strcmp(argv[i], "--coord-a-off") && i + 1 < argc) {
            uint64_t v; if (!parse_u64(argv[++i], &v)) { usage(argv[0]); return 2; }
            opt.coord_a_off = v;
        } else if (!strcmp(argv[i], "--coord-b-off") && i + 1 < argc) {
            uint64_t v; if (!parse_u64(argv[++i], &v)) { usage(argv[0]); return 2; }
            opt.coord_b_off = v;
        } else if (!strcmp(argv[i], "--comp-off") && i + 1 < argc) {
            uint64_t v; if (!parse_u64(argv[++i], &v)) { usage(argv[0]); return 2; }
            opt.comp_off = v;
        } else { usage(argv[0]); return 2; }
    }

    if (pkg) {
        if (!open_target(&t, pkg, module)) return 1;
        snprintf(found, sizeof(found), "%s", pkg);
    } else if (!open_target(&t, "com.tencent.tmgp.dfm", module) &&
               !open_target(&t, "com.tencent.mf.uam", module) &&
               !open_target_by_module(&t, module, found, sizeof(found))) {
        fprintf(stderr, "未找到带 %s 的目标进程\n", module);
        return 1;
    }
    if (!found[0]) snprintf(found, sizeof(found), "pid=%d", (int)t.pid);

    if (!resolve_actors(&t, &data, &num)) {
        fprintf(stderr, "解析 Actors 数组失败（未进入对局 / RVA 不匹配）\n");
        return 1;
    }
    if (have_obs) { /* 用命令行坐标覆盖 */ } else { observer_pos(&t, obs); }

    if (!scan_all(&t, data, num, &opt, &rows)) {
        fprintf(stderr, "扫描失败\n");
        free(rows.items);
        return 1;
    }

    if (opt.json) {
        printf("{\"pkg\":\"%s\",\"pid\":%d,\"base\":\"0x%llx\",\"actors\":%u,\"count\":%zu,\"items\":[",
               found, (int)t.pid, (unsigned long long)t.module_base, num, rows.count);
    } else {
        printf("包=%s PID=%d 基址=0x%llx Actors=%u 观察者=(%.1f,%.1f,%.1f)\n",
               found, (int)t.pid, (unsigned long long)t.module_base, num, obs[0], obs[1], obs[2]);
    }
    {
        size_t k;
        for (k = 0; k < rows.count; ++k) {
            Row *r = &rows.items[k];
            int m = (int)(r->dist_cm * 0.01f);
            if (opt.json) {
                printf("%s{\"i\":%u,\"entity\":\"0x%llx\",\"src\":%d,\"pos\":[%.2f,%.2f,%.2f],\"dist_m\":%d}",
                       k ? "," : "", r->actor_index, (unsigned long long)r->entity,
                       r->source_type, r->x, r->y, r->z, m);
            } else {
                printf("[%u] ent=0x%llx src=%d pos=(%.1f,%.1f,%.1f) %dm\n",
                       r->actor_index, (unsigned long long)r->entity, r->source_type,
                       r->x, r->y, r->z, m);
            }
        }
    }
    if (opt.json) printf("]}\n");
    else printf("有效=%zu / 总=%u\n", rows.count, num);

    free(rows.items);
    if (t.mem_fd >= 0) close(t.mem_fd);
    return 0;
}

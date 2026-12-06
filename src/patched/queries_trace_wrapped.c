/* 自动生成：sc_wrap.py —— 原算法语义不变，仅字面量加密标记 */
#include "sc_blobs.h"
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

typedef struct {
    int pid;
    int mem_fd;
    uint64_t module_base;
} Target;

typedef struct {
    uint64_t entity;
    uint32_t status;
    uint32_t actor_index;
    uint8_t raw[64];
} EntityRecord;

typedef struct {
    EntityRecord *items;
    size_t count;
    size_t capacity;
} RecordVector;

typedef struct {
    float x;
    float y;
    float z;
    int source_type;
    int valid;
    int distance_m;
} CoordinateResult;

static void usage(const char *program)
{
    fprintf(stderr,
        SCXXXsc_s_0049_00("用法: %s <包名> <Actors.Data> <Actors.Num> [模块名] [观察者X 观察者Y 观察者Z]\n示例: %s com.tencent.tmgp.dfm 0x123456789 128 libUE4.so 0 0 0\nActors.Data/Actors.Num 是运行时从 ULevel/Actors 解析出的值，不是固定 libUE4.so RVA。\n"),
        program, program);
}

static int parse_u64(const char *text, uint64_t *value)
{
    char *end = NULL;
    unsigned long long parsed;
    if (!text || !value || text[0] == '\0')
        return 0;
    errno = 0;
    parsed = strtoull(text, &end, 0);
    if (errno != 0 || end == text || *end != '\0')
        return 0;
    *value = (uint64_t)parsed;
    return 1;
}

static int parse_float(const char *text, float *value)
{
    char *end = NULL;
    float parsed;
    if (!text || !value || text[0] == '\0')
        return 0;
    errno = 0;
    parsed = strtof(text, &end);
    if (errno != 0 || end == text || *end != '\0')
        return 0;
    *value = parsed;
    return 1;
}

static int read_proc_file(const char *path, char *buffer, size_t size)
{
    int fd;
    ssize_t got;
    if (!path || !buffer || size < 2)
        return 0;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    got = read(fd, buffer, size - 1);
    close(fd);
    if (got <= 0)
        return 0;
    buffer[got] = '\0';
    return 1;
}

static int find_pid_by_package(const char *package)
{
    DIR *dir;
    struct dirent *entry;
    if (!package)
        return -1;
    dir = opendir(SCXXXsc_s_0104_00("/proc"));
    if (!dir)
        return -1;
    while ((entry = readdir(dir)) != NULL) {
        char *end = NULL;
        long pid_long;
        char path[128];
        char cmdline[4096];
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
            continue;
        errno = 0;
        pid_long = strtol(entry->d_name, &end, 10);
        if (errno != 0 || end == entry->d_name || *end != '\0' || pid_long <= 0)
            continue;
        snprintf(path, sizeof(path), SCXXXsc_s_0118_00("/proc/%ld/cmdline"), pid_long);
        if (!read_proc_file(path, cmdline, sizeof(cmdline)))
            continue;
        if (strcmp(cmdline, package) == 0 ||
            strncmp(cmdline, package, strlen(package)) == 0) {
            closedir(dir);
            return (int)pid_long;
        }
    }
    closedir(dir);
    return -1;
}

static int find_module_base(int pid, const char *module, uint64_t *base)
{
    char path[128];
    FILE *maps;
    char line[4096];
    if (pid <= 0 || !module || !base)
        return 0;
    snprintf(path, sizeof(path), SCXXXsc_s_0138_00("/proc/%d/maps"), pid);
    maps = fopen(path, SCXXXsc_s_0139_00("r"));
    if (!maps)
        return 0;
    while (fgets(line, sizeof(line), maps)) {
        unsigned long long start;
        unsigned long long end;
        char permissions[8];
        char pathname[2048] = {0};
        int fields;
        fields = sscanf(line, SCXXXsc_s_0148_00("%llx-%llx %7s %*s %*s %*s %2047s"),
                        &start, &end, permissions, pathname);
        if (fields >= 3 && strstr(pathname, module) != NULL) {
            *base = (uint64_t)start;
            fclose(maps);
            return 1;
        }
    }
    fclose(maps);
    return 0;
}

static int open_target(Target *target, const char *package, const char *module)
{
    char path[128];
    if (!target || !package || !module)
        return 0;
    memset(target, 0, sizeof(*target));
    target->mem_fd = -1;
    target->pid = find_pid_by_package(package);
    if (target->pid < 0) {
        fprintf(stderr, SCXXXsc_s_0169_00("未找到目标包名: %s\n"), package);
        return 0;
    }
    if (!find_module_base(target->pid, module, &target->module_base)) {
        fprintf(stderr, SCXXXsc_s_0173_00("未找到模块: %s\n"), module);
        return 0;
    }
    snprintf(path, sizeof(path), SCXXXsc_s_0176_00("/proc/%d/mem"), target->pid);
    target->mem_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (target->mem_fd < 0) {
        fprintf(stderr, SCXXXsc_s_0179_00("无法打开 %s: %s\n"), path, strerror(errno));
        return 0;
    }
    return 1;
}

static void close_target(Target *target)
{
    if (target && target->mem_fd >= 0) {
        close(target->mem_fd);
        target->mem_fd = -1;
    }
}

static int read_remote(const Target *target, uint64_t address, void *buffer, size_t size)
{
    size_t done = 0;
    if (!target || target->mem_fd < 0 || !buffer || size == 0)
        return 0;
    while (done < size) {
        ssize_t got;
        if (lseek(target->mem_fd, (off_t)(address + done), SEEK_SET) == (off_t)-1)
            return 0;
        got = read(target->mem_fd, (uint8_t *)buffer + done, size - done);
        if (got <= 0)
            return 0;
        done += (size_t)got;
    }
    return 1;
}

static int read_u64(const Target *target, uint64_t address, uint64_t *value)
{
    return read_remote(target, address, value, sizeof(*value));
}

static int read_u32(const Target *target, uint64_t address, uint32_t *value)
{
    return read_remote(target, address, value, sizeof(*value));
}

static int pointer_is_plausible(uint64_t pointer);

static int open_target_auto(Target *target, const char **package_out,
                            const char *module)
{
    static const char *packages[2];
    if (packages[0] == 0) {
        packages[0] = SCXXXsc_s_0226_00("com.tencent.tmgp.dfm");
        packages[1] = SCXXXsc_s_0227_00("com.tencent.mf.uam");
    }
    size_t i;
    for (i = 0; i < sizeof(packages) / sizeof(packages[0]); ++i) {
        if (open_target(target, packages[i], module)) {
            if (package_out)
                *package_out = packages[i];
            return 1;
        }
    }
    fprintf(stderr, SCXXXsc_s_0237_00("未找到目标进程（已尝试内置包名）\n"));
    return 0;
}

static int open_target_by_module_auto(Target *target, const char **package_out,
                                      const char *module)
{
    DIR *dir;
    struct dirent *entry;
    static char discovered_package[256];
    if (!target || !module)
        return 0;
    dir = opendir(SCXXXsc_s_0249_00("/proc"));
    if (!dir)
        return 0;
    while ((entry = readdir(dir)) != NULL) {
        char *end = NULL;
        long pid_long;
        uint64_t base = 0;
        char path[128];
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
            continue;
        errno = 0;
        pid_long = strtol(entry->d_name, &end, 10);
        if (errno != 0 || end == entry->d_name || *end != '\0' || pid_long <= 0)
            continue;
        if (!find_module_base((int)pid_long, module, &base))
            continue;
        memset(target, 0, sizeof(*target));
        target->pid = (int)pid_long;
        target->module_base = base;
        snprintf(path, sizeof(path), SCXXXsc_s_0268_00("/proc/%ld/mem"), pid_long);
        target->mem_fd = open(path, O_RDONLY | O_CLOEXEC);
        if (target->mem_fd < 0)
            continue;
        discovered_package[0] = '\0';
        snprintf(path, sizeof(path), SCXXXsc_s_0273_00("/proc/%ld/cmdline"), pid_long);
        (void)read_proc_file(path, discovered_package,
                             sizeof(discovered_package));
        if (package_out)
            *package_out = discovered_package[0] ? discovered_package : SCXXXsc_s_0277_00("<模块扫描>");
        closedir(dir);
        return 1;
    }
    closedir(dir);
    return 0;
}

static int read_actor_array_auto(const Target *target, uint64_t *root_address,
                                 uint64_t *level_address, uint64_t *actors_data,
                                 uint32_t *actors_count)
{
    /* sub_6CACF0: root + 0xF8 -> level; level + 0x98/+0xA0 -> TArray. */
    static const uint64_t root_rvas[] = {
        0x205F5B50ULL,
        0x1B65A48ULL
    };
    size_t i;
    for (i = 0; i < sizeof(root_rvas) / sizeof(root_rvas[0]); ++i) {
        uint64_t root = 0;
        uint64_t level = 0;
        uint64_t data = 0;
        uint32_t count = 0;
        uint64_t slot = target->module_base + root_rvas[i];
        if (!read_u64(target, slot, &root) || !pointer_is_plausible(root))
            continue;
        if (!read_u64(target, root + 0xF8, &level) ||
            !pointer_is_plausible(level))
            continue;
        if (!read_u64(target, level + 0x98, &data) ||
            !read_u32(target, level + 0xA0, &count))
            continue;
        if (!pointer_is_plausible(data) || count == 0 || count > 8000)
            continue;
        if (root_address)
            *root_address = root;
        if (level_address)
            *level_address = level;
        if (actors_data)
            *actors_data = data;
        if (actors_count)
            *actors_count = count;
        printf(SCXXXsc_s_0319_00("根候选RVA=0x%llx -> 根对象=0x%llx -> Level=0x%llx\n"),
               (unsigned long long)root_rvas[i],
               (unsigned long long)root,
               (unsigned long long)level);
        return 1;
    }
    return 0;
}

static int read_observer_coordinates(const Target *target, float *x, float *y,
                                     float *z, float *value_6316,
                                     float *value_1036)
{
    uint8_t raw[32];
    float values[8];
    float extra_6316 = 0.0f;
    float extra_1036 = 0.0f;
    if (!target || !x || !y || !z ||
        !read_remote(target, target->module_base + 6288ULL, raw, sizeof(raw)))
        return 0;
    memcpy(values, raw, sizeof(values));
    *x = values[0];
    *y = values[1];
    *z = values[2];
    if (read_remote(target, target->module_base + 6316ULL,
                    &extra_6316, sizeof(extra_6316)) && value_6316)
        *value_6316 = extra_6316;
    if (read_remote(target, target->module_base + 1036ULL,
                    &extra_1036, sizeof(extra_1036)) && value_1036)
        *value_1036 = extra_1036;
    if (!isfinite(*x) || !isfinite(*y) || !isfinite(*z) ||
        fabsf(*x) > 5000000.0f || fabsf(*y) > 5000000.0f ||
        fabsf(*z) > 5000000.0f)
        return 0;
    /* A zero triplet is the unread/uninitialized value in this path. */
    if (fabsf(*x) < 1.0f && fabsf(*y) < 1.0f && fabsf(*z) < 1.0f)
        return 0;
    return 1;
}

static int pointer_is_plausible(uint64_t pointer)
{
    if (pointer < 0x10000001ULL || pointer > 0xFFFFFFFFFFULL)
        return 0;
    if ((pointer & 7ULL) != 0)
        return 0;
    return 1;
}

static int record_push(RecordVector *vector, uint64_t entity,
                       uint32_t status, uint32_t actor_index)
{
    EntityRecord *record;
    size_t new_capacity;
    if (!vector)
        return 0;
    if (vector->count == vector->capacity) {
        new_capacity = vector->capacity ? vector->capacity * 2 : 64;
        record = realloc(vector->items, new_capacity * sizeof(*record));
        if (!record)
            return 0;
        vector->items = record;
        vector->capacity = new_capacity;
    }
    record = &vector->items[vector->count++];
    memset(record, 0, sizeof(*record));
    record->entity = entity;
    record->status = status;
    record->actor_index = actor_index;
    memcpy(record->raw, &entity, sizeof(entity));
    memcpy(record->raw + 4, &status, sizeof(status));
    memcpy(record->raw + 8, &actor_index, sizeof(actor_index));
    return 1;
}

static void record_free(RecordVector *vector)
{
    if (vector) {
        free(vector->items);
        memset(vector, 0, sizeof(*vector));
    }
}
static int classify_status(uint32_t status, uint32_t mask, uint32_t value)
{
    if (mask != 0)
        return (status & mask) == value;
    return status != 0;
}

static int valid_xyz(float x, float y, float z)
{
    float ax = fabsf(x);
    float ay = fabsf(y);
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        return 0;
    if (ax < 1.0f && ay < 1.0f)
        return 0;
    if (fabsf(x - 100.0f) < 2.0f && fabsf(y - 100.0f) < 2.0f)
        return 0;
    if (ax > 5000000.0f || ay > 5000000.0f || fabsf(z) > 5000000.0f)
        return 0;
    return ax > 1.0f || ay > 1.0f;
}

static CoordinateResult read_coordinate(const Target *target, uint64_t entity,
                                         float observer_x, float observer_y,
                                         float observer_z)
{
    CoordinateResult result;
    uint64_t raw_component;
    uint64_t component;
    float xyz[3];
    memset(&result, 0, sizeof(result));
    result.distance_m = 999999;
    if (!read_u64(target, entity + 0x180, &raw_component))
        return result;
    component = raw_component & 0x00FFFFFFFFFFFFFFULL;
    if (!pointer_is_plausible(component))
        return result;
    if (read_remote(target, component + 0x168, xyz, sizeof(xyz)) &&
        valid_xyz(xyz[0], xyz[1], xyz[2])) {
        result.source_type = 0;
    } else if (read_remote(target, component + 0x220, xyz, sizeof(xyz)) &&
               valid_xyz(xyz[0], xyz[1], xyz[2])) {
        result.source_type = 3;
    } else {
        return result;
    }
    result.x = xyz[0];
    result.y = xyz[1];
    result.z = xyz[2];
    result.distance_m = (int)(sqrtf((result.x - observer_x) * (result.x - observer_x) +
                                    (result.y - observer_y) * (result.y - observer_y) +
                                    (result.z - observer_z) * (result.z - observer_z)) * 0.01f);
    result.valid = 1;
    return result;
}

static int scan_actors(const Target *target, uint64_t actors_data,
                       uint32_t actors_count,
                       uint32_t status_mask, uint32_t status_value,
                       RecordVector *records)
{
    uint32_t i;
    if (!target || !records)
        return 0;
    if (actors_count > 8000)
        actors_count = 8000;
    if (!pointer_is_plausible(actors_data))
        return 0;
    for (i = 0; i < actors_count; ++i) {
        uint64_t candidate;
        uint32_t status;
        if (!read_u64(target, actors_data + (uint64_t)i * 8, &candidate))
            continue;
        if (!pointer_is_plausible(candidate))
            continue;
        if (!read_u32(target, candidate + 0x1C, &status))
            continue;
        if (!classify_status(status, status_mask, status_value))
            continue;
        if (!record_push(records, candidate, status, i))
            return 0;
    }
    return 1;
}

static int __attribute__((unused)) legacy_main(int argc, char **argv)
{
    const char *package;
    char module_buf[64];
    const char *module;
    /* SCXXXsc_s_0489_00("libUE4.so") */
    (void) sc_str_open(&sc_blob_Xsc_s_0489_00, module_buf, sizeof(module_buf));
    module = module_buf;
    uint64_t actors_data;
    uint64_t actors_count_arg;
    uint32_t actors_count;
    float observer_x = 0.0f;
    float observer_y = 0.0f;
    float observer_z = 0.0f;
    Target target;
    RecordVector records;
    uint32_t status_mask = 0;
    uint32_t status_value = 0;
    size_t i;
    size_t valid_count = 0;

    if (argc < 4 || argc > 8) {
        usage(argv[0]);
        return 2;
    }
    package = argv[1];
    if (!parse_u64(argv[2], &actors_data) || !parse_u64(argv[3], &actors_count_arg) ||
        actors_count_arg > 0xFFFFFFFFULL) {
        fprintf(stderr, SCXXXsc_s_0510_00("Actors.Data 或 Actors.Num 格式错误\n"));
        return 2;
    }
    actors_count = (uint32_t)actors_count_arg;
    if (argc >= 5)
        module = argv[4];
    if (argc >= 8 && (!parse_float(argv[5], &observer_x) ||
                      !parse_float(argv[6], &observer_y) ||
                      !parse_float(argv[7], &observer_z))) {
        fprintf(stderr, SCXXXsc_s_0519_00("观察者坐标格式错误\n"));
        return 2;
    }

    memset(&records, 0, sizeof(records));
    if (!open_target(&target, package, module))
        return 1;
    printf(SCXXXsc_s_0526_00("目标PID=%d 模块=%s 基址=0x%llx Actors.Data=0x%llx Actors.Num=%u\n"),
           target.pid, module,
           (unsigned long long)target.module_base,
           (unsigned long long)actors_data, actors_count);
    if (!scan_actors(&target, actors_data, actors_count,
                     status_mask, status_value, &records)) {
        fprintf(stderr, SCXXXsc_s_0532_00("Actor 扫描失败，请检查 Actors.Data、Actors.Num 和读取权限\n"));
        record_free(&records);
        close_target(&target);
        return 1;
    }
    printf(SCXXXsc_s_0537_00("通过筛选的记录数=%llu\n"), (unsigned long long)records.count);
    for (i = 0; i < records.count; ++i) {
        CoordinateResult result = read_coordinate(&target, records.items[i].entity,
                                                  observer_x, observer_y, observer_z);
        if (!result.valid)
            continue;
        ++valid_count;
        printf(SCXXXsc_s_0544_00("[%llu] entity=0x%llx 状态=0x%08x Actor索引=%u 坐标=(%.3f, %.3f, %.3f) 来源=%d 距离(米)=%d\n"),
               (unsigned long long)i,
               (unsigned long long)records.items[i].entity,
               records.items[i].status,
               records.items[i].actor_index,
               result.x, result.y, result.z,
               result.source_type, result.distance_m);
    }
    printf(SCXXXsc_s_0552_00("有效坐标数=%llu\n"), (unsigned long long)valid_count);
    record_free(&records);
    close_target(&target);
    return 0;
}

int main(void)
{
    const char *package = NULL;
    char module_buf[64];
    const char *module;
    /* SCXXXsc_s_0561_00("libUE4.so") */
    (void) sc_str_open(&sc_blob_Xsc_s_0561_00, module_buf, sizeof(module_buf));
    module = module_buf;
    Target target;
    RecordVector records;
    uint64_t root = 0;
    uint64_t level = 0;
    uint64_t actors_data = 0;
    uint32_t actors_count = 0;
    float observer_x = 0.0f;
    float observer_y = 0.0f;
    float observer_z = 0.0f;
    float observer_value_6316 = 0.0f;
    float observer_value_1036 = 0.0f;
    size_t i;
    size_t valid_count = 0;

    memset(&records, 0, sizeof(records));
    printf(SCXXXsc_s_0577_00("开始自动解析：包名、PID、模块基址、Actors 和观察者坐标均不需要参数。\n"));
    if (!open_target_auto(&target, &package, module) &&
        !open_target_by_module_auto(&target, &package, module)) {
        fprintf(stderr, SCXXXsc_s_0580_00("未找到带 libUE4.so 映射的目标进程。\n"));
        return 1;
    }
    printf(SCXXXsc_s_0583_00("目标包名=%s PID=%d 模块=%s 基址=0x%llx\n"),
           package, target.pid, module,
           (unsigned long long)target.module_base);

    if (!read_actor_array_auto(&target, &root, &level,
                               &actors_data, &actors_count)) {
        fprintf(stderr,
                SCXXXsc_s_0590_00("无法自动取得 Actors.Data/Actors.Num；请确认已进入对局，或检查内置 gworld_root RVA。\n"));
        close_target(&target);
        return 1;
    }
    printf(SCXXXsc_s_0594_00("Actors.Data=0x%llx Actors.Num=%u（Level=0x%llx）\n"),
           (unsigned long long)actors_data, actors_count,
           (unsigned long long)level);

    if (read_observer_coordinates(&target, &observer_x, &observer_y,
                                  &observer_z, &observer_value_6316,
                                  &observer_value_1036)) {
        printf(SCXXXsc_s_0601_00("观察者坐标来源=libUE4.so+0x1890（sub_71C230）坐标=(%.3f, %.3f, %.3f) +6316=%.3f +1036=%.3f\n"),
               observer_x, observer_y, observer_z,
               observer_value_6316, observer_value_1036);
    } else {
        printf(SCXXXsc_s_0605_00("观察者坐标读取失败，暂以(0, 0, 0)计算距离；日志中的实体坐标仍会输出。\n"));
    }

    if (!scan_actors(&target, actors_data, actors_count, 0, 0, &records)) {
        fprintf(stderr, SCXXXsc_s_0609_00("Actor 扫描失败，请检查目标进程读取权限。\n"));
        record_free(&records);
        close_target(&target);
        return 1;
    }
    printf(SCXXXsc_s_0614_00("筛选后的记录数=%llu（原始 Actors.Num=%u）\n"),
           (unsigned long long)records.count, actors_count);
    for (i = 0; i < records.count; ++i) {
        CoordinateResult result = read_coordinate(&target, records.items[i].entity,
                                                  observer_x, observer_y, observer_z);
        if (!result.valid)
            continue;
        ++valid_count;
        printf(SCXXXsc_s_0622_00("[%llu] entity=0x%llx 状态=0x%08x Actor索引=%u 坐标=(%.3f, %.3f, %.3f) 来源=%d 距离(米)=%d\n"),
               (unsigned long long)i,
               (unsigned long long)records.items[i].entity,
               records.items[i].status,
               records.items[i].actor_index,
               result.x, result.y, result.z,
               result.source_type, result.distance_m);
    }
    printf(SCXXXsc_s_0630_00("有效坐标数=%llu\n"), (unsigned long long)valid_count);
    record_free(&records);
    close_target(&target);
    (void)root;
    return 0;
}

/* sc_core.h —— Sanctum 公共接口
 *
 * 工程目标：在【不改变原有功能语义】的前提下，对 queries_trace 源码族做
 *   1) 全局字符与常量加密（运行时解密，静态 strings 查不到明文）
 *   2) 全局控制流混淆（间接调用、函数指针表、不透明谓词）
 *   3) 运行时特征隐藏（进程名、cmdline、模块名、路径、/proc 自省遮蔽）
 *   4) 抗调试与抗注入（TracerPid、ptrace、TLS 完整性、内存校验）
 *
 * 所有函数都不得成为悬空的公开符号：默认 static inline，或在 sc_glue.c
 * 中定义后由链接器脚本收敛到 .sc. 私有段。
 */
#ifndef SC_CORE_H
#define SC_CORE_H

#include <stddef.h>
#include <stdint.h>

/* 段标记：把敏感代码/数据收进自定义段，便于后续整体加密与重排 */
#if defined(__GNUC__)
#  define SC_SECT(n) __attribute__((section(".sc." n)))
#  define SC_INLINE  static inline __attribute__((always_inline))
#  define SC_NORETURN __attribute__((noreturn))
#  define SC_PRIV      __attribute__((visibility("hidden")))
#else
#  define SC_SECT(n)
#  define SC_INLINE  static inline
#  define SC_NORETURN
#  define SC_PRIV
#endif

/* ---------- 轻量变体混淆原语 ---------- */

/* x ^= k 在运行期展开为多次位运算，避免常量传播把 k 折叠回明文 */
SC_INLINE uint32_t sc_mix32(uint32_t x, uint32_t k)
{
    x ^= k;
    x += (x << 3) ^ (x >> 5);
    x ^= 0x9E3779B9u;
    return x;
}

SC_INLINE uint64_t sc_mix64(uint64_t x)
{
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

/* ---------- 第 1 篇：加密字符串 ---------- */

/* 构建期由 sc_gen.py 生成的只读密文表；运行期按调用点栈密钥解密到
 * 不可预测的临时缓冲，用完立即擦除。 */
typedef struct {
    const uint8_t *bytes;
    uint16_t len;
    uint16_t seed;
} sc_str_blob;

/* 解密到 dst（容量 cap），返回写入长度；返回 0 表示缓冲不足 */
size_t sc_str_open(const sc_str_blob *blob, char *dst, size_t cap);

/* 便捷宏：配合 __COUNTER__ 生成唯一的栈缓冲名，
 * 用法 SC_STR(name, sc_str_N) { ... name ... } */
#define SC_STR(v, blob)                                                       \
    char v##_buf[128];                                                        \
    for (int v##_ok = sc_str_open(&(blob), v##_buf, sizeof(v##_buf)) != 0      \
                          ? 1 : 0;                                            \
         v##_ok; v##_ok = 0, sc_str_wipe(v##_buf, sizeof(v##_buf)))

void sc_str_wipe(char *p, size_t n);

/* ---------- 第 3 篇：运行时特征隐藏 ---------- */

/* 把当前进程的 argv[0] / comm / /proc/self/cmdline 覆盖成中性名字。
 * 必须在 main 最早处调用；对已 dump 的旧 args 区域做就地覆写。 */
int sc_hide_self(int argc, char **argv, const char *neutral);

/* 返一个只有本进程知道的随机名字（用于 tmp 文件、映射名） */
const char *sc_alias(void);

/* 把敏感缓冲区锁定并标记不可 dump（失败静默） */
int sc_lock_pages(void *p, size_t n);

/* ---------- 第 4 篇：抗调试 ---------- */

/* 返回 1 表示环境可疑（被跟踪 / 被注入） */
int sc_probe_taint(void);

/* 连续 N 次可疑就静默降级：不崩溃、不报错，直接走空路径 */
int sc_should_degrade(void);

/* ---------- 第 2 篇：间接分发 ---------- */

/* 由 sc_gen.py 生成的分发表；stage 是加密过的符号序号 */
typedef int (*sc_handler)(void *ctx);
int sc_dispatch(uint32_t enc_stage, void *ctx);

#endif /* SC_CORE_H */

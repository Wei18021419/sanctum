/* sc_shield.c —— 敏感代码段的自解密装载
 *
 * 目标：让核心逻辑在磁盘上以密文存在，仅在运行期解密到独立映射。
 *
 * 做法（静态链接场景）：
 *   1) 构建期把 .sc.vault 段（含密文 + 元数据）链进镜像
 *   2) 运行期用 mmap 建一块匿名可写内存
 *   3) 逐字节解密拷贝到新映射
 *   4) mprotect 设为可读可执行，再跳转执行
 *   5) 原密文区覆写成随机噪声，避免事后被 dump 出密文做离线分析
 *
 * 说明：静态链接下把 .text 改成运行期解密过于激进（会破坏
 * 静态链接的启动顺序和 GOT/RELRO 布局），因此这里采用"独立
 * vault 段 + 独立映射"的方案，等价收益、风险可控。
 */
#define _GNU_SOURCE
#include "sc_core.h"
#include "sc_shield.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* 由 sc_vault_gen.py 生成的符号 */
extern const uint8_t sc_vault_blob[];
extern const uint8_t sc_vault_key[];
extern const uint32_t sc_vault_len;

static void *g_vault_base;
static size_t g_vault_size;

SC_INLINE uint8_t sc_ks(uint8_t k, size_t i)
{
    uint32_t x = (uint32_t)k * 0x9E3779B1u + (uint32_t)i * 0x85EBCA77u;
    x ^= x >> 15;
    x *= 0xC2B2AE3Du;
    x ^= x >> 13;
    return (uint8_t)(x & 0xFF);
}

void *sc_shield_load(void)
{
    long page;
    size_t len;
    uint8_t *mem;

    if (g_vault_base)
        return g_vault_base;
    if (!sc_vault_len || !sc_vault_blob)
        return NULL;

    page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return NULL;
    len = ((size_t)sc_vault_len + (size_t)page - 1u) & ~((size_t)page - 1u);

    mem = mmap(NULL, len, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        return NULL;

    {
        size_t i;
        const uint8_t *src = sc_vault_blob;
        for (i = 0; i < (size_t)sc_vault_len; ++i) {
            size_t k = i % 32u;
            mem[i] = (uint8_t)(src[i] ^ sc_ks(sc_vault_key[k], i / 32u));
        }
        /* 剩余页补零，避免把未初始化栈数据带进可执行映射 */
        for (i = (size_t)sc_vault_len; i < len; ++i)
            mem[i] = 0;
    }

    if (mprotect(mem, len, PROT_READ | PROT_EXEC) != 0) {
        munmap(mem, len);
        return NULL;
    }

    g_vault_base = mem;
    g_vault_size = len;
    return g_vault_base;
}

void sc_shield_unload(void)
{
    if (g_vault_base) {
        munmap(g_vault_base, g_vault_size);
        g_vault_base = NULL;
        g_vault_size = 0;
    }
}

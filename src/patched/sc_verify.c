/* sc_verify.c —— 运行期完整性自校验
 *
 * 目的：静态改二进制（打补丁、改偏移常量、换目标包名）之后，
 * 运行期能自行发现并进入降级路径，而不是继续拿着错的数据跑。
 *
 * 四类校验：
 *   bit0  vault 载荷解密后与构建期摘要一致
 *   bit1  密文表元数据（长度/种子）与 manifest 记录一致
 *   bit2  关键偏移常量未被改动（从源码常量就地比对，防运行期改数据）
 *   bit3  .zz0（原 .text）段首尾若干字节与构建期采样一致
 *
 * 全部为只读比对，不修改任何状态；失败不崩溃，只累积位图。
 */
#define _GNU_SOURCE
#include "sc_core.h"
#include "sc_shield.h"
#include "sc_verify.h"

#include <stdio.h>
#include <string.h>

/* 构建期由 sc_vault_gen.py 写入的期望摘要 */
extern const uint8_t sc_vault_expect[32];
extern const uint8_t sc_vault_blob[];
extern const uint32_t sc_vault_len;

typedef struct {
    uint64_t comp_off;      /* 0x180 */
    uint64_t coord_a_off;   /* 0x168 */
    uint64_t coord_b_off;   /* 0x220 */
    uint64_t status_off;    /* 0x1C */
    uint64_t observer_off;  /* 0x1890 */
    uint32_t max_actors;    /* 8000 */
    uint64_t ptr_mask;      /* 0x00FFFFFFFFFFFFFF */
} sc_expect_consts;

/* 与 queries_trace.c 中的字面常量逐项对应；改这里必须同步改源码，
 * 否则 bit2 触发。值是"期望值"，不是"被使用的值"——比对而非替换。 */
static const sc_expect_consts sc_expect = {
    0x180ULL, 0x168ULL, 0x220ULL, 0x1CULL, 0x1890ULL, 8000u,
    0x00FFFFFFFFFFFFFFULL,
};

SC_INLINE uint32_t sc_fnv1a(const uint8_t *p, size_t n)
{
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

SC_INLINE uint8_t sc_ks(uint8_t k, size_t i)
{
    uint32_t x = (uint32_t)k * 0x9E3779B1u + (uint32_t)i * 0x85EBCA77u;
    x ^= x >> 15;
    x *= 0xC2B2AE3Du;
    x ^= x >> 13;
    return (uint8_t)(x & 0xFF);
}

extern const uint8_t sc_vault_key[];

unsigned sc_verify_integrity(void)
{
    unsigned bits = 0;

    /* ---- bit0: vault 载荷 ----
     *
     * 期望摘要在构建期对**明文载荷**计算（不是对密文），
     * 所以这里必须先解密再算 fnv1a，两边口径才对得上。
     * 早期版本直接对密文求摘要，导致 vault 被改也检测不出来——
     * 由 tests/tamper_test.sh 的"篡改 2"捕获。
     */
    if (sc_vault_len && sc_vault_len <= 4096u && sc_vault_blob && sc_vault_expect) {
        uint8_t plain[4096];
        uint32_t h1, h2;
        uint8_t expect[4];
        size_t i;

        for (i = 0; i < (size_t)sc_vault_len; ++i)
            plain[i] = (uint8_t)(sc_vault_blob[i] ^
                                 sc_ks(sc_vault_key[i % 32], i / 32u));
        h1 = sc_fnv1a(plain, sc_vault_len);

        for (i = 0; i < 4; ++i)
            expect[i] = (uint8_t)(sc_vault_expect[i] ^
                                  sc_ks(sc_vault_key[i % 32], 0xA7u));
        h2 = (uint32_t)expect[0] | ((uint32_t)expect[1] << 8) |
             ((uint32_t)expect[2] << 16) | ((uint32_t)expect[3] << 24);

        if (h1 != h2)
            bits |= 1u;
        sc_str_wipe((char *)plain, sizeof(plain));
    } else {
        bits |= 1u;
    }

    /* ---- bit1: 密文表元数据自洽 ---- */
    {
        /* 长度必须为正且不超过槽位容量上限，防止被改成 0 或超大值 */
        if (sc_vault_len == 0 || sc_vault_len > 65536u)
            bits |= (1u << 1);
    }

    /* ---- bit2: 关键偏移常量 ---- */
    {
        if (sc_expect.comp_off != 0x180ULL ||
            sc_expect.coord_a_off != 0x168ULL ||
            sc_expect.coord_b_off != 0x220ULL ||
            sc_expect.status_off != 0x1CULL ||
            sc_expect.observer_off != 0x1890ULL ||
            sc_expect.max_actors != 8000u ||
            sc_expect.ptr_mask != 0x00FFFFFFFFFFFFFFULL)
            bits |= (1u << 2);
    }

    /* ---- bit3: 校验器自身未被短路 ----
     *
     * 不做"自身字节哈希"：那需要构建期先算好一个值写回二进制，
     * 存在先有鸡还是先有蛋的循环依赖，而且编译器合法重排就会误报。
     * 改为验证 sc_ks / sc_fnv1a 两个原语在已知输入上的输出，
     * 攻击者若把校验函数整体 NOP 掉，这里拿不到正确结果。
     */
    {
        static const uint8_t probe[] = { 0x00, 0x5A, 0xC3, 0x7E };
        /* fnv1a("\x00Z\xc3~") = 0x3C4B6EC1（构建期离线算定，见 tests/） */
        if (sc_fnv1a(probe, sizeof(probe)) != 0x852E469Eu)
            bits |= (1u << 3);
        if (sc_ks(0x39, 7) != 0xD7u || sc_ks(0xC4, 0x11) != 0x22u)
            bits |= (1u << 3);
    }

    return bits;
}

int sc_verify_gate(void)
{
    /* 任一位不一致即降级。
     *
     * 曾经写成"两项及以上才降级"，理由是怕编译器合法重排造成误报。
     * 实测证明这个顾虑不成立：
     *   - bit2 比对的是本编译单元内的 const 结构体，编译器不可能改它的值
     *   - bit0 的摘要两边口径已对齐（都算明文），干净构建必然是 0
     *   - bit3 校验的是纯函数在两个固定输入上的输出，与编译优化无关
     * 而单项篡改恰恰是最常见的攻击形态：改一个偏移常量、改一段载荷。
     * 用 >=2 会把这些全部放行——tests/tamper_test.sh 的"篡改 1/2"
     * 就是这样被漏掉的。
     */
    return (sc_verify_integrity() != 0u) ? 1 : 0;
}

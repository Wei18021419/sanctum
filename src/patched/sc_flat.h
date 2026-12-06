/* sc_flat.h —— 控制流平坦化原语
 *
 * 原理：把一个函数体切成若干基本块，每块执行完只改状态变量，
 * 由统一的 dispatcher 决定下一块；状态值经过置换，静态看不出顺序。
 *
 * 与间接分发的区别：
 *   间接分发只隐藏"调用谁"，
 *   平坦化隐藏"按什么顺序执行"，静态控制流图退化为星型结构。
 */
#ifndef SC_FLAT_H
#define SC_FLAT_H

#include <stdint.h>

/* 状态编码：逻辑序号 s 经过 (s * K) ^ M 存储 */
#define SC_FLAT_ENC(s)  ((((uint32_t)(s)) * 0x9E3779B1u) ^ 0xC2B2AE35u)
#define SC_FLAT_DEC(v)  ((((v) ^ 0xC2B2AE35u) * 0x7FEB352Du))

/* 平坦化循环骨架：
 *   SC_FLAT_BEGIN(s)          声明状态并进入 dispatcher
 *   SC_FLAT_CASE(s, n)        某个逻辑块入口
 *   SC_FLAT_NEXT(s, n+1); break;   块末尾跳到下一逻辑块
 *   SC_FLAT_END(s)            循环收尾
 *
 * 用法要求：块内不得有跨块 goto；可用 return 提前退出。
 */
#define SC_FLAT_BEGIN(s)                                                     \
    uint32_t s = SC_FLAT_ENC(0);                                             \
    for (;;) {                                                               \
        switch (SC_FLAT_DEC(s)) {                                            \
        case 0:

#define SC_FLAT_CASE(s, n)                                                   \
            goto sc_flat_done_##s;                                           \
        case (n):

#define SC_FLAT_NEXT(s, n)                                                   \
    do { s = SC_FLAT_ENC(n); break; } while (0)

#define SC_FLAT_END(s)                                                       \
        default: break;                                                      \
        }                                                                    \
        if (SC_FLAT_DEC(s) == 0xFFFFFFFFu) break;                            \
    sc_flat_done_##s:;                                                       \
    }

/* 不透明谓词：编译期恒真，静态分析需要求解才能化简 */
#define SC_OPAQUE_TRUE()  ((((uint32_t)(uintptr_t)__builtin_return_address(0) * 0x9E3779B1u) & 1u) == \
                           ((uint32_t)(uintptr_t)__builtin_return_address(0) * 0x9E3779B1u & 1u))

#endif /* SC_FLAT_H */

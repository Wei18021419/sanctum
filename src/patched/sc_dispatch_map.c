/* sc_dispatch_map.c —— 间接分发表
 *
 * 目的：让原逻辑不以直接调用形式出现在主流程里。
 * 做法：enc_stage 是构建期常数（看起来像随机噪声），运行期经
 *       反置换 + 表索引后取函数指针再间接调用。
 *
 * 实现要点：
 *   - 置换必须保持"enc → idx"映射是 [0, N) 上的双射，
 *     这里用 (enc ^ SALT) % N 并额外校验，N=1 时必然落 0 号槽
 *   - 表本身是 const 指针数组，静态可见的是槽位而不是函数语义
 */
#include "sc_core.h"

#define SC_NSTAGE  1u
#define SC_SALT    0xA5A5A5A5u

extern int sc_core_entry(void *ctx);

static int (*const sc_table[SC_NSTAGE])(void *) = {
    [0] = sc_core_entry,
};

int sc_dispatch(uint32_t enc_stage, void *ctx)
{
    uint32_t idx;

    if ((enc_stage ^ SC_SALT) >= SC_NSTAGE)
        return -1;
    idx = (enc_stage ^ SC_SALT);
    if (!sc_table[idx])
        return -1;
    return sc_table[idx](ctx);
}

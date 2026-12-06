/* sc_glue.c —— 与原始源码对接层
 *
 * 原 queries_trace.c 的 main() 是自包含的，所有逻辑都在 static 函数里，
 * 无法被外部调用。为了做到"功能不变 + 全局包裹"，本层不修改算法，只做三件事：
 *   1) 把原源文件整体 #include 进来，改名 main → sc_original_main
 *   2) 提供 main()：在原逻辑之前隐藏特征，之后擦除痕迹
 *   3) 原源码的字符串字面量经 sc_wrap.py 改写为 SC() 加密标记
 *
 * 编译单元：sc_runtime.c + sc_blobs.c + sc_glue.c（内含 wrapped 源）
 */
#define _GNU_SOURCE
#include "sc_core.h"
#include "sc_shield.h"
#include "sc_verify.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 原始源码（sc_wrap.py 输出的包裹版本） */
#define main sc_original_main
#include "queries_trace_wrapped.c"
#undef main

/* 唯一 stage：经置换表跳进来，防止静态顺序分析。
 * 常量由 sc_dispatch_map.c 校验，二者必须一致。 */
#define SCX_STAGE_CORE (0xA5A5A5A5u ^ 0x00000000u)

int sc_core_entry(void *ctx)
{
    int *rc = (int *)ctx;
    *rc = sc_original_main();
    return *rc;
}

int main(int argc, char **argv)
{
    int rc = 0;

    /* 进入原逻辑之前：抹掉可识别特征 */
    sc_hide_self(argc, argv, NULL);

    /* 抗调试：可疑环境静默空转，不给攻击者定位点。
     * 不输出、不返回非零，攻击者无法区分"被检测"与"目标无数据"。 */
    if (sc_probe_taint() && sc_should_degrade())
        return 0;

    /* 装载 vault：失败不致命，只是少了自校验的一层 */
    (void)sc_shield_load();

    /* 完整性自校验：静态补丁 / 偏移篡改在此暴露。
     * 两项以上不一致就静默降级，外部只能看到"没数据"。 */
    if (sc_verify_gate())
        return 0;

    /* 经置换表间接进入核心逻辑 */
    sc_dispatch(SCX_STAGE_CORE, &rc);

    /* 收尾：卸载 vault 映射，擦掉临时槽 */
    sc_shield_unload();
    return rc;
}

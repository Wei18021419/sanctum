# 贡献指南

## 硬约束

**功能语义不得改变。** 任何改动都必须满足：
- `bash tests/run_equiv.sh` 全通过（stdout/stderr/退出码逐字一致）
- `bash tests/tamper_test.sh` 全通过（篡改必须被检测）

只满足第一条不算完成——防御失效时功能反而更"正常"。

## 不要手改生成物

以下文件由脚本生成，手改会在下次生成时丢失：

| 文件 | 生成者 |
|------|--------|
| `src/patched/queries_trace_wrapped.c` | `sc_merge.py` + `sc_wrap.py` |
| `src/patched/sc_blobs.c` / `.h` / `_raw.h` | `sc_gen.py` |
| `src/patched/sc_vault.c` | `sc_vault_gen.py` |

要改行为，改生成规则（`sc_wrap.py` 的规则 1/2/3）或原始源码，
然后重新生成。

## 不要动的常量

`queries_trace.c` 里的偏移常量是与目标进程的内存契约：
`0x180` / `0x168` / `0x220` / `0x1C` / `0x1890` / `0xF8` / `0x98` / `0xA0`
改了就读不到数据。`sc_verify.c` 里有一份对应的期望值做比对，
两边必须同步。

## 提交前

```bash
bash tests/run_equiv.sh
bash tests/tamper_test.sh
python3 tests/check_verify_consts.py
```

## 日志

每次重点突破写一份 `logs/LOG-<序号>-<标题>.md`，包含：
1. 做了什么
2. **踩了什么坑、根因是什么、换种做法为什么不行**
3. 验证结果
4. 下一步

第 2 条最重要。只记"我改了什么"的日志对下一个会话几乎没有价值。

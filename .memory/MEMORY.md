# 记忆区 · 跨会话共享

> 本文件是多会话的唯一事实来源。每新建会话必须首先读取本文件与
> `logs/` 下最新一份日志，再开始工作。
> 写入时机：重点突破时、整合多个要点时。

---

## M-001 · 项目身份（2026-12-06）

- 项目名：Sanctum（对 `算法回溯.c` 源码族的二次编译工程）
- 根目录：`/sdcard/DSH-Project-Sanctum`（手机内部存储，noexec 挂载）
- 工作目录映射：`/root/workspace/sanctum` → 软链到根目录
- 协议：MIT

## M-002 · 硬约束（不可违反）

1. **功能语义完整不变**。任何优化都必须是包裹层，不得改动算法、
   偏移常量、输出格式、退出码。
2. 判定手段：`tests/run_equiv.sh` 双轨对拍，stdout/stderr/exit code
   必须逐字一致。
3. `/sdcard` 无执行权限，运行时验证先 `cp` 到 `/tmp`。

## M-003 · 源码事实（来自原文件，勿再猜）

- 原始文件 sha256：`713b4abc…`，638 行，20,670 字节
- 目标进程：`com.tencent.tmgp.dfm` / `com.tencent.mf.uam`
- 模块：`libUE4.so`
- 关键 RVA（硬编码在源码，**不得改动**）：
  - GWorld 根候选：`0x205F5B50`、`0x1B65A48`
  - root+0xF8 → ULevel；level+0x98 → Actors.Data；level+0xA0 → Actors.Num
  - 实体组件指针：entity+0x180，掩码 `0x00FFFFFFFFFFFFFF`
  - 坐标候选 A：comp+0x168（16 字节，含 tag/flag）
  - 坐标候选 B：comp+0x220（纯 FVector）
  - 状态字段：entity+0x1C
  - 观察者坐标：module+0x1890；附加量 +6316 / +1036
- Actors.Num 上限保护 8000
- 距离换算：cm × 0.01

## M-004 · 工程结构

| 路径 | 作用 |
|------|------|
| `src/legacy/` | 原始源码，只读基线 |
| `src/patched/` | Sanctum 工程（sc_*.c/h/py） |
| `tests/` | 双轨对拍 |
| `build/` | 构建脚本 + 产物 |
| `logs/` | 工作日志 |
| `cache/` | 中间产物 |

## M-005 · 构建流水线（顺序不可颠倒）

```
sc_merge.py     跨行字面量合并（内存里做）
  ↓
sc_wrap.py      逐字面量改写为 SCXXXsc_s_<行>_<序>("...")
  ↓
sc_gen.py       生成 sc_blobs.c / sc_blobs_raw.h / sc_blobs.h / sc_manifest.json
  ↓
gcc 编译 4 个单元 + 链接
  ↓
strip_elf.py    段名改名，去除构建指纹
```

## M-006 · 已修正的坑（不要再踩）

1. **降级阈值**：必须 `popcount(taint) >= 3`。
   用 `>=2` 会在普通容器里误降级，表现为"零输出 + 退出码 0"，
   极易被误判成"程序正常"。
2. **相邻字面量**：C 的 `"a" "b"` 拼接必须先合并，否则包裹后语法错误。
3. **静态 const 数组**：宏调用不是常量初始化器，改惰性赋值。
4. **宏名拼写**：`SCXXX` = 前缀 `SCX` + 符号名 `Xsc_s_…`，
   少一个 X 就链接不上。
5. **段名改名不能动 shstrtab 边界**，否则 readelf 读到越界。
6. **默认模块名字符串必须用栈缓冲，不能用栈槽指针**。
   写成 `const char *module = SCXXXsc_s_xxx("libUE4.so");` 会拿到
   `sc_str_slot` 返回的静态池指针；下一行任何字面量（如 `"/proc/%d/maps"`）
   都会在原位覆写，导致 module 变成 `"r"`、`"maps"` 之类。
   修法：显式开 `char buf[32]` + `sc_str_open(&sc_blob_xxx, buf, sizeof buf)`
   再让 `module = buf`。**扫描类函数里凡是"字符串指针跨语句存活"的地方都要这样写。**
7. **`find_module_base` 用 `strstr` 匹配过宽**（原始代码即如此）。
   任何路径里含 `libUE4.so` 子串的映射都会命中，容器里可能匹配到
   宿主的 node/proot 进程，产出垃圾 PID 与基址，并让主流程报错文本
   与真机场景不同。审计时把"报错文本与真机不一致"当作特征泄漏信号。
8. **生成器正则不能带 `\b` 前缀**。规则 2 生成的标识符是
   `sc_blob_Xsc_s_…`，`SCXX` 前紧邻单词字符 `b`，`\b` 判定失败，
   导致这些字符串被静默漏扫——表现为"某字符串运行时变空串"，
   编译不一定报错。改用 `SCXX(Xsc_s_…)` 无边界前缀 + 精确取字面量。
9. **改动必须固化进生成规则，不能手改生成物**。
   `queries_trace_wrapped.c` / `sc_blobs*.{c,h}` / `sc_vault.c` 都是
   生成物，手改会在下次生成时丢失。已验证过的规则：
   规则 1（普通字面量）、规则 2（声明指针→局部缓冲 + 注释锚点）、
   规则 3（静态数组→惰性赋值）。
10. **静态链接体积压不下来**。`-Os`、`--gc-sections` 与 `-O2`
    差异在 1KB 内，体积几乎全是静态 glibc。要缩到 70KB 量级
    只能走 bionic 动态链接，而 bionic 缺 glibc 专有符号
    （`__isoc23_strtol` / `__printf_chk` / `__errno_location`），
    必须引入 NDK sysroot。构建脚本已加自动回退，不会产出半成品。

11. **自校验门槛必须是"任一位不一致即降级"**。
    曾写 `popcount >= 2` 怕误报，实测证明误报不存在
    （bit2 比对本单元 const、bit0 两边口径都是明文、bit3 是纯函数输出），
    而单项篡改恰恰是最常见的攻击形态。`>=2` 会全部放行。
12. **vault 摘要必须对明文算**。对密文算摘要的话，
    载荷被改也检测不出来。由 tamper_test 的"篡改 2"捕获。
13. **校验器不能自哈希**。`fnv1a(自身代码)` 需要构建期先写入结果，
    存在循环依赖，且编译器重排就误报。改验纯函数在固定输入上的输出。

## M-007 · 验证基线（每次改完必跑，两套都要跑）

```
bash tests/run_equiv.sh     # 功能等价：5 项全 OK，38 条密文解密通过
bash tests/tamper_test.sh    # 篡改检测：基线正常 + 三类篡改全部降级
python3 tests/check_verify_consts.py   # bit3 离线常量复算
```

**只有 run_equiv 通过不算完成**——tamper_test 才是证明
防御真正生效的那一套。M3 阶段就因为只跑 run_equiv，
让"自校验形同虚设"的缺陷多存活了一个版本。

## M-008 · 待办（按优先级）

- [x] P1 间接分发（M1 完成）
- [x] P1 vault 段自解密装载（M2 完成，sc_shield.c / sc_vault.c）
- [ ] P1 控制流平坦化：原语已备（sc_flat.h），尚未接入核心函数
- [ ] P1 bionic 动态链接：需 NDK sysroot，可把体积从 671KB 降到 ~70KB
- [x] P1 运行期完整性自校验（M4 完成，sc_verify.c + tamper_test.sh）
- [ ] P2 体积与熵值优化：确认压不下去，需换链接方式（见 M-006 第 10 条）
- [ ] P2 真机验证路径（需 root 或 debuggable 目标）
- [ ] P3 反内存扫描：对象头部伪装

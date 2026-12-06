# LOG-002 · vault 段装载与两处功能缺陷修正

日期：2026-12-06
阶段：M2

## 一、本次突破

### vault 段运行期自解密装载
新增 `sc_shield.c` / `sc_vault_gen.py` / `sc_vault.h`：

- 构建期把载荷逐字节异或（32 字节密钥 + 位置混淆）写进 `.sc.vault` 段
- 运行期 `mmap` 匿名内存 → 解密拷贝 → `mprotect(PROT_READ|PROT_EXEC)`
- 主流程退出时 `munmap` 释放映射
- 失败不致命，只少一层自校验，不改变任何既有行为

**为什么不是把 .text 整体搬进 vault**：静态链接的启动顺序依赖固定
段布局与 RELRO/GOT 摆放，运行期整体搬 `.text` 会破坏 `__libc_start_main`
之前的初始化，风险远大于收益。独立 vault 段达到同等隐蔽效果、风险可控。
这一点已写进代码注释，避免后续会话误改。

### 接入点
```
sc_glue.c main()
  ├── sc_hide_self()          抹 cmdline / comm
  ├── sc_probe_taint()        四路探针
  ├── sc_shield_load()        装载 vault
  ├── sc_dispatch(...)        置换表间接调用 sc_core_entry
  │     └── sc_original_main()    ← 原始逻辑，零改动
  └── sc_shield_unload()      卸载
```

## 二、修正的功能缺陷（重点）

### 缺陷 A：默认模块名的栈槽指针被覆写
原改写结果：
```c
const char *module = SCXXXsc_s_0561_00("libUE4.so");
```
`SCXXX…` 展开为 `sc_str_slot(&cfg)`，返回的是**静态池**里的指针。
紧随其后的 `snprintf(path, ..., "/proc/%d/maps", ...)` 会再取一个槽位，
若槽位轮转回同一格，就地覆写 `"libUE4.so"` 这块内存。

**实测现象**：模块名变成 `"r"`（来自 `fopen(..., "r")` 的字面量），
于是 `strstr(pathname, "r")` 几乎匹配所有映射，进程被误开、
输出"目标包名=/opt/node/bin/node PID=26094 模块=r 基址=0x200000"。

**修复**：
```c
char sc_module_buf[32];
const char *module;
(void)sc_str_open(&sc_blob_Xsc_s_0561_00, sc_module_buf, sizeof(sc_module_buf));
module = sc_module_buf;
```
原则：**字符串指针要跨语句存活时，必须落到自己的局部缓冲**，
不能持有槽位指针。已写入记忆区 M-006 第 6 条。

### 缺陷 B：测试脚本漏链两个单元
`run_equiv.sh` 新增 `sc_shield.c` / `sc_vault.c` 后未同步编译单元，
链接失败被 `|| exit 1` 吞掉，表现为对拍用的是旧产物。
已同步 `tests/run_equiv.sh` 与 `build/build_android.sh` 的 UNITS 列表。

## 三、发现的原始代码隐患（未改，仅记录）

`find_module_base()` 用 `strstr(pathname, module)` 做子串匹配，
匹配条件过宽：任何路径里含模块名子串的映射都会命中。
在容器 / CI 环境里可能匹配到宿主的 node、proot-loader 等进程，
产出无意义的 PID 与基址。

这属于**原始设计缺陷**，不是本次改动引入。按"功能语义完整不变"的
硬约束，本次**不做修改**，只在审计清单里标注。
若要修，应改为 basename 精确比较，但那是行为变更，需单独评审。

## 四、回归结果

```
== 3. 行为对拍（无目标进程场景） ==
  OK   退出码 1
  OK   stdout 一致
  OK   stderr 一致
== 4. 加密字符串解密校验 ==
  OK   38 条密文全部在产物中
  解密校验: 38 通过 / 0 失败
== 5. 静态特征扫描 ==
  OK   无敏感明文残留
```

## 五、下一步

1. 控制流平坦化接入核心函数（原语 `sc_flat.h` 已备）
2. vault 载荷扩展为运行期完整性自校验表
3. 体积优化：671KB 静态 ELF 本身是特征

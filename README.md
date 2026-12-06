# Sanctum

对 `算法回溯.c`（UEngine 运行时对象图回溯工具）的二次编译工程。

**目标**：在**源代码功能完整不变**的前提下，实现
- 全局隐蔽（进程名、cmdline、路径、模块名不留特征）
- 全局混淆与加密（字面量、控制流、ELF 结构）

## 为什么

原工具长期无人维护，字符串与常量全部以明文存在于二进制中，
`strings | grep` 即可定位其用途与目标进程，因此被针对性攻击。
本项目从四个方面消除这些静态与动态特征。

## 结构

```
src/legacy/    原始源码（只读基线）
src/patched/   Sanctum 工程
tests/         双轨对拍
build/         构建脚本与产物
logs/          工作日志
docs/          设计说明
.memory/       跨会话记忆区
```

## 构建

```bash
# 本机对拍版本
bash build/build_android.sh --host

# Android aarch64 静态版本
bash build/build_android.sh
```

## 验证

```bash
bash tests/run_equiv.sh
```

检查项：退出码、stdout、stderr 逐字一致；38 条加密字符串解密还原；
产物静态 strings 无敏感明文。

## 设计说明

见 [`docs/DESIGN.md`](docs/DESIGN.md)。

## 许可

MIT，见 [LICENSE](LICENSE)。

# 项目说明区

## 一句话

把 `queries_trace` 从"字符串全明文、ELF 结构一眼看穿"的状态，
改造成"静态查不到特征、动态难定位、被篡改会自锁"的形态，
且**功能语义一行未变**。

## 三个模块

| 模块 | 位置 | 说明 |
|------|------|------|
| 会话区 | 当前会话 → `scripts/session_bind.sh` | 新会话第一件事跑它 |
| 工作区 | `/sdcard/DSH-Project-Sanctum` | 项目文件/说明/日志/缓存四区 |
| 记忆区 | `.memory/MEMORY.md` | 跨会话共享，重点突破时写入 |

## 工作区四区

```
src/      项目文件区 —— legacy 只读基线 + patched 工程源码
docs/     项目说明区 —— DESIGN.md（设计）/ PROJECT.md（本文件）
logs/     工作日志区 —— LOG-001..004，每次突破一份
cache/    工作缓存区 —— 中间产物、上游实验件
```

## 目录结构规范

遵循 GitHub 仓库创建规范：

- `README.md` / `LICENSE` / `.gitignore` / `.gitattributes`
- `.github/workflows/ci.yml` —— 推送即跑双轨验证
- 源码与生成物分离（`src/patched/*_wrapped.c`、`sc_blobs*.{c,h}`、
  `sc_vault.c` 均为生成物，文件头有 `自动生成` 标记）
- 构建产物不入库（`build/out/` 在 `.gitignore` 内）

## 会话绑定规则

新会话开始时：

```bash
bash /sdcard/DSH-Project-Sanctum/scripts/session_bind.sh
```

它会：
1. 建立 `/root/workspace/sanctum` → 项目根 的软链
2. 打印记忆区全文与最新日志
3. 跑一遍功能等价基线，确认环境可用

## 记忆区写入时机

- **重点突破时**：解决了原本卡住的问题
- **整合多个要点时**：几处修复需要合并成一条规则
- 每写一条，都要说明"为什么是这样做，换种做法为什么不行"

当前记忆区已有 13 条"已修正的坑"（M-006），
每一条都是踩过之后记下来的，不是凭空设想。

## 当前状态

| 项 | 状态 |
|----|------|
| 字符串加密 | ✅ 38 条，静态零明文 |
| 间接分发 | ✅ |
| 特征隐藏（comm/cmdline） | ✅ |
| 抗调试四路探针 | ✅ |
| vault 段自解密 | ✅ |
| 完整性自校验 | ✅ 三类篡改实测均降级 |
| ELF 段名加固 | ✅ 16 个段名改名 |
| 控制流平坦化 | ⏸ 原语已备，未接入 |
| bionic 动态链接 | ❌ 需 NDK sysroot（体积 671KB→70KB 的关键） |
| 真机验证 | ❌ 未做 |

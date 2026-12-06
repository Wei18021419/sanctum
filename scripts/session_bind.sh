#!/usr/bin/env bash
# session_bind.sh —— 会话绑定入口
#
# 每新建一个会话，第一件事就是跑这个脚本：
#   1) 建立工作目录软链（/root/workspace/sanctum → 项目根）
#   2) 输出记忆区内容与最新日志路径
#   3) 跑一遍验证基线，确认当前状态可用
#
# 用法: bash scripts/session_bind.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LINK=/root/workspace/sanctum

echo "=========== Sanctum 会话绑定 ==========="
echo "项目根: $ROOT"

if [ -e "$LINK" ] || [ -L "$LINK" ]; then
    echo "工作目录软链: $LINK → $(readlink -f "$LINK")"
else
    ln -sfn "$ROOT" "$LINK" 2>/dev/null && echo "已建立软链: $LINK → $ROOT"
fi

echo
echo "---------- 记忆区 ------------"
sed -n '1,200p' "$ROOT/.memory/MEMORY.md"

echo
echo "---------- 最新日志 ------------"
latest=$(ls -t "$ROOT"/logs/LOG-*.md 2>/dev/null | head -1)
[ -n "$latest" ] && echo "$latest" && sed -n '1,40p' "$latest"

echo
echo "---------- 验证基线 ------------"
( cd "$ROOT" && bash tests/run_equiv.sh 2>&1 | tail -12 )

echo
echo "=========== 绑定完成 ==========="

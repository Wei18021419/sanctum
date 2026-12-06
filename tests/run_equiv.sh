#!/usr/bin/env bash
# run_equiv.sh —— 双轨对拍：原始源码 vs Sanctum 产物
#
# 检查项：
#   1) 同一输入场景下 stdout / stderr / 退出码逐字一致
#   2) 全部加密字符串解密后与原始字面量 sha256 一致
#   3) 产物静态 strings 中不含任何敏感明文
#
# 用法: bash tests/run_equiv.sh
set -u
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
SRC=src/patched
LEG=src/legacy/queries_trace.c
FAIL=0

echo "== 1. 构建原始对照 =="
gcc -O2 -w -o "$WORK/orig" "$LEG" -lm || exit 1

echo "== 2. 构建 Sanctum 产物 =="
gcc -O2 -w -I"$SRC" -o "$WORK/sanctum" \
    "$SRC/sc_glue.c" "$SRC/sc_blobs.c" "$SRC/sc_runtime.c" \
    "$SRC/sc_dispatch_map.c" "$SRC/sc_shield.c" "$SRC/sc_vault.c" "$SRC/sc_verify.c" -lm || exit 1

echo "== 3. 行为对拍（无目标进程场景） =="
"$WORK/orig"    >"$WORK/o1" 2>"$WORK/e1"; R1=$?
"$WORK/sanctum" >"$WORK/o2" 2>"$WORK/e2"; R2=$?
if [ "$R1" != "$R2" ]; then echo "  FAIL 退出码 $R1 vs $R2"; FAIL=1; else echo "  OK   退出码 $R1"; fi
if diff -q "$WORK/o1" "$WORK/o2" >/dev/null; then echo "  OK   stdout 一致"; else echo "  FAIL stdout 不一致"; diff "$WORK/o1" "$WORK/o2"; FAIL=1; fi
if diff -q "$WORK/e1" "$WORK/e2" >/dev/null; then echo "  OK   stderr 一致"; else echo "  FAIL stderr 不一致"; diff "$WORK/e1" "$WORK/e2"; FAIL=1; fi

echo "== 4. 加密字符串解密校验 =="
python3 tests/check_strings.py "$WORK/sanctum" || FAIL=1

echo "== 5. 静态特征扫描 =="
LEAK=0
for k in com.tencent libUE4 "Actors.Data" "观察者" "未找到目标包名" "ULevel/Actors"; do
    n=$(strings -n 4 "$WORK/sanctum" | grep -c -- "$k")
    if [ "$n" != "0" ]; then echo "  FAIL 明文残留: $k ($n)"; LEAK=1; FAIL=1; fi
done
[ "$LEAK" = "0" ] && echo "  OK   无敏感明文残留"

echo
if [ "$FAIL" = "0" ]; then echo "全部通过"; else echo "存在失败项"; fi
rm -rf "$WORK"
exit $FAIL

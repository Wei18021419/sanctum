#!/usr/bin/env bash
# tamper_test.sh —— 篡改检测验证
#
# 目的：证明 sc_verify 不是装饰。构造三种静态篡改，确认产物
#       进入降级路径（零输出、退出码 0），而未篡改版本正常。
set -u
cd "$(dirname "$0")/.."
SRC=src/patched
W=$(mktemp -d)
FAIL=0

gcc -O2 -w -I"$SRC" -o "$W/base" "$SRC"/sc_glue.c "$SRC"/sc_blobs.c \
    "$SRC"/sc_runtime.c "$SRC"/sc_dispatch_map.c "$SRC"/sc_shield.c \
    "$SRC"/sc_vault.c "$SRC"/sc_verify.c -lm || exit 1

echo "== 基线 =="
"$W/base" >"$W/o0" 2>"$W/e0"; R0=$?
echo "  退出码=$R0 stdout=$(wc -c <"$W/o0")B stderr=$(wc -c <"$W/e0")B"
[ "$R0" = "1" ] && echo "  OK 正常路径" || { echo "  FAIL 基线异常"; FAIL=1; }

# ---- 篡改 1: 偏移常量 ----
echo "== 篡改 1: 把 0x180 组件指针偏移改成 0x188 =="
sed 's/0x180ULL, 0x168ULL/0x188ULL, 0x168ULL/' "$SRC"/sc_verify.c > "$W"/v1.c
gcc -O2 -w -I"$SRC" -o "$W"/t1 "$SRC"/sc_glue.c "$SRC"/sc_blobs.c \
    "$SRC"/sc_runtime.c "$SRC"/sc_dispatch_map.c "$SRC"/sc_shield.c \
    "$SRC"/sc_vault.c "$W"/v1.c -lm || { echo "  构建失败"; FAIL=1; }
if [ -x "$W"/t1 ]; then
    "$W"/t1 >"$W/o1" 2>"$W/e1"; R1=$?
    echo "  退出码=$R1 stdout=$(wc -c <"$W/o1")B"
    [ "$R1" = "0" ] && [ ! -s "$W"/o1 ] && echo "  OK 已降级" || { echo "  FAIL 未降级"; FAIL=1; }
fi

# ---- 篡改 2: vault 载荷 ----
echo "== 篡改 2: 改写 vault 载荷首字节 =="
python3 - "$W" <<'PY'
import re, sys, os
W = sys.argv[1]
src = open('src/patched/sc_vault.c', encoding='utf-8').read()
m = re.search(r'(sc_vault_blob\[\d+\] SC_SECT\("vault"\) = \{)(0x[0-9a-f]{2})', src)
assert m, 'blob anchor missing'
new = src[:m.start(2)] + ('0xff' if m.group(2) != '0xff' else '0x00') + src[m.end(2):]
open(os.path.join(W, 'v2.c'), 'w', encoding='utf-8').write(new)
PY
gcc -O2 -w -I"$SRC" -o "$W"/t2 "$SRC"/sc_glue.c "$SRC"/sc_blobs.c \
    "$SRC"/sc_runtime.c "$SRC"/sc_dispatch_map.c "$SRC"/sc_shield.c \
    "$W"/v2.c "$SRC"/sc_verify.c -lm || { echo "  构建失败"; FAIL=1; }
if [ -x "$W"/t2 ]; then
    "$W"/t2 >"$W/o2" 2>"$W/e2"; R2=$?
    echo "  退出码=$R2 stdout=$(wc -c <"$W/o2")B"
    [ "$R2" = "0" ] && [ ! -s "$W"/o2 ] && echo "  OK 已降级" || { echo "  FAIL 未降级"; FAIL=1; }
fi

# ---- 篡改 3: 校验原语常量 ----
echo "== 篡改 3: 把 fnv1a 期望值改掉（模拟校验器被 NOP） =="
sed 's/0x852E469Eu/0x852E469Fu/' "$SRC"/sc_verify.c > "$W"/v3.c
gcc -O2 -w -I"$SRC" -o "$W"/t3 "$SRC"/sc_glue.c "$SRC"/sc_blobs.c \
    "$SRC"/sc_runtime.c "$SRC"/sc_dispatch_map.c "$SRC"/sc_shield.c \
    "$SRC"/sc_vault.c "$W"/v3.c -lm || { echo "  构建失败"; FAIL=1; }
if [ -x "$W"/t3 ]; then
    "$W"/t3 >"$W/o3" 2>"$W/e3"; R3=$?
    echo "  退出码=$R3 stdout=$(wc -c <"$W/o3")B"
    [ "$R3" = "0" ] && [ ! -s "$W"/o3 ] && echo "  OK 已降级" || { echo "  FAIL 未降级"; FAIL=1; }
fi

echo
[ "$FAIL" = "0" ] && echo "篡改检测验证通过" || echo "存在失败项"
rm -rf "$W"
exit $FAIL

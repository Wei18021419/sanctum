#!/usr/bin/env bash
# bionic_symcheck.sh —— 检查 ELF 需要的符号 bionic 能否提供
# 用法: bash build/bionic_symcheck.sh FILE
set -u
LIBDIR=/apex/com.android.runtime/lib64/bionic
F=${1:?need elf}
UND=$(nm -D --undefined-only "$F" 2>/dev/null | awk '{print $2}' | sed 's/@.*//' | sort -u)
[ -z "$UND" ] && { echo "无动态未定义符号"; exit 0; }
MISSING=0
for s in $UND; do
    if ! nm -D --defined-only "$LIBDIR/libc.so" "$LIBDIR/libm.so" \
           /apex/com.android.runtime/lib64/ld-android.so 2>/dev/null \
           | awk '{print $3}' | sed 's/@.*//' | grep -qx "$s"; then
        echo "  缺失: $s"
        MISSING=$((MISSING+1))
    fi
done
echo "未定义符号 $(echo "$UND" | wc -w) 个，bionic 缺失 $MISSING 个"
exit $([ "$MISSING" -eq 0 ] && echo 0 || echo 1)

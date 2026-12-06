#!/usr/bin/env bash
# build_android.sh —— 面向 Android aarch64 的 Sanctum 构建
#
# 两种链接模式，按使用场景选：
#
#   static（默认）
#     静态链接 glibc 的历史产物约 655KB。体积本身就是特征：
#     正常 Android 可执行文件几乎都是动态链接、几十 KB，
#     一个 600KB 以上的静态 ELF 摆在 /data/local/tmp 里非常显眼。
#
#   bionic（--bionic，实验性）
#     直接对 Android bionic 运行时动态链接。产物小，但需要解决 glibc
#     专有符号（__isoc23_strtol / __printf_chk / __errno_location 等）
#     在 bionic 中不存在的问题——当前交叉工具链的 gcc 头文件会生成这些
#     调用，所以本模式会失败并**自动回退**到静态模式，见下方记录。
#     要真正走通需 NDK 的 bionic sysroot，本机没有。
#
# 共同的特征处理：
#   - 段名改名（.text → .zz0 等），常规 readelf/objdump 阅读路径失效
#   - 全部符号 stripped，删除 build-id / .comment
#   - 字符串与常量在静态层面不可见（sc_gen.py 已加密）
#
# 用法:
#   bash build/build_android.sh              # 静态版
#   bash build/build_android.sh --bionic     # bionic 动态版（推荐）
#   bash build/build_android.sh --host       # 本机对拍版
set -u
cd "$(dirname "$0")/.."
SRC=src/patched
OUT=build/out
mkdir -p "$OUT"

CC_ANDROID=aarch64-linux-gnu-gcc
CC_HOST=${CC:-gcc}
COMMON="-O2 -s -fno-asynchronous-unwind-tables -fno-ident -w"
DEFS="-I$SRC"
UNITS="$SRC/sc_glue.c $SRC/sc_blobs.c $SRC/sc_runtime.c $SRC/sc_dispatch_map.c $SRC/sc_shield.c $SRC/sc_vault.c $SRC/sc_verify.c"

# bionic 运行时目录（Android 14 起位于 runtime apex）
BIONIC=/apex/com.android.runtime/lib64/bionic
BIONIC_LD=/apex/com.android.runtime/lib64/ld-android.so

echo "== 生成常量表 =="
( cd "$SRC" && python3 sc_gen.py --src . --out . >/dev/null && \
               python3 sc_vault_gen.py --out . >/dev/null ) || exit 1

build_static() {
    echo "== Android aarch64 (static) =="
    $CC_ANDROID $COMMON -static $DEFS $UNITS -o "$OUT/sanctum-arm64" -lm || return 1
}

build_bionic() {
    echo "== Android aarch64 (bionic dynamic) =="
    if [ ! -f "$BIONIC/libc.so" ]; then
        echo "  跳过：找不到 $BIONIC/libc.so"
        return 1
    fi
    $CC_ANDROID $COMMON $DEFS $UNITS \
        -Wl,--dynamic-linker=/system/bin/linker64 \
        -L"$BIONIC" -lc -lm \
        -o "$OUT/sanctum-arm64-bionic" || return 1
}

build_host() {
    echo "== 本机对拍版 =="
    $CC_HOST $COMMON $DEFS $UNITS -o "$OUT/sanctum-host" -lm || return 1
    python3 build/strip_elf.py "$OUT/sanctum-host" || return 1
}

MODE=static
for a in "$@"; do
    case "$a" in
        --bionic) MODE=bionic ;;
        --host)   build_host ;;
    esac
done

if [ "$MODE" = bionic ]; then
    if build_bionic; then
        TARGET="$OUT/sanctum-arm64-bionic"
    else
        echo "  bionic 直连失败（glibc 专有符号），回退到静态构建"
        # 清理失败产物，避免后续 strip 步骤读到半成品
        rm -f "$OUT/sanctum-arm64-bionic"
        build_static || exit 1
        TARGET="$OUT/sanctum-arm64"
    fi
else
    build_static || exit 1
    TARGET="$OUT/sanctum-arm64"
fi

echo "== 去除构建指纹 =="
python3 build/strip_elf.py "$TARGET" || exit 1

echo "== 产物 =="
for f in "$OUT"/*; do
    printf '%-28s %8s bytes  sha256=%s\n' "$(basename "$f")" "$(stat -c%s "$f")" \
        "$(sha256sum "$f" | cut -c1-16)"
done

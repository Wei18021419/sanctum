#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sc_gen.py —— Sanctum 构建期常量加密器

职责：
  1) 扫描 C 源码中的 SCXX<name>("...") 标记
  2) 每个字符串用独立种子做多轮异或 + 按位置旋转，生成密文表 sc_blobs.c
  3) 生成 sc_blobs_raw.h（密文表声明）
  4) 生成 sc_blobs.h 中的宏声明：SCXX<name>(s) → 解密到调用点栈槽
  5) 输出 sc_manifest.json 供校验阶段使用

解密在 sc_str_open()（sc_runtime.c）中对称执行，静态 strings 查不到明文。

用法: python3 sc_gen.py --src DIR --out DIR
"""
import argparse
import hashlib
import json
import os
import re
import sys

# 注意：不能用 \b 前缀。声明形式生成的是 sc_blob_Xsc_s_…，
# 'SCXX' 前面紧跟的是单词字符 'b'，\b 会判定失败导致整条漏扫。
MARK = re.compile(r'SCXX(Xsc_s_[0-9]+_[0-9]+)\s*\(')
LIT  = re.compile(r'"((?:[^"\\]|\\.)*)"')# 紧随其后的字面量
C_ESCAPES = {'n': '\n', 't': '\t', 'r': '\r', '"': '"', '\\': '\\'}


def unescape(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s):
            out.append(C_ESCAPES.get(s[i + 1], s[i + 1]))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return ''.join(out)


def key_byte(seed, i):
    return ((seed * 16777619) & 0xFF) ^ ((i * 0x37) & 0xFF) ^ ((i * seed // 255) & 0xFF)


def rotl8(b, n):
    n &= 7
    return ((b << n) | (b >> (8 - n))) & 0xFF if n else b


def encrypt(plain, seed):
    data = plain.encode('utf-8')
    sh = (seed >> 3) & 7
    return [rotl8(data[i] ^ key_byte(seed, i), sh) for i in range(len(data))]


def collect(src_dir):
    found = {}
    for root, _, files in os.walk(src_dir):
        for fn in sorted(files):
            if not fn.endswith('.c'):
                continue
            text = open(os.path.join(root, fn), encoding='utf-8',
                        errors='replace').read()
            for m in MARK.finditer(text):
                lit = LIT.match(text, m.end())
                if not lit:
                    continue        # 已改成 sc_str_open(&sc_blob_x, buf, ...) 的形式
                ident, plain = m.group(1), unescape(lit.group(1))
                seed = int.from_bytes(hashlib.sha256(
                    (ident + plain).encode('utf-8')).digest()[:2], 'little') | 1
                found[ident] = (plain, seed)
    return [(k, v[0], v[1]) for k, v in sorted(found.items())]


def emit(items, out_dir):
    c = ['/* 自动生成：sc_gen.py —— 禁止手工编辑 */',
         '#include "sc_core.h"', '']
    for ident, plain, seed in items:
        ct = encrypt(plain, seed)
        body = ','.join('0x%02x' % b for b in ct)
        c.append('static const uint8_t sc_b_%s[%d] SC_SECT("rodata") = {%s};'
                 % (ident, len(ct), body))
    c.append('')
    for ident, plain, seed in items:
        c.append('const sc_str_blob sc_blob_%s SC_SECT("rodata") = '
                 '{(const uint8_t *)sc_b_%s, %du, 0x%04xu};'
                 % (ident, ident, len(plain.encode('utf-8')), seed))
    open(os.path.join(out_dir, 'sc_blobs.c'), 'w', encoding='utf-8').write('\n'.join(c) + '\n')

    raw = ['/* 自动生成：sc_gen.py —— 密文表声明 */',
           '#ifndef SC_BLOBS_RAW_H', '#define SC_BLOBS_RAW_H',
           '#include "sc_core.h"', '']
    for ident, _, _ in items:
        raw.append('extern const sc_str_blob sc_blob_%s;' % ident)
    raw += ['', '#endif', '']
    open(os.path.join(out_dir, 'sc_blobs_raw.h'), 'w', encoding='utf-8').write('\n'.join(raw))

    hdr = ['/* 自动生成：sc_gen.py —— 加密字符串访问层 */',
           '#ifndef SC_BLOBS_H', '#define SC_BLOBS_H', '',
           '#include <stddef.h>', '#include "sc_core.h"', '#include "sc_blobs_raw.h"', '',
           '#define SC_SLOTS 32',
           '#define SC_SLOT_CAP 256', '',
           '/* 同一语句内多个字面量各自取一个栈槽，避免互相覆盖 */',
           'static inline const char *sc_str_slot(const sc_str_blob *b)',
           '{',
           '    static char pool[SC_SLOTS][SC_SLOT_CAP];',
           '    static int idx;',
           '    char *dst = pool[idx];',
           '    idx = (idx + 1) & (SC_SLOTS - 1);',
           '    if (!sc_str_open(b, dst, SC_SLOT_CAP))',
           '        return "";',
           '    return dst;',
           '}', '']
    for ident, _, _ in items:
        hdr.append('#define SCXX%s(s) sc_str_slot(&sc_blob_%s)' % (ident, ident))
    hdr += ['', '#endif /* SC_BLOBS_H */', '']
    open(os.path.join(out_dir, 'sc_blobs.h'), 'w', encoding='utf-8').write('\n'.join(hdr))

    manifest = {'count': len(items),
                'items': [{'symbol': s, 'len': len(p.encode('utf-8')),
                           'sha256': hashlib.sha256(p.encode('utf-8')).hexdigest()}
                          for s, p, _ in items]}
    json.dump(manifest, open(os.path.join(out_dir, 'sc_manifest.json'), 'w'),
              ensure_ascii=False, indent=2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--src', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    items = collect(a.src)
    emit(items, a.out)
    print('sc_gen: %d 个字符串已加密 → %s' % (len(items), a.out))


if __name__ == '__main__':
    sys.exit(main())

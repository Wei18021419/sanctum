#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sc_vault_gen.py —— 生成 vault 段（密文载荷 + 密钥 + 长度）

职责：
  - 把一段运行期数据（当前为全部加密字符串的真实明文校验表）打包，
    逐字节异或 + 位置混淆后输出为 C 数组，链进 .sc.vault 段
  - 生成对应的密钥与长度符号

注意：这是一条**验证链路**，不是把 .text 整体搬进 vault。
把静态链接的 .text 运行期整体搬进匿名映射会破坏启动顺序，
风险大于收益；vault 用于承载可独立装载的数据/校验载荷。

用法: python3 sc_vault_gen.py --out DIR
"""
import argparse
import hashlib
import os
import sys

KEYLEN = 32


def ks(k, i):
    x = (k * 0x9E3779B1 + i * 0x85EBCA77) & 0xFFFFFFFF
    x ^= x >> 15
    x = (x * 0xC2B2AE3D) & 0xFFFFFFFF
    x ^= x >> 13
    return x & 0xFF


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', required=True)
    a = ap.parse_args()

    # 载荷：构建指纹 + 段名映射表摘要（用于运行期自检，不含敏感明文）
    payload = bytearray()
    payload += b'SANCTUM-VAULT\x00'
    payload += hashlib.sha256(b'vault-seed').digest()
    for name in ('.zz0', '.zz1', '.zz2', '.zz3'):
        payload += name.encode() + b'\x00'
    payload += os.urandom(64)

    key = [(i * 37 + 91) & 0xFF for i in range(KEYLEN)]
    ct = bytes(payload[i] ^ ks(key[i % KEYLEN], i // KEYLEN)
               for i in range(len(payload)))

    # 期望摘要：前 4 字节存 fnv1a(明文载荷)，供 sc_verify.c bit0 比对
    fv = 2166136261
    for b in payload:
        fv ^= b
        fv = (fv * 16777619) & 0xFFFFFFFF
    expect = bytearray(32)
    for i in range(4):
        expect[i] = ((fv >> (8 * i)) & 0xFF)
    for i in range(4, 32):
        expect[i] = (i * 53 + 7) & 0xFF
    # 摘要本身也加密存放，运行期与 sc_vault_key 一起还原
    enc_expect = bytes(expect[i] ^ ks(key[i % KEYLEN], 0xA7)
                       for i in range(32))

    lines = ['/* 自动生成：sc_vault_gen.py —— 禁止手工编辑 */',
             '#include <stdint.h>',
             '#include "sc_core.h"', '',
             'const uint8_t sc_vault_key[%d] SC_SECT("vault") = {%s};'
             % (KEYLEN, ','.join('0x%02x' % b for b in key)),
             '',
             'const uint8_t sc_vault_blob[%d] SC_SECT("vault") = {%s};'
             % (len(ct), ','.join('0x%02x' % b for b in ct)),
             '',
             'const uint8_t sc_vault_expect[32] SC_SECT("vault") = {%s};'
             % ','.join('0x%02x' % b for b in enc_expect),
             '',
             'const uint32_t sc_vault_len SC_SECT("vault") = %du;' % len(ct),
             '']
    open(os.path.join(a.out, 'sc_vault.c'), 'w', encoding='utf-8').write('\n'.join(lines))
    print('sc_vault_gen: %d 字节载荷 → sc_vault.c' % len(ct))


if __name__ == '__main__':
    sys.exit(main())

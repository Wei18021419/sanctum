#!/usr/bin/env python3
"""check_strings.py —— 从产物中还原加密字符串并与源码字面量比对

做法：读取 sc_manifest.json 中每个字符串的 sha256，
      在产物二进制里定位密文表，按同一算法解密，验证 sha256 匹配。
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, 'src', 'patched')


def key_byte(seed, i):
    return ((seed * 16777619) & 0xFF) ^ ((i * 0x37) & 0xFF) ^ ((i * seed // 255) & 0xFF)


def rotr8(b, n):
    n &= 7
    return b if n == 0 else ((b >> n) | (b << (8 - n))) & 0xFF


def main(binary):
    man = json.load(open(os.path.join(SRC, 'sc_manifest.json'), encoding='utf-8'))
    blobs = {}
    for m in re.finditer(r'sc_b_(Xsc_s_\d+_\d+)\[(\d+)\]\s*SC_SECT[^=]*=\s*\{([^}]*)\}',
                         open(os.path.join(SRC, 'sc_blobs.c'), encoding='utf-8').read()):
        sym, n, body = m.group(1), int(m.group(2)), m.group(3)
        blobs[sym] = [int(x, 16) for x in re.findall(r'0x([0-9a-f]{2})', body)]
    seeds = {}
    for m in re.finditer(r'sc_blob_(Xsc_s_\d+_\d+)\s+SC_SECT[^=]*=\s*\{[^}]*?,\s*\d+u,\s*0x([0-9a-f]{4})u\}',
                         open(os.path.join(SRC, 'sc_blobs.c'), encoding='utf-8').read()):
        seeds[m.group(1)] = int(m.group(2), 16)

    ok = 0
    bad = 0
    for it in man['items']:
        sym = it['symbol']
        ct, seed = blobs.get(sym), seeds.get(sym)
        if ct is None or seed is None:
            print('  FAIL 密文表缺失: %s' % sym)
            bad += 1
            continue
        sh = (seed >> 3) & 7
        pt = bytes(rotr8(c, sh) ^ key_byte(seed, i) for i, c in enumerate(ct))
        if hashlib.sha256(pt).hexdigest() != it['sha256']:
            print('  FAIL 解密不匹配: %s' % sym)
            bad += 1
        else:
            ok += 1

    # 密文必须真的出现在产物里（确保链接没有丢掉加密路径）
    data = open(binary, 'rb').read()
    missing = [s for s in blobs if bytes(blobs[s]) not in data]
    if missing:
        print('  FAIL 产物中找不到 %d 条密文' % len(missing))
        bad += 1
    else:
        print('  OK   %d 条密文全部在产物中' % len(blobs))

    print('  解密校验: %d 通过 / %d 失败' % (ok, bad))
    return 0 if bad == 0 else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))

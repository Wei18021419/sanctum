#!/usr/bin/env python3
"""check_verify_consts.py —— 复算 sc_verify.c 里 bit3 的离线常量

sc_verify.c 用两个已知输入验证 fnv1a 与 sc_ks 未被改写。
本脚本独立复算，防止 C 侧常量算错导致永久降级。
"""
import sys

def fnv1a(data):
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h

def ks(k, i):
    x = (k * 0x9E3779B1 + i * 0x85EBCA77) & 0xFFFFFFFF
    x ^= x >> 15
    x = (x * 0xC2B2AE3D) & 0xFFFFFFFF
    x ^= x >> 13
    return x & 0xFF

probe = bytes([0x00, 0x5A, 0xC3, 0x7E])
expect = {
    'fnv1a(probe)': 0x852E469E,
    'ks(0x39,7)':   0xD7,
    'ks(0xC4,0x11)': 0x22,
}
got = {
    'fnv1a(probe)': fnv1a(probe),
    'ks(0x39,7)':   ks(0x39, 7),
    'ks(0xC4,0x11)': ks(0xC4, 0x11),
}
bad = 0
for k in expect:
    ok = expect[k] == got[k]
    print('  %-14s 期望=0x%X 实算=0x%X %s' % (k, expect[k], got[k], 'OK' if ok else 'FAIL'))
    bad += 0 if ok else 1
sys.exit(1 if bad else 0)

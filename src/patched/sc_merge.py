#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sc_merge.py —— 预处理：把跨行相邻的字符串字面量合并成单行

C 里 "\n" "b" 等价于 "\nb"。本步只是把这种写法压成一行，
供 sc_wrap.py 按行处理。语义完全不变。
"""
import re
import sys

PAT = re.compile(r'"((?:[^"\\]|\\.)*)"[ \t]*\n[ \t]*"((?:[^"\\]|\\.)*)"')

def main(src, dst):
    s = open(src, encoding='utf-8').read()
    prev = None
    while prev != s:
        prev = s
        s = PAT.sub(lambda m: '"%s%s"' % (m.group(1), m.group(2)), s)
    open(dst, 'w', encoding='utf-8').write(s)
    print('sc_merge: 跨行字面量已合并 → %s' % dst)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])

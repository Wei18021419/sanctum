#!/usr/bin/env python3
"""gen_expect.py —— 从 manifest 生成 tests/expect_strings.txt

保留每条加密字符串的 sha256 前 16 位，作为跨版本对拍基线：
即使密文种子变化，解密后的明文摘要也必须保持一致。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
man = json.load(open(os.path.join(HERE, '..', 'src', 'patched', 'sc_manifest.json'),
                     encoding='utf-8'))
lines = ['# 加密字符串对照基线（由 tests/gen_expect.py 生成，勿手改）',
         '# 格式: <符号名>\\t<明文 sha256 前 16 位>']
for it in man['items']:
    lines.append('%s\t%s' % (it['symbol'], it['sha256'][:16]))
open(os.path.join(HERE, 'expect_strings.txt'), 'w', encoding='utf-8').write(
    '\n'.join(lines) + '\n')
print('expect_strings.txt: %d 条' % len(man['items']))

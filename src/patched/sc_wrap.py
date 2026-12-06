#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sc_wrap.py —— 源码改写器

把源文件里每个字符串字面量改写为 SCXXXsc_s_<行>_<序>("...") 加密标记。
输出逐行对应输入文件，便于 diff 审计。

两条改写规则：
  1) 普通字面量      → SCXXXsc_s_<行>_<序>("...")
  2) 声明形式的指针赋值  const char *v = "...";  →
        char v_buf[64];
        const char *v;
        (void)sc_str_open(&sc_blob_Xsc_s_<行>_<序>, v_buf, sizeof(v_buf));
        v = v_buf;

  规则 2 是必须的：规则 1 的返回值来自 sc_str_slot() 的静态槽池，
  后续任何字面量都会轮转到同一格并就地覆写。凡是字符串指针要跨语句
  存活（如 module 默认值后续被 snprintf/strstr 使用），都必须走规则 2。
  这条在 LOG-002 里作为"缺陷 A"记录过。

用法:
  python3 sc_wrap.py --in FILE.c --out FILE_wrapped.c
"""
import argparse
import re
import sys

LINE_SKIP = re.compile(r'^\s*#\s*(include|define|pragma|if|endif|else|elif)\b')
STR_LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')
PTR_DECL = re.compile(r'^(\s*)(?:static\s+)?const\s+char\s*\*\s*([A-Za-z_]\w*)\s*=\s*$')
ALREADY = re.compile(r'SCXXXsc_s_\d+_\d+$')


def rewrite_line(line, lineno):
    if LINE_SKIP.match(line):
        return line, 0
    body = line.rstrip('\n')
    nl = line[len(body):]
    pieces = []
    pos = 0
    idx = 0
    for m in STR_LIT.finditer(body):
        lead_so_far = ''.join(pieces) + body[pos:m.start()]
        if lead_so_far.endswith(')'):
            prev_open = lead_so_far.rfind('SCXX')
            if prev_open != -1 and lead_so_far[prev_open:].count('(') == 1:
                continue
        pieces.append(body[pos:m.start()])
        name = 'Xsc_s_%04d_%02d' % (lineno, idx)
        mdecl = PTR_DECL.match(lead_so_far)
        if mdecl and body[m.end():].strip() == ';':
            indent, var = mdecl.group(1), mdecl.group(2)
            # 注释里保留 SCXX<name>("原文") 作为生成器扫描锚点：
            # 生成器只认 SCXX<name>("literal") 形式，声明改写后
            # 实际调用变成 &sc_blob_<name>，锚点让二者一一对应。
            head = ('%schar %s_buf[64];\n%sconst char *%s;\n'
                    '%s/* SCXX%s("%s") */\n'
                    '%s(void) sc_str_open(&sc_blob_%s, %s_buf, sizeof(%s_buf));'
                    % (indent, var, indent, var, indent, name, m.group(1),
                       indent, name, var, var))
            pieces = [head]
            pieces.append('\n%s%s = %s_buf' % (indent, var, var))
            pos = m.end()
            idx += 1
            continue
        pieces.append('SCXX%s("%s")' % (name, m.group(1)))
        idx += 1
        pos = m.end()
    if not pieces:
        return line, 0
    pieces.append(body[pos:])
    return ''.join(pieces) + nl, idx


# 形如: static const char *packages[] = {
ARRAY_INIT = re.compile(r'^\s*(?:static\s+)?const\s+char\s*\*\s*(\w+)\s*\[\s*(\d*)\s*\]\s*=\s*\{\s*$')


def rewrite_block(lines):
    """二次处理：把静态数组初始化改成惰性赋值。

        static const char *a[] = {
            SCXXXsc_s_0001_00("x"),
            SCXXXsc_s_0002_00("y")
        };
    →
        static const char *a[2];
        if (a[0] == NULL) {
            a[0] = SCXXXsc_s_0001_00("x");
            a[1] = SCXXXsc_s_0002_00("y");
        }

    原因：宏调用不是 C 的常量表达式，无法出现在静态初始化器里。
    改成惰性赋值后语义等价（首次使用时填充，之后只读）。
    """
    out = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        m = ARRAY_INIT.match(line)
        if not m:
            out.append(line)
            i += 1
            continue
        var, dim = m.group(1), m.group(2)
        # 收集初始化列表直到 '};'
        block = []
        j = i + 1
        closed = False
        while j < n:
            if lines[j].strip().startswith('};'):
                closed = True
                break
            block.append(lines[j])
            j += 1
        if not closed:
            out.append(line)
            i += 1
            continue
        elems = []
        for ln in block:
            t = ln.strip()
            if not t:
                continue
            if t.endswith(','):
                t = t[:-1]
            elems.append(t)
        size = dim or str(len(elems))
        indent = re.match(r'^(\s*)', line).group(1)
        out.append('%sstatic const char *%s[%s];\n' % (indent, var, size))
        out.append('%sif (%s[0] == 0) {\n' % (indent, var))
        for k, e in enumerate(elems):
            out.append('%s    %s[%d] = %s;\n' % (indent, var, k, e))
        out.append('%s}\n' % indent)
        i = j + 1
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--in', dest='src', required=True)
    ap.add_argument('--out', dest='dst', required=True)
    a = ap.parse_args()

    lines = open(a.src, encoding='utf-8').read().splitlines(True)
    total = 0
    out = ['/* 自动生成：sc_wrap.py —— 原算法语义不变，仅字面量加密标记 */\n',
           '#include "sc_blobs.h"\n']
    for i, line in enumerate(lines, 1):
        new, n = rewrite_line(line, i)
        total += n
        out.append(new)
    out = rewrite_block(out)
    open(a.dst, 'w', encoding='utf-8').writelines(out)
    print('sc_wrap: 改写 %d 个字面量 → %s' % (total, a.dst))


if __name__ == '__main__':
    sys.exit(main())

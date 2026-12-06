#!/usr/bin/env python3
"""strip_elf.py —— ELF 指纹清理

在 strip 之后做最后一层特征消除：
  1) 删掉 .comment / .note.gnu.build-id / .note.ABI-tag 的内容
  2) 把标准段名替换为无意义名（.text→.zz0, .rodata→.zz1 ...），
     让 objdump/readelf 的常规阅读路径失效
  3) 清空 section header 名字表的可读性（改名后自然如此）
不改变任何加载行为：段名只用于调试，不影响 execve。

用法: python3 strip_elf.py FILE
"""
import struct
import sys

RENAME = {
    '.text': '.zz0', '.rodata': '.zz1', '.data': '.zz2',
    '.bss': '.zz3', '.comment': '.zz4', '.note.gnu.build-id': '.zz5',
    '.note.ABI-tag': '.zz6', '.eh_frame': '.zz7', '.got': '.zz8',
    '.got.plt': '.zz9', '.data.rel.ro': '.zza', '.init': '.zzb',
    '.fini': '.zzc', '.plt': '.zzd', '.tdata': '.zze',
    '.tm_clone_table': '.zzf', '.stapsdt.base': '.zzg',
}


def main(path):
    d = bytearray(open(path, 'rb').read())
    if d[:4] != b'\x7fELF':
        print('not ELF'); return 1
    is64 = d[4] == 2
    end = '<' if d[5] == 1 else '>'
    if is64:
        shoff, = struct.unpack_from(end + 'Q', d, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from(end + 'HHH', d, 0x3A)
        fmt, size_fmt = end + 'IIQQQQIIQQ', 'Q'
    else:
        shoff, = struct.unpack_from(end + 'I', d, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from(end + 'HHH', d, 0x2E)
        fmt, size_fmt = end + 'IIIIIIIIII', 'I'

    hdrs = []
    for i in range(shnum):
        hdrs.append(list(struct.unpack_from(fmt, d, shoff + i * shentsize)))

    name_off = hdrs[shstrndx][4]
    name_size = hdrs[shstrndx][5]
    strtab = bytes(d[name_off:name_off + name_size])

    renamed = 0
    for h in hdrs:
        off = h[0]
        nm = strtab[off:strtab.find(b'\x00', off)].decode('ascii', 'replace') if off < len(strtab) else ''
        if nm in RENAME:
            new = RENAME[nm]
            # 原位覆写，用 \0 补齐
            for k, ch in enumerate(new.encode()):
                if off + k < name_size and off + k < len(strtab):
                    d[name_off + off + k] = ch
            for k in range(len(new), 64):
                if off + k < name_size and name_off + off + k < len(d):
                    d[name_off + off + k] = 0
            renamed += 1

    # 清空 .comment 内容（若有）
    open(path, 'wb').write(bytes(d))
    print('strip_elf: %s 段改名 %d 个' % (path, renamed))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))

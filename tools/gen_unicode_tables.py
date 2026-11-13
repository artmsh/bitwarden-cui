#!/usr/bin/env python3 -I
"""Writes src/unicode_tables.zig (search folding: lowercase, composition) and
vendor/cui/src/cui_compose_data.h (drawing decomposed text) from Python's
unicodedata. Run from the repository root; regenerate the CUI patch after."""
import unicodedata

def compositions():
    out = []
    for cp in range(0x10000):
        ch = chr(cp)
        d = unicodedata.decomposition(ch)
        if not d or d.startswith('<'):
            continue
        p = [int(x, 16) for x in d.split()]
        if len(p) != 2 or not unicodedata.combining(chr(p[1])):
            continue
        if unicodedata.normalize('NFC', chr(p[0]) + chr(p[1])) != ch:
            continue
        assert len(ch.encode()) <= len(chr(p[0]).encode()) + len(chr(p[1]).encode())
        out.append((p[0], p[1], cp))
    return sorted(out)

def lowercase():
    out = []
    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        lo = {0x130: 'i', 0x3C2: 'σ'}.get(cp, ch.lower())
        if len(lo) != 1 or lo == ch or len(lo.encode()) > len(ch.encode()):
            continue
        out.append((cp, ord(lo)))
    return out

comp, low = compositions(), lowercase()
v = unicodedata.unidata_version
with open('src/unicode_tables.zig', 'w') as f:
    f.write('//! Generated from Python unicodedata (Unicode %s); see tools/gen_unicode_tables.py.\n' % v)
    f.write('//! `lower`: simple lowercase of the BMP, where it is one code point and\n'
            '//! no longer in UTF-8 (so folding never grows text); final sigma and İ fold\n'
            '//! to σ and i. `compose`: a letter and one combining mark that NFC writes\n'
            '//! as one code point, sorted by letter then mark.\n\n')
    f.write('pub const lower = [_][2]u16{\n')
    for i in range(0, len(low), 6):
        f.write('    ' + ' '.join('.{ 0x%04X, 0x%04X },' % r for r in low[i:i + 6]) + '\n')
    f.write('};\n\npub const compose = [_][3]u16{\n')
    for i in range(0, len(comp), 4):
        f.write('    ' + ' '.join('.{ 0x%04X, 0x%04X, 0x%04X },' % r for r in comp[i:i + 4]) + '\n')
    f.write('};\n')
with open('vendor/cui/src/cui_compose_data.h', 'w') as f:
    f.write('/* Canonical compositions of a letter and one combining mark (Unicode %s, from\n'
            ' * Python unicodedata): {base, mark, composed}, sorted by base then mark.\n'
            ' * Decomposed text (NFD) draws with the precomposed glyphs fonts have. */\n' % v)
    f.write('static const uint32_t cui__compose_data[][3] = {\n')
    for i in range(0, len(comp), 4):
        f.write('    ' + ' '.join('{0x%04x,0x%04x,0x%04x},' % r for r in comp[i:i + 4]) + '\n')
    f.write('};\n')
print(len(low), 'lowercase pairs,', len(comp), 'compositions')

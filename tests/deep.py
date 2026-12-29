# SPDX-License-Identifier: GPL-3.0-or-later
"""Independently follow child VCNs, including keys held by non-leaf pages."""
from pathlib import Path
import sys

folder = Path(sys.argv[1])
pages = (folder / 'pages').read_bytes()
root = (folder / 'root').read_bytes()
bitmap = int.from_bytes((folder / 'bitmap').read_bytes(), 'little')
names = (folder / 'names').read_text().splitlines()
expected = [f'{i:0230}' for i in range(536)]
assert sorted(n for n in names if n not in ('.', '..')) == expected
assert len(pages) % 4096 == 0 and len(pages) > 64 * 4096
assert bitmap == (1 << (len(pages) // 4096)) - 1
seen, depths, ordered = set(), set(), []


def read(data, pos, length):
    assert 0 <= pos <= len(data) - length
    return int.from_bytes(data[pos:pos + length], 'little')


def walk(node, level):
    start = read(node, 0, 4)
    limit = read(node, 4, 4)
    assert 16 <= start <= limit <= read(node, 8, 4) <= len(node)
    if node[12] == 0:
        depths.add(level)
    while start < limit:
        size = read(node, start + 8, 2)
        flags = read(node, start + 12, 2)
        assert size >= 16 and not size % 8 and start + size <= limit
        assert flags <= 3 and flags & 1 == node[12]
        if flags & 1:
            child = read(node, start + size - 8, 8)
            assert child not in seen and child < len(pages) // 4096
            seen.add(child)
            page = pages[4096 * child:4096 * (child + 1)]
            assert page[:4] == b'INDX' and read(page, 16, 8) == child
            walk(page[24:], level + 1)
        if flags & 2:
            assert start + size == limit
            return
        count = node[start + 80]
        assert read(node, start + 10, 2) == 66 + 2 * count
        ordered.append(node[start + 82:start + 82 + 2 * count].decode('utf-16le'))
        start += size
    raise AssertionError('Missing final index entry')


walk(root[16:], 0)
assert len(seen) == len(pages) // 4096 and len(depths) == 1 and min(depths) >= 3
assert ordered == expected
print(f'Checked all {len(seen)} INDX pages at depth {min(depths)} with {len(ordered)} names')

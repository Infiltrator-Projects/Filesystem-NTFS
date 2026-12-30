#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
g++ -O2 -Iinclude -Imodule -std=c++20 -Wall -Wextra -Werror tests/deep.cpp -ldl -o "$work/deep"
for sector in 512 4096;do
    i="$work/dir$sector.img"
    "$work/deep" "$1" "$sector" "$i"
    test "$(ntfscat "$i" "/tree/$(printf %0230d 511)")" = branch
    test "$(ntfscat "$i" "/tree/$(printf %0230d 399)")" = spanning
    ntfsls -p /tree "$i" > "$work/names"
    # Stream the index. The ntfsinfo read-all helper rejects values
    # above 64 KiB. ntfscat reads and applies the native INDX fixups.
    ntfscat -a 0xa0 -n '$I30' "$i" /tree > "$work/pages"
    ntfscat -a 0xb0 -n '$I30' "$i" /tree > "$work/bitmap"
    ntfscat -a 0x90 -n '$I30' "$i" /tree > "$work/root"
    python3 tests/deep.py "$work"
    ntfsfix -n "$i"
done
g++ -O2 -Iinclude -Imodule -std=c++20 -Wall -Wextra -Werror -Wno-missing-field-initializers tests/large-index.cpp -ldl -o "$work/large-index"
"$work/large-index" "$1" "$work/many.img"
test "$(ntfscat "$work/many.img" /many/added)" = present
ntfsls -p /many "$work/many.img" > "$work/large-names"
# Skip the self entry when ntfsls includes it.
test "$(grep -cv '^\.$' "$work/large-names")" = 32768
grep -qx renamed "$work/large-names"
grep -qx added "$work/large-names"
ntfsfix -n "$work/many.img"

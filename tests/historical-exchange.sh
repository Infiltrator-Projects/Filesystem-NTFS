#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
so=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
g++ -std=c++20 -O2 -Wall -Wextra -Werror -Iinclude -Imodule tests/historical-exchange.cpp -ldl -o "$work/check"
cd "$work"
./check "$so"
printf exchange > external
for origin in earlier fresh;do
    for sector in 512 4096;do
        for version in 1.2 3.0;do
            image="$origin-$version-$sector.img"
            ntfsinfo -m "$image" | grep -F "Volume Version: $version"
            ntfsfix -n "$image"
            test "$(ntfscat "$image" /new/renamed)" = arBCDve
            test "$(ntfscat "$image" /new/file-052)" = newslot
            ntfscat "$image" /link > value
            test "$(wc -c <value)" = 8207
            ntfscat -n history "$image" /new/item | cmp - value
            ntfscp "$image" external /Saved
            ./check "$so" "$sector" "$image"
            ntfsinfo -m returned.img | grep -F "Volume Version: $version"
            ntfsfix -n returned.img
            test "$(ntfscat returned.img /new/renamed)" = returned
            rm returned.img
            echo "NTFS $origin $version $sector short-record exchange and mirror verification PASS"
        done
    done
done

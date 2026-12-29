#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# NTFS-3G is only needed for this independent test.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
so=$(realpath "$1")
g++ -O2 -std=c++20 -Wall -Wextra -Werror -Iinclude -Imodule tests/native-clusters.cpp -ldl -o "$tmp/check"
cd "$tmp"
head -c 77767 /dev/urandom > original
head -c 77767 /dev/urandom > second
cp original expected
dd if=second of=expected bs=1 count=4101 seek=4094 conv=notrunc status=none
for sector in 512 4096; do
    for cluster in 512 1024 2048 4096 8192 16384 32768 65536;do
        if (( cluster < sector ));then continue;fi
        truncate -s64M disk.img
        mkntfs -F -Q -s "$sector" -c "$cluster" -L Test disk.img
        ntfscp -f disk.img original /proof.bin
        ntfscp -f -N Native disk.img original /proof.bin
        ./check "$so" ntfs "$sector" disk.img original /proof.bin returned.img second
        ntfscat returned.img /RETURN.BIN |cmp - second
        ntfscat returned.img /proof.bin |cmp - expected
        ntfscat -n Native returned.img /proof.bin |cmp - expected
        ntfscat -n Reply returned.img /RETURN.BIN |cmp - original
        test "$(ntfscat -n Tiny returned.img /RETURN.BIN)" = native-test
        ntfsfix -n returned.img
        echo "NTFS sector $sector cluster $cluster independent exchange PASS"
        rm -- disk.img returned.img
    done
done

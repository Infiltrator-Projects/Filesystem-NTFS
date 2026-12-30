#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# NTFS-3G is only needed for this independent test.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
so=$(realpath "$1")
g++ -O2 -std=c++20 -Wall -Wextra -Werror -Iinclude -Imodule tests/native-clusters.cpp -ldl -o "$tmp/check"
g++ -O2 -std=c++20 -Wall -Wextra -Werror -Iinclude -Imodule tests/security.cpp -ldl -o "$tmp/security"
g++ -O2 -std=c++20 -Wall -Wextra -Werror -Iinclude -Imodule tests/listed.cpp -ldl -o "$tmp/listed"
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

for sector in 512 4096;do
    ./security "$so" "$sector" rights.img
    ntfsfix -n rights.img
    rm -- rights.img
done
# Real extension records from an independent writer.
for sector in 512 4096;do
    truncate -s64M list.img
    mkntfs -F -Q -s "$sector" -c 4096 list.img
    printf main > value
    ntfscp -f list.img value /series
    for k in $(seq -w 0 31);do
        printf 'native-%s' "$k" > value
        ntfscp -f -N "side$k" list.img value /series
    done
    ./listed "$so" "$sector" list.img updated.img
    test "$(ntfscat updated.img /series)" = done
    test "$(ntfscat updated.img /adjacent)" = fresh
    test "$(ntfscat -n more47 updated.img /adjacent | tail -c 4)" = last
    test "$(ntfscat -n more21 updated.img /adjacent)" = more21
    for k in $(seq -w 0 31);do
        expected=native-$k
        if [[ "$k" == 31 ]];then expected=edited-31;fi
        test "$(ntfscat -n "side$k" updated.img /series)" = "$expected"
    done
    ntfsfix -n updated.img
    echo "Independent named stream readback at sector $sector PASS"
    rm -- list.img updated.img
done

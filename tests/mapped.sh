#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
so=$(realpath "$1")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
gcc -std=gnu11 -D_FILE_OFFSET_BITS=64 -D_GNU_SOURCE tests/mapped-fixture.c -lntfs-3g -lpthread -o "$tmp/oracle"
gcc -std=gnu11 -D_FILE_OFFSET_BITS=64 -D_GNU_SOURCE tests/reparse-fixture.c -lntfs-3g -lpthread -o "$tmp/setlink"
gcc -std=gnu11 -D_FILE_OFFSET_BITS=64 -D_GNU_SOURCE tests/object-fixture.c -lntfs-3g -lpthread -o "$tmp/object-fixture"
for test in sparse compression reparse object-exchange mixed-exchange;do
    g++ -std=c++20 -O2 -Wall -Wextra -Werror -Iinclude -Imodule "tests/$test.cpp" -ldl -o "$tmp/$test"
done
cd "$tmp"
./mixed-exchange "$so" exact.img
test "$(ntfscat exact.img /Names/Readme)" = A
test "$(ntfscat exact.img /Names/readme)" = C
test "$(ntfscat exact.img /names/Readme)" = D
test "$(ntfscat exact.img /names/alias)" = B
echo "NTFS-3G independently distinguished POSIX names and hard link"
./oracle virtual.img virtual
echo "NTFS-3G read the 1 TiB sparse stream across multiple FILE records"
rm exact.img virtual.img
# Independently read both streams from each cold checkpoint. Bound disk
# consumption to six images even when the full matrix runs on one guest.
for revision in 30 1;do
    for sector in 512 1024 2048 4096;do
        ./mixed-exchange "$so" "$sector" "$revision"
        for i in {0..5};do
            ntfscat "mixed-$i.img" /link | cmp - "mixed-$i.data"
            ntfscat -n auxiliary "mixed-$i.img" /main | cmp - "mixed-$i.ads"
            rm "mixed-$i.img" "mixed-$i.data" "mixed-$i.ads"
        done
    done
done
echo "NTFS-3G independently read 96 fragmented data and named streams"
python3 - <<'PY'
from pathlib import Path
import random
sample=bytearray(b'thesame!'*8192+bytes(65536)+random.Random(771).randbytes(65536)+b'aBCDxyz123'*10501+bytes(123))
Path("content").write_bytes(sample)
sample[65532:65541]=b'boundary!'
Path("compressed.expected").write_bytes(sample)
sample=bytearray(458752)
sample[:4]=b'head'
sample[131070:131074]=b'abcd'
sample[-4:]=b'last'
Path("sparse.expected").write_bytes(sample)
PY
touch empty
truncate -s64M link.img
mkntfs -F -Q -s 512 -c 4096 link.img
ntfscp -f link.img empty /fixture
cp link.img object.img
./object-fixture object.img prepare
./object-exchange "$so" object.img
./object-fixture object.img verify
ntfscp -f link.img empty /lx
./setlink link.img
./reparse "$so" link.img lx-return.img
./setlink lx-return.img verify
for cluster in 512 1024 2048 4096 8192 16384 32768 65536;do
    for kind in sparse compressed;do
        if [[ $kind == compressed && $cluster -gt 4096 ]];then continue;fi
        truncate -s64M disk.img
        mkntfs -F -Q -s 512 -c "$cluster" disk.img
        ntfscp -f disk.img empty /fixture
        ./oracle disk.img "$kind" <content
        if [[ $kind == compressed ]];then
            ./compression "$so" disk.img /fixture content returned.img
        else
            ./sparse "$so" disk.img returned.img
        fi
        ntfscat returned.img /fixture |cmp - "$kind.expected"
        ntfsfix -n returned.img
        echo "Independent $kind test passed for $cluster byte clusters"
        rm -- disk.img returned.img
    done
done

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
b=$1 name=$2
id=${name,,}
so=$(realpath "$b/$name.so")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if [[ $id == ufs1 ]];then "$b/test_module";else "$b/test_probe";fi
"$b/test_contract" "$so" "$id"
for s in 512 4096;do
    "$b/test_lifecycle" "$so" "$id" "$s"
    if [[ $id == ufs1 ]];then
        "$b/test_format" "$so" "$work/small-$s" 1 "$s"
        "$b/test_format" "$so" "$work/large-$s" 1 "$s" 2048
    fi
done

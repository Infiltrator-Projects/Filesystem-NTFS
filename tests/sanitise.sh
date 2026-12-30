#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Instrument only the test builds. The installed driver stays freestanding.
set -euo pipefail
name=$1
base=build/sanitise
mkdir -p "$base"
so="$PWD/$base/$name.so"
opts=(-O1 -g -Iinclude -Imodule -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
"${CXX:-g++}" -std=c++20 -fPIC -shared -fvisibility=hidden -DSANITISE "${opts[@]}" src/provider.cpp -o "$so"
"${CXX:-g++}" -std=c++20 -no-pie "${opts[@]}" tests/test_contract.cpp -ldl -o "$base/contract"
"${CC:-gcc}" -std=c11 -no-pie "${opts[@]}" tests/test_lifecycle.c -ldl -o "$base/lifecycle"
export ASAN_OPTIONS=detect_leaks=0
"$base/contract" "$so" "${name,,}"
for s in 512 4096;do "$base/lifecycle" "$so" "${name,,}" "$s";done
# Exercise the same authenticated multi-record conversion under ASan/UBSan.
# OpenSSL belongs only to this independent test executable.
if [[ ${EFS_ORACLE:-0} == 1 ]] && grep -qw aes /proc/cpuinfo; then
    "${CXX:-g++}" -std=c++20 -no-pie "${opts[@]}" tests/efs.cpp -ldl -lcrypto -o "$base/efs"
    "$base/efs" "$so"
fi

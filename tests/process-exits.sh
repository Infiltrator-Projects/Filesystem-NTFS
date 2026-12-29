#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
g++ -O2 -std=c++20 -Wall -Wextra -Werror -Iinclude -Imodule tests/process-exits.cpp -ldl -o "$tmp/test"
"$tmp/test" "$(realpath "$1")"

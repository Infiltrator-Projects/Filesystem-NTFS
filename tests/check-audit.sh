#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
page=docs/SPECIFICATION-AUDIT.md
awk -F' *[|] *' '
function fail(why) {print FILENAME ":" NR ": " why > "/dev/stderr"; bad=1}
$2 ~ /^(Native|Tested|Partial|Open|Total)$/ {
    if ($2 in expected || $3 !~ /^[0-9]+$/) fail("invalid totals")
    expected[$2]=$3+0
}
$2 ~ /^[A-Z][A-Z0-9]*-[0-9]+$/ {
    if (seen[$2]++ || NF!=7 || !length($4) || !length($5) || $6 !~ /\]\(\.\.\//) fail("malformed or duplicate row " $2)
    if ($3 !~ /^(Native|Tested|Partial|Open)$/) fail("unknown evidence " $3)
    count[$3]++; count["Total"]++
}
END {
    if (length(expected)!=5 || !count["Total"]) fail("missing assessment")
    for (k in expected) if (expected[k]!=count[k]+0) fail("count mismatch " k)
    if (bad) exit 1
    print count["Total"],"specification rows and totals consistent"
}' "$page"
grep -Eo '\]\(\.\./[A-Za-z0-9_./-]+\)' "$page" | sort -u | while read -r reference; do
    path=${reference:5:-1}
    [[ -s $path ]] || { echo "Missing audit reference $path" >&2;exit 1; }
done

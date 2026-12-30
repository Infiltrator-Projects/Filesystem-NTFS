#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
export LC_ALL=C
module=$1
readelf -hW "$module" | grep -F "DYN (Shared object file)" >/dev/null
# The Common V2 firmware loader accepts the base amd64 ELF profile.
# Some host toolchains enable a GNU property segment by default.
headers=$(readelf -lW "$module")
if grep -Eq '^[[:space:]]*GNU_PROPERTY[[:space:]]' <<<"$headers"; then
    echo "Unexpected GNU property segment in the firmware module" >&2
    exit 1
fi
imports=$(nm -Du "$module")
dynamic=$(readelf -dW "$module")
sections=$(readelf -SW "$module")
relocations=$(readelf -rW "$module")
if [[ -n $imports || $dynamic == *'(NEEDED)'* || $dynamic == *"(SONAME)"* || $sections == *'.infiltrator_boot'* ]]; then
    echo "The filesystem must be one standalone ELF: $module" >&2
    exit 1
fi
# BOOT maps the image directly. No process runtime runs constructors.
if grep -Eq '\((PREINIT_ARRAY|INIT|INIT_ARRAY|FINI|FINI_ARRAY)\)' <<<"$dynamic"; then
    echo "Unexpected startup or shutdown routine in $module" >&2
    exit 1
fi
if grep 'R_X86_64_' <<<"$relocations" | grep -v 'R_X86_64_RELATIVE'; then exit 1; fi
test "$(nm -D --defined-only "$module" | awk '{print $NF}')" = infiltrator_filesystem_api_v2

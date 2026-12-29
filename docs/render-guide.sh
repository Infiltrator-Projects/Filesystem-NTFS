#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Optional documentation tools. The module build needs none of them.
set -euo pipefail
cd "$(dirname "$0")/.."
export SOURCE_DATE_EPOCH=1798502400
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/fonts" "$work/cache" build
grep -oE '>[^<>]+</text>' docs/GUIDE.svg |sed -e 's/^>//' -e 's@</text>$@@' > "$work/labels"
for style in Book Bold;do
  face=$(fc-match -f '%{file}' "DejaVu Sans:style=$style")
  pyftsubset "$face" --text-file="$work/labels" --output-file="$work/fonts/$style.ttf" \
    --layout-features='' --no-hinting --desubroutinize --no-glyph-names --no-recalc-timestamp
done
printf '<fontconfig><dir>%s/fonts</dir><cachedir>%s/cache</cachedir></fontconfig>\n' "$work" "$work" > "$work/fonts.conf"
FONTCONFIG_FILE="$work/fonts.conf" inkscape docs/GUIDE.svg --export-area-page --export-filename="$work/front.pdf"
qpdf --empty --deterministic-id --object-streams=generate --recompress-flate --compression-level=9 --pages "$work/front.pdf" 1 docs/REFERENCE.pdf 1-z -- build/GUIDE.pdf
qpdf --check build/GUIDE.pdf
test "$(pdfinfo build/GUIDE.pdf | awk '/^Pages:/ {print $2}')" = 18
pdftotext -f 1 -l 1 -layout build/GUIDE.pdf "$work/page"
grep -Fq 'infiltrator_filesystem_api_v2' "$work/page"
echo 'Review build/GUIDE.pdf before copying it to docs and preview.'

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
name=$1 so=$2 profile=$3 flags=$4
id=${name,,}
version=$(<VERSION)
pkg=infiltrator-filesystem-$id
pdf=docs/$name.pdf
[[ $(uname -m) == x86_64 && -s $pdf && -s $so ]]
if [[ -f SOURCE-REVISION && -f SOURCE-EPOCH ]];then
    rev=$(<SOURCE-REVISION);epoch=$(<SOURCE-EPOCH)
elif git rev-parse --verify HEAD >/dev/null 2>&1; then
    rev=$(git rev-parse HEAD);epoch=$(git show -s --format=%ct HEAD)
    if [[ -n $(git status --porcelain) ]];then rev+=-modified;fi
else
    rev=unversioned;epoch=1798502400
fi
[[ $rev =~ ^[a-zA-Z0-9._-]+$ && $epoch =~ ^[0-9]+$ ]]
export SOURCE_DATE_EPOCH=$epoch
lto=disabled
case $profile in
    portable) ;;
    aggressive) version+=+native1; lto=enabled ;;
    *) exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/DEBIAN" dist
install -Dm755 "$so" "$root/System/Filesystems/$name.so"
install -Dm644 "$pdf" "$root/System/Resources/Documentation/Filesystem-$name.pdf"
digest(){ sha256sum "$1" |cut -d' ' -f1; }
cat > "$root/DEBIAN/control" <<CONTROL
Package: $pkg
Version: $version
Architecture: amd64
Section: admin
Priority: optional
Maintainer: Infiltrator Projects <noreply@infiltrator-projects.invalid>
X-Infiltrator-Source-Revision: $rev
X-Infiltrator-Native-Profile: $profile
X-Infiltrator-LTO: $lto
X-Infiltrator-PGO: disabled
X-Infiltrator-Cflags: $flags
X-Infiltrator-Resource-SHA256: $(digest "$so")
X-Infiltrator-PDF-SHA256: $(digest "$pdf")
Description: Common V2 $name provider for InfiltratorOS
 Contains one C++20 filesystem module and its engineering reference.
 Use disposable images for qualification. See the manual for format limits.
CONTROL
find "$root" -type d -exec chmod 0755 '{}' +
find "$root" -exec touch --date="@$SOURCE_DATE_EPOCH" '{}' +
out="dist/${pkg}_${version}_amd64.deb"
dpkg-deb --root-owner-group -Zxz -z9 --build "$root" "$out"
dpkg-deb -x "$out" "$work/out"
cmp "$so" "$work/out/System/Filesystems/$name.so"
cmp "$pdf" "$work/out/System/Resources/Documentation/Filesystem-$name.pdf"
[[ $(find "$work/out" -type f |wc -l) == 2 ]]

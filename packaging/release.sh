#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/.."
name=$(awk '/^NAME :=/{print $3}' Makefile)
version=$(<VERSION)
revision=$(git rev-parse HEAD)
[[ $revision =~ ^[0-9a-f]{40}$ && -z $(git status --porcelain) ]]
make -s deb
package=$(<packaging/package-name)
asset="release/${package}-$version-native-installer.run"
deb="dist/${package}_${version}_amd64.deb"
[[ $(dpkg-deb -f "$deb" X-Infiltrator-Source-Revision) == "$revision" ]]
mkdir -p release
[[ -z "$(find release -maxdepth 1 -mindepth 1 -print -quit)" ]]
cp -- "$deb" release/
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source"
git archive "$revision" -- Makefile VERSION LICENSE include module src \
    docs/FILESYSTEM_COMMON_ABI_V2.md "docs/$name.pdf" packaging/{install,deb}.sh packaging/package-name \
    tools/contracts.sha256 tests/check-single-driver.sh | tar -xf - -C "$work/source"
epoch=$(git show -s --format=%ct "$revision")
printf '%s\n' "$revision" >"$work/source/SOURCE-REVISION"
printf '%s\n' "$epoch" >"$work/source/SOURCE-EPOCH"
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -C "$work/source" -cf "$work/source.tar" .
digest=$(sha256sum "$work/source.tar" | cut -d' ' -f1)
base64 "$work/source.tar" >"$work/payload"
test "$(wc -c <packaging/bootstrap.in)" -lt 8192
sed -e "s/@REVISION@/$revision/g;s/@DIGEST@/$digest/g" \
    -e "/^base64 --decode /r $work/payload" packaging/bootstrap.in > "$asset"
chmod 0755 "$asset"
bash -n "$asset"
grep -Fq "$revision" "$asset"
sha256sum release/*

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/.."
name=$(awk '/^NAME :=/{print $3}' Makefile)
version=$(<VERSION)
revision=$(git rev-parse HEAD)
[[ $revision =~ ^[0-9a-f]{40}$ && -z $(git status --porcelain) ]]
make -s deb
asset="release/filesystem-${name,,}-$version-native-installer.run"
deb="dist/infiltrator-filesystem-${name,,}_${version}_amd64.deb"
[[ $(dpkg-deb -f "$deb" X-Infiltrator-Source-Revision) == "$revision" ]]
mkdir -p release
[[ -z "$(find release -maxdepth 1 -mindepth 1 -print -quit)" ]]
cp -- "$deb" release/
sed "s/@REVISION@/$revision/g;s/@REPOSITORY@/Filesystem-$name/g" packaging/bootstrap.in > "$asset"
chmod 0755 "$asset"
bash -n "$asset"
test "$(wc -c < "$asset")" -lt 8192
grep -Fq "$revision" "$asset"
sha256sum release/*

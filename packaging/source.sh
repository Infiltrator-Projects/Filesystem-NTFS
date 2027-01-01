#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Package a source-only, offline, build-only runner from a clean local revision.
set -euo pipefail
name=$1
version=$(<VERSION)
mkdir -p dist
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/src"
if [[ -f SOURCE-REVISION && -f SOURCE-EPOCH ]];then
    cp -a docs include module packaging src tests tools preview Makefile LICENSE VERSION README.md SOURCE-* "$work/src/"
else
    [[ -z $(git status --porcelain) ]]
    git archive HEAD |tar -xf - -C "$work/src"
    git rev-parse HEAD >"$work/src/SOURCE-REVISION"
    git show -s --format=%ct HEAD >"$work/src/SOURCE-EPOCH"
fi
epoch=$(<"$work/src/SOURCE-EPOCH")
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -C "$work/src" -cJf "$work/source.xz" .
hash=$(sha256sum "$work/source.xz" |cut -d' ' -f1)
package=$(<packaging/package-name)
runner="dist/${package}_${version}_amd64.run"
sed "s/_ARCHIVE_HASH_/$hash/g" packaging/offline.in > "$runner"
cat "$work/source.xz" >> "$runner"
chmod 755 "$runner"

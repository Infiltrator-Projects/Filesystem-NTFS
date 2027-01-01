#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the checked-out revision and install only on explicit invocation of
# the release installer. The offline runner always remains build-only.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
name=$(awk '/^NAME :=/{print $3}' "$root/Makefile")
package=$(<"$root/packaging/package-name")
version=$(<"$root/VERSION")
profile=aggressive
output=''
build_only=0
while (( $# )); do
    case $1 in
        --profile) profile=$2; shift 2 ;;
        --build-only) build_only=1; shift ;;
        --output) output=$2; shift 2 ;;
        --system-package-mode) shift ;;
        *) echo "Unknown option $1" >&2; exit 2 ;;
    esac
done
[[ "$profile" == portable || "$profile" == aggressive ]]
if [[ $profile == aggressive ]]; then version+=+native1; fi
if (( build_only ));then
    [[ -n "$output" ]] || { echo 'Supply --output DIRECTORY with --build-only.' >&2; exit 2; }
else
    [[ -z "$output" ]] || { echo 'Use --build-only with --output.' >&2; exit 2; }
    previous=$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null || true)
    if [[ -n "$previous" ]] && dpkg --compare-versions "$previous" gt "$version"; then
        echo "Refusing to downgrade $package from $previous to $version" >&2; exit 1
    fi
fi
if [[ -f "$root/SOURCE-REVISION" && -f "$root/SOURCE-EPOCH" ]]; then
    rev=$(<"$root/SOURCE-REVISION")
else
    rev=$(git -C "$root" rev-parse HEAD)
fi
[[ $rev =~ ^[0-9a-f]{40}$ ]]
make -sC "$root" PROFILE="$profile" deb
filename="${package}_${version}_amd64.deb"
deb="$root/dist/$filename"
[[ $(dpkg-deb -f "$deb" X-Infiltrator-Source-Revision) == "$rev" ]]
if (( build_only )); then
    mkdir -p -- "$output"
    [[ ! -e "$output/$filename" && ! -L "$output/$filename" ]]
    install -m644 "$deb" "$output/$filename"
    echo "$output/$filename"
    exit 0
fi
if (( EUID == 0 ));then dpkg --install "$deb";else sudo dpkg --install "$deb";fi
so=/System/Libraries/Filesystems/NTFS.so
pdf=/System/Resources/Manuals/Filesystems/NTFS.pdf
[[ $(dpkg-query -W -f='${Status}' "$package") == 'install ok installed' ]]
[[ $(dpkg-query -W -f='${Version}' "$package") == "$version" ]]
[[ $(dpkg-query -W -f='${X-Infiltrator-Native-Profile}' "$package") == "$profile" ]]
[[ $(dpkg-query -W -f='${X-Infiltrator-Source-Revision}' "$package") == "$rev" ]]
[[ $(dpkg-query -W -f='${X-Infiltrator-Resource-SHA256}' "$package") == "$(sha256sum "$so" |cut -d' ' -f1)" ]]
[[ $(dpkg-query -W -f='${X-Infiltrator-PDF-SHA256}' "$package") == "$(sha256sum "$pdf" |cut -d' ' -f1)" ]]
[[ $(dpkg-query -S "$so") == "$package: $so" && $(dpkg-query -S "$pdf") == "$package: $pdf" ]]
echo "Installed and verified $package $version"

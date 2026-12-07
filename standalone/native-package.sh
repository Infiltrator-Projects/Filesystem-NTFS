#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Production compilation and Debian packaging only. QA is an independent CI step.
set -euo pipefail
umask 022
export LC_ALL=C
root=$(cd "$(dirname "$0")/.." && pwd -P)
repo='Filesystem-NTFS'
module='NTFS.so'
slug=$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')
package="infiltrator-$slug"
version=$(cat "$root/VERSION")
revision=$(git -C "$root" rev-parse HEAD)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$revision" =~ ^[0-9a-f]{40}$ ]]
[[ "$(dpkg --print-architecture)" == amd64 ]]
fail() { echo "$repo: $*" >&2; exit 1; }
as_root() { if [[ $(id -u) == 0 ]]; then "$@"; else sudo "$@"; fi; }
prepare_workspace() {
    [[ ! -L /Temporary ]] || fail '/Temporary must not be a symbolic link'
    if [[ ! -d /Temporary ]]; then as_root install -d -m 1777 /Temporary; fi
    [[ -w /Temporary ]] || fail '/Temporary is not writable'
    work=$(mktemp -d "/Temporary/$slug.XXXXXXXX")
    export TMPDIR="$work" TMP="$work" TEMP="$work"
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}
dependencies() {
    local missing=() p
    for p in build-essential binutils cmake git pkg-config libssl-dev libsqlite3-dev dpkg-dev autoconf automake libtool libgcrypt20-dev; do
        if [[ "$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null || true)" != 'install ok installed' ]]; then
            missing+=("$p")
        fi
    done
    if (( ${#missing[@]} )); then
        as_root apt-get -o DPkg::Lock::Timeout=-1 update
        as_root apt-get -o DPkg::Lock::Timeout=-1 install -y --no-install-recommends "${missing[@]}"
    fi
}
digest() { sha256sum "$1" | awk '{print $1}'; }
inspect() {
    local so=$1
    [[ -f "$so" && ! -L "$so" && "$(basename "$so")" == "$module" ]]
    readelf -h "$so" > "$work/elf-header"
    grep -Fq 'DYN (Shared object file)' "$work/elf-header"
    grep -Fq 'Advanced Micro Devices X86-64' "$work/elf-header"
    [[ "$(nm -D --defined-only --format=posix "$so" | awk '{sub(/@.*/, "", $1); print $1}' | sort -u)" == infiltrator_filesystem_api_v2 ]]
    readelf -dW "$so" > "$work/elf-dynamic"
    local lib
    depends=libc6
    while IFS= read -r lib; do
        case "$lib" in
            libc.so.6|libpthread.so.0|libm.so.6|ld-linux-x86-64.so.2) ;;
            libcrypto.so.3) depends+=', libssl3t64 | libssl3' ;;
            libsqlite3.so.0) depends+=', libsqlite3-0' ;;
            libstdc++.so.6) depends+=', libstdc++6' ;;
            libgcc_s.so.1) depends+=', libgcc-s1' ;;
            *) fail "Unexpected NTFS runtime dependency: $lib" ;;
        esac
    done < <(awk '/\(NEEDED\)/ {gsub(/[][]/, "", $NF); print $NF}' "$work/elf-dynamic" | sort -u)
}
build_package() {
    local profile=$1 output=$2 stage="$work/stage" so doc ver lto depends
    mkdir -p "$stage/System/Filesystems" "$stage/System/Resources/Documentation" "$stage/DEBIAN"
    so="$stage/System/Filesystems/$module"
    doc="$stage/System/Resources/Documentation/$repo.pdf"
    ver=$version
    lto=disabled
    if [[ "$profile" == aggressive ]]; then
        ver="$version+native1"; lto=enabled
    fi
    local flags
    if [[ "$profile" == aggressive ]]; then flags=(-O3 -march=native -mtune=native -flto -DNDEBUG)
    else flags=(-O2 -march=x86-64 -mtune=generic -DNDEBUG); fi
    cmake -S "$root" -B "$work/build" -DBUILD_TESTING=OFF -DCMAKE_BUILD_TYPE=Release \
        "-DCMAKE_C_FLAGS_RELEASE=${flags[*]}" "-DCMAKE_CXX_FLAGS_RELEASE=${flags[*]}" -DCMAKE_SKIP_RPATH=ON
    cmake --build "$work/build" --parallel 2 --target ntfs-driver
    install -m 0755 "$work/build/$module" "$so"
    inspect "$so"
    install -m 0644 "$root/docs/NTFS.pdf" "$doc"
    [[ "$(head -c 5 "$doc")" == '%PDF-' ]]
    chmod 0755 "$so"
    {
        printf 'Package: %s\nVersion: %s\nArchitecture: amd64\n' "$package" "$ver"
        printf 'Section: admin\nPriority: optional\n'
        printf 'Maintainer: Infiltrator Projects <noreply@infiltrator-projects.invalid>\n'
        printf 'Depends: %s\n' "$depends"
        printf 'X-Infiltrator-Source-Revision: %s\nX-Infiltrator-Native-Profile: %s\n' "$revision" "$profile"
        printf 'X-Infiltrator-LTO: %s\nX-Infiltrator-PGO: disabled\n' "$lto"
        printf 'X-Infiltrator-Cflags: %s\n' "${flags[*]}"
        printf 'X-Infiltrator-Resource-SHA256: %s\nX-Infiltrator-PDF-SHA256: %s\n' "$(digest "$so")" "$(digest "$doc")"
        printf 'Description: Independent %s filesystem shared object for InfiltratorOS\n Installs the filesystem module and its PDF.\n' "$module"
    } > "$stage/DEBIAN/control"
    (cd "$stage" && md5sum "System/Filesystems/$module" "System/Resources/Documentation/$repo.pdf" > DEBIAN/md5sums)
    mkdir -p "$(dirname "$output")"
    dpkg-deb --root-owner-group --build "$stage" "$output"
    mkdir "$work/verify"
    dpkg-deb -x "$output" "$work/verify"
    [[ "$(find "$work/verify" ! -type d | wc -l)" == 2 ]]
    cmp "$so" "$work/verify/System/Filesystems/$module"
    cmp "$doc" "$work/verify/System/Resources/Documentation/$repo.pdf"
    [[ "$(dpkg-deb -f "$output" Package)" == "$package" && "$(dpkg-deb -f "$output" Version)" == "$ver" ]]
}
verify_install() {
    local ver=$1 profile=$2 so="/System/Filesystems/$module" doc="/System/Resources/Documentation/$repo.pdf"
    inspect "$so"
    [[ "$(dpkg-query -W -f='${Status}' "$package")" == 'install ok installed' ]]
    [[ "$(dpkg-query -W -f='${Version}' "$package")" == "$ver" ]]
    [[ "$(dpkg-query -W -f='${X-Infiltrator-Native-Profile}' "$package")" == "$profile" ]]
    [[ "$(dpkg-query -W -f='${X-Infiltrator-Source-Revision}' "$package")" == "$revision" ]]
    [[ "$(dpkg-query -W -f='${X-Infiltrator-Resource-SHA256}' "$package")" == "$(digest "$so")" ]]
    [[ "$(dpkg-query -W -f='${X-Infiltrator-PDF-SHA256}' "$package")" == "$(digest "$doc")" ]]
    [[ "$(dpkg-query -S "$so")" == "$package: $so" && "$(dpkg-query -S "$doc")" == "$package: $doc" ]]
    printf 'Installed and verified %s (%s)\n' "$so" "$ver"
}
case "${1:-}" in
release)
    [[ $# == 1 ]]
    prepare_workspace
    dependencies
    mkdir -p "$root/dist"
    [[ -z "$(ls -A "$root/dist")" ]] || fail 'Refusing to mix release artifacts'
    build_package portable "$root/dist/${package}_${version}_amd64.deb"
    runfile="$root/dist/$slug-$version-native-installer.run"
    sed -e "s/@REVISION@/$revision/g" -e "s/@REPOSITORY@/$repo/g" "$root/standalone/native-run.sh.in" > "$runfile"
    chmod 0755 "$runfile"
    sha256sum "$root/dist/"*
    ;;
install)
    shift
    profile=aggressive; build_only=0; output=''; system=0
    while (( $# )); do
        case "$1" in
            --profile) [[ $# -ge 2 ]]; profile=$2; shift ;;
            --build-only) build_only=1 ;;
            --output) [[ $# -ge 2 ]]; output=$2; shift ;;
            --system-package-mode) system=1 ;;
            *) fail "Unknown option $1" ;;
        esac
        shift
    done
    [[ "$profile" == portable || "$profile" == aggressive ]] || fail 'Invalid build profile'
    [[ "$build_only" == 1 && -n "$output" || "$build_only" == 0 && -z "$output" ]] || fail 'Use --build-only with --output DIRECTORY'
    [[ "$system" == 0 || $(id -u) == 0 ]] || fail 'System package mode requires root'
    ver=$version; [[ "$profile" != aggressive ]] || ver="$version+native1"
    if [[ "$build_only" == 0 ]]; then
        installed=$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null || true)
        if [[ -n "$installed" ]] && dpkg --compare-versions "$installed" gt "$ver"; then fail "Refusing downgrade from $installed to $ver"; fi
    fi
    prepare_workspace
    dependencies
    if [[ "$build_only" == 1 ]]; then
        mkdir -p "$output"; output=$(realpath "$output")
    else
        output="$work"
    fi
    deb="$output/${package}_${ver}_amd64.deb"
    [[ ! -e "$deb" ]] || fail "Output already exists: $deb"
    build_package "$profile" "$deb"
    if [[ "$build_only" == 1 ]]; then printf '%s\n' "$deb"; exit 0; fi
    as_root dpkg --install "$deb"
    verify_install "$ver" "$profile"
    ;;
*) fail 'Usage: native-package.sh release | install [--profile portable|aggressive] [--build-only --output DIRECTORY]' ;;
esac

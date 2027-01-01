#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Only QEMU disks and a disposable OVMF variable store are used. This test
# extracts the release DEB without installing it or replacing host keys.
set -euo pipefail
export LC_ALL=C
boot=$(realpath "${1:?BOOT source directory}")
common=$(realpath "${2:?BOOT Common V2 include directory}")
package=$(realpath "${3:?candidate package directory}")
case ${BOOT_V2_SECTOR:-} in 512|4096) ;; *) exit 2 ;; esac
id=ntfs
name=NTFS
test "$(git -C "$boot" rev-parse HEAD)" = 81c8f77bf41bf36a36dcf314245d27d1740d4639
test "$(git hash-object "$common/infiltratr/filesystem_module_v2.h")" = 2ef886bebb4e4e62290b1285fab630d4ec695f99
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
out="$work/drivers"
mkdir -p "$out/$id" "$work/kernel"
pkg=$(<packaging/package-name)
deb="$package/${pkg}_$(cat VERSION)_amd64.deb"
test -f "$deb"
test "$(dpkg-deb -f "$deb" Package)" = "$pkg"
sha256sum "$deb"
dpkg-deb -x "$deb" "$work/tree"
mapfile -t modules < <(find "$work/tree/System/Libraries/Filesystems" -maxdepth 1 -name '*.so')
test "${#modules[@]}" -eq 1
test "${modules[0]}" = "$work/tree/System/Libraries/Filesystems/NTFS.so"
driver="$out/$id/$name.so"
test ! -L "${modules[0]}"
cp "${modules[0]}" "$driver"
sha256sum "$driver"
cd "$boot"
cc -std=c11 -O2 -Wall -Wextra -Werror -I"$common" tests/released_media.c -o "$out/create" -ldl
cc -std=c11 -O2 -Wall -Wextra -Werror -fno-tree-loop-distribute-patterns -I"$common" \
    tests/common_v2_media_test.c src/core/common_v2_{elf,module,memory}.c -o "$out/check"
"$out/check" "$driver" "$id"
make COMMON_V2_INCLUDE="$common" gnuefi
curl -fsSL --retry 3 https://deb.debian.org/debian/pool/main/e/edk2/ovmf_2025.02-8+deb13u1_all.deb -o "$work/ovmf.deb"
echo "78e0d54df11fc77406cb7a0bc9a39e5bca6d1cbe06556b91d9a73491c52decdf  $work/ovmf.deb" | sha256sum -c -
dpkg-deb -x "$work/ovmf.deb" "$work/ovmf"
export BOOT_V2_OVMF_DIR="$work/ovmf/usr/share/OVMF"
# Use BOOT's unmodified tests. They verify that this file system supplied
# the payload and compare every byte of the data volume after execution.
env -u BOOT_V2_TEST_KERNEL -u BOOT_V2_EXPECT_RELEASE bash tests/released-handoff.sh "$out" "$id"
image=$(apt-cache depends linux-image-generic | awk '/Depends: linux-image-[0-9]/ { name=$2 } END { print name }')
[[ $image =~ ^linux-image-[0-9][0-9a-zA-Z.+-]*$ ]]
release=${image#linux-image-}
(cd "$work/kernel" && apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources \
    -o Dir::Etc::sourceparts=- -o Acquire::Retries=3 download "linux-image-unsigned-$release")
dpkg-deb -x "$work/kernel"/linux-image-unsigned-*.deb "$work/kernel/extracted"
export BOOT_V2_TEST_KERNEL="$work/kernel/extracted/boot/vmlinuz-$release"
test -s "$BOOT_V2_TEST_KERNEL"
sha256sum "$BOOT_V2_TEST_KERNEL"
BOOT_V2_EXPECT_RELEASE="$release" bash tests/released-handoff.sh "$out" "$id"

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
name=$1
id=${name,,}
pkg=filesystem-$id
[[ $(<packaging/package-name) == "$pkg" ]]
version=$(<VERSION)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
so=System/Libraries/Filesystems/NTFS.so
pdf=System/Resources/Manuals/Filesystems/NTFS.pdf
. tools/isolated-root.sh
prepare_test_root "$root" "$so" "$pdf"
db=(dpkg --force-not-root --log="$work/dpkg.log" --root="$root")
query=(dpkg-query --admindir "$root/var/lib/dpkg")
targets=()
if [[ -n ${RELEASE_DEB:-} ]];then targets+=("$RELEASE_DEB"); fi
targets+=("dist/${pkg}_${version}_amd64.deb" "dist/${pkg}_${version}+native1_amd64.deb")
for deb in "${targets[@]}";do
    [[ $(dpkg-deb -f "$deb" Package) == "$pkg" ]]
    [[ -z $(dpkg-deb -f "$deb" Depends) ]]
    ctrl=$(mktemp -d "$work/control.XXXXXX")
    dpkg-deb -e "$deb" "$ctrl"
    [[ -f $ctrl/control && -z $(find "$ctrl" -mindepth 1 ! -name control ! -name md5sums -print) ]]
    dpkg-deb -c "$deb" |awk '$2 != "root/root" {exit 1}'
    "${db[@]}" --install "$deb"
    [[ $("${query[@]}" -W -f='${Status}' "$pkg") == 'install ok installed' ]]
    [[ $("${query[@]}" -W -f='${Version}' "$pkg") == "$(dpkg-deb -f "$deb" Version)" ]]
    [[ $("${query[@]}" --search "/$so") == "$pkg: /$so" ]]
    [[ $("${query[@]}" --search "/$pdf") == "$pkg: /$pdf" ]]
    if [[ $deb == "${RELEASE_DEB:-}" ]];then continue;fi
    cmp "docs/$name.pdf" "$root/$pdf"
    [[ $(sha256sum "$root/$so" |cut -d' ' -f1) == "$(dpkg-deb -f "$deb" X-Infiltrator-Resource-SHA256)" ]]
    bash tests/check-single-driver.sh "$root/$so"
    build/test_contract "$root/$so" "$id"
done
"${db[@]}" --remove "$pkg"
[[ ! -e $root/$so && ! -e $root/$pdf ]]
"${db[@]}" --install "dist/${pkg}_${version}_amd64.deb"
"${db[@]}" --purge "$pkg"
[[ ! -e $root/$so && ! -e $root/$pdf ]]
echo 'Isolated package upgrade, installed module checks and removal passed'

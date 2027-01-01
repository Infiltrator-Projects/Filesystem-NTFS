#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Test a real package in a disposable dpkg database. A single-UID container
# cannot chown files to uid 0. Map only its test paths to the current user.
# check-package.sh independently verifies ownership inside the actual DEB.
prepare_test_root() {
    local base=$1 path mode entry
    shift
    [[ -n $work && $base == "$work/"* && $base != / && ! -L $base ]]
    mkdir -p "$base/var/lib/dpkg"
    if (( EUID == 0 )); then return; fi
    local user="#$(id -u)" group="#$(id -g)"
    for entry in System/ System/Libraries/ System/Libraries/Filesystems/ System/Resources/ System/Resources/Manuals/ System/Resources/Manuals/Filesystems/ "$@"; do
        mode=0644
        if [[ $entry == */ || $entry == *.so ]];then mode=0755;fi
        path="/${entry%/}"
        dpkg-statoverride --root "$base" --add "$user" "$group" "$mode" "$path"
    done
}

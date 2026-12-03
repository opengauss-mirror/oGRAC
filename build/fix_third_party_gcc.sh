#!/bin/bash
# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.
#
# Fix openEuler GCC 10.3 binarylibs for non-openEuler systems (e.g. Ubuntu 24.04).
# The prebuilt GCC 10.3 tarball contains hardcoded absolute paths from the
# openEuler build machine (/data/autobuild/gcc10.3/...).  These paths do not
# exist on Ubuntu, causing libtool to fail with:
#   "cannot find the library '/data/autobuild/gcc10.3/gcc/lib/../lib64/libstdc++.la'"
# and system cmake to crash when LD_LIBRARY_PATH points at the older libstdc++.
#
# This script:
# - removes stale libtool .la files that embed /data/autobuild paths;
# - fixes hardcoded prefix paths in GCC headers (auto-host.h);
# - sets RUNPATH on GCC internal binaries so they find their own shared libs
#   without relying on a globally exported LD_LIBRARY_PATH.

function fix_third_party_gcc10()
{
    local gcc_dir=$1
    local ogdb_code_path=$2
    local real_libdir="${gcc_dir}/gcc/lib64"

    if [[ ! -d "${gcc_dir}" ]]; then
        echo "Warning: GCC directory not found: ${gcc_dir}"
        return 0
    fi

    # 1) Remove stale libtool .la files that contain hardcoded /data/autobuild paths.
    # libtool will then link directly against the .so files instead of chasing
    # non-existent absolute paths recorded on the openEuler build machine.
    find "${gcc_dir}" "${ogdb_code_path}/open_source" -name '*.la' -type f -print0 2>/dev/null | \
    while IFS= read -r -d '' la_file; do
        if grep -q '/data/autobuild' "${la_file}" 2>/dev/null; then
            echo "[fix_gcc10] removing stale ${la_file}"
            rm -f "${la_file}"
        fi
    done

    # 2) Fix hardcoded prefix paths in GCC headers (e.g. auto-host.h).
    find "${gcc_dir}" -name 'auto-host.h' -type f -print0 2>/dev/null | \
    while IFS= read -r -d '' h_file; do
        if grep -q '/data/autobuild' "${h_file}" 2>/dev/null; then
            echo "[fix_gcc10] fixing ${h_file}"
            sed -i "s|/data/autobuild/gcc10.3|${gcc_dir}|g" "${h_file}"
        fi
    done

    # 3) Set RUNPATH on GCC binaries so LD_LIBRARY_PATH is not needed.
    local patchelf_bin
    patchelf_bin=$(command -v patchelf 2>/dev/null)
    if [[ -z "${patchelf_bin}" ]]; then
        echo "Warning: patchelf not found, skipping GCC binary RUNPATH fix."
        return 0
    fi

    local rpath="${real_libdir}:${gcc_dir}/isl/lib:${gcc_dir}/mpc/lib:${gcc_dir}/mpfr/lib:${gcc_dir}/gmp/lib"
    local gcc_version_dir
    gcc_version_dir=$(find "${gcc_dir}/gcc/libexec/gcc" -maxdepth 1 -type d 2>/dev/null | head -n 1)

    if [[ -z "${gcc_version_dir}" ]]; then
        return 0
    fi

    # Use env -i to avoid the openEuler libstdc++ conflict that crashes patchelf
    # when the inherited LD_LIBRARY_PATH points at GCC 10.3 libs.
    echo "[fix_gcc10] setting RUNPATH on GCC binaries using ${patchelf_bin}"
    for bin in "${gcc_version_dir}/cc1" \
               "${gcc_version_dir}/cc1plus" \
               "${gcc_version_dir}/lto1" \
               "${gcc_version_dir}/lto-wrapper" \
               "${gcc_dir}/gcc/bin/gcc" \
               "${gcc_dir}/gcc/bin/g++"; do
        if [[ -f "${bin}" ]]; then
            if env -i "${patchelf_bin}" --set-rpath "${rpath}" "${bin}"; then
                echo "[fix_gcc10] RUNPATH set for ${bin}"
            else
                echo "[fix_gcc10] warning: failed to set RUNPATH for ${bin}"
            fi
        fi
    done
}

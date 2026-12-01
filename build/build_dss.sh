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


set -e
ENV_TYPE=$(uname -m)
CURRENT_PATH=$(dirname $(readlink -f $0))
OGDB_CODE_PATH=$(readlink -f "${CURRENT_PATH}/..")
source "${CURRENT_PATH}"/fix_third_party_gcc.sh
BUILD_TYPE=$1
THIRD_PARTY_PATH=$2
CHECK_ONLY=$3
WITHOUT_DEPS_ARG=$4
if [[ ${THIRD_PARTY_PATH} == "--check-only" ]];then
    THIRD_PARTY_PATH=""
    CHECK_ONLY="--check-only"
fi
if [[ ${CHECK_ONLY} == "--without-deps" ]];then
    CHECK_ONLY=""
    WITHOUT_DEPS_ARG="--without-deps"
fi
if [[ ! -d ${OGDB_CODE_PATH} ]];then
    mkdir -p ${OGDB_CODE_PATH}
fi

if [[ ${BUILD_TYPE} == "release" ]] || [[ x"${BUILD_TYPE}" == x"" ]];then
    BUILD_TYPE="Release"
else
    BUILD_TYPE="Debug"
fi
echo "BUILD_TYPE:${BUILD_TYPE}"

function get_binarylibs_arch_suffix() {
    if [[ ${ENV_TYPE} == "aarch64" ]];then
        echo "arm"
    else
        echo "x86_64"
    fi
}

function get_display_path() {
    local path=$1
    local normalized_path
    local root_name=$(basename "${OGDB_CODE_PATH}")
    if normalized_path=$(readlink -m "${path}" 2>/dev/null);then
        path="${normalized_path}"
    fi

    if [[ "${path}" == "${OGDB_CODE_PATH}" ]];then
        echo "${root_name}"
    elif [[ ${path} == "${OGDB_CODE_PATH}/"* ]];then
        echo "${root_name}/${path#${OGDB_CODE_PATH}/}"
    else
        echo "${path}"
    fi
}

function get_os_release_value() {
    local key=$1
    if [[ ! -f /etc/os-release ]];then
        return
    fi

    grep -E "^${key}=" /etc/os-release | head -n 1 | cut -d= -f2 | tr -d '"'
}

function is_open_euler() {
    local os_id=$(get_os_release_value ID)
    [[ ${os_id} == "openEuler" ]] || [[ ${os_id} == "openeuler" ]]
}

function get_open_euler_version() {
    if ! is_open_euler;then
        return 1
    fi

    local os_version=$(get_os_release_value VERSION_ID)
    if [[ x"${os_version}" == x"" ]];then
        echo "Error: cannot identify openEuler version from /etc/os-release, VERSION_ID is empty." >&2
        exit 1
    fi

    echo "${os_version}"
}

function get_expected_binarylibs_names() {
    local arch_suffix=$(get_binarylibs_arch_suffix)
    local os_version
    if ! os_version=$(get_open_euler_version);then
        return 1
    fi

    case "${os_version}" in
        24.03*)
            echo "openGauss-third_party_binarylibs_openEuler_2403_${arch_suffix}"
            ;;
        22.03*)
            echo "openGauss-third_party_binarylibs_openEuler_2203_${arch_suffix}"
            ;;
        20.03*)
            echo "openGauss-third_party_binarylibs_openEuler_${arch_suffix}"
            echo "openGauss-third_party_binarylibs_openEuler_2003_${arch_suffix}"
            ;;
        *)
            echo "Error: unsupported openEuler version: ${os_version}. Supported versions: 20.03, 22.03, 24.03." >&2
            exit 1
            ;;
    esac
}

function check_open_euler_version() {
    if ! is_open_euler;then
        return
    fi

    local os_version
    if ! os_version=$(get_open_euler_version);then
        exit 1
    fi

    case "${os_version}" in
        20.03* | 22.03* | 24.03*)
            return
            ;;
        *)
            echo "Error: unsupported openEuler version: ${os_version}. Supported versions: 20.03, 22.03, 24.03." >&2
            exit 1
            ;;
    esac
}

function print_expected_binarylibs() {
    local search_dir=$1
    local expected_name
    if is_open_euler;then
        for expected_name in $(get_expected_binarylibs_names); do
            echo "Expected directory: $(get_display_path "${search_dir}/${expected_name}")"
            echo "Expected package:   $(get_display_path "${search_dir}/${expected_name}.tar.gz")"
        done
    else
        echo "Expected directory: $(get_display_path "${search_dir}")/openGauss-third_party_binarylibs*"
        echo "Expected package:   $(get_display_path "${search_dir}")/openGauss-third_party_binarylibs*.tar.gz"
    fi
}

function print_third_party_check_info() {
    local search_dir=$1
    local arch_suffix=$(get_binarylibs_arch_suffix)
    local os_id
    local os_version

    echo "[INFO ] Third-party binarylibs search path: $(get_display_path "${search_dir}")"
    echo "[INFO ] Current architecture: ${ENV_TYPE}, binarylibs arch suffix: ${arch_suffix}"
    if is_open_euler;then
        os_version=$(get_open_euler_version)
        echo "[INFO ] openEuler ${os_version} detected, use exact third-party binarylibs match."
        return
    fi

    os_id=$(get_os_release_value ID)
    os_version=$(get_os_release_value VERSION_ID)
    if [[ x"${os_id}" == x"" ]];then
        os_id="unknown"
    fi
    if [[ x"${os_version}" == x"" ]];then
        os_version="unknown"
    fi
    echo "[INFO ] Non-openEuler system detected (${os_id} ${os_version}), skip strict OS-version match for third-party binarylibs."
    echo "[INFO ] Third-party binarylibs directory pattern: openGauss-third_party_binarylibs*"
}

function find_third_party_path() {
    local search_dir=$1
    local search_basename=$(basename "${search_dir}")
    local expected_name
    local third_path
    local third_pkg
    if is_open_euler;then
        for expected_name in $(get_expected_binarylibs_names); do
            if [[ ${search_basename} == "${expected_name}" ]];then
                export THIRD_PATH="${search_dir}"
                return 0
            fi
            if [[ -d "${search_dir}/${expected_name}" ]];then
                export THIRD_PATH="${search_dir}/${expected_name}"
                return 0
            fi
        done

        for expected_name in $(get_expected_binarylibs_names); do
            if [[ -f "${search_dir}/${expected_name}.tar.gz" ]];then
                echo "Error: third-party binarylibs package found but not extracted: $(get_display_path "${search_dir}/${expected_name}.tar.gz")"
                echo "Please extract it before build. Expected extracted directory: $(get_display_path "${search_dir}/${expected_name}")"
                exit 1
            fi
        done

        return 1
    fi

    if [[ ${search_basename} == openGauss-third_party_binarylibs* ]];then
        export THIRD_PATH="${search_dir}"
        return 0
    fi

    # 非 openEuler 系统也按架构匹配 binarylibs，避免 x86_64 机器误选 arm 包
    # （arm 版 gcc 无法在 x86_64 上执行，会在 CBB 配置阶段报奇怪的编译器错误）。
    local arch_suffix=$(get_binarylibs_arch_suffix)
    local wrong_arch_dirs=""
    for third_path in "${search_dir}"/openGauss-third_party_binarylibs*; do
        if [[ -d "${third_path}" ]];then
            if [[ "${third_path}" == *_"${arch_suffix}" ]];then
                export THIRD_PATH="${third_path}"
                return 0
            fi
            wrong_arch_dirs="${wrong_arch_dirs} ${third_path}"
        fi
    done

    if [[ -n "${wrong_arch_dirs}" ]];then
        echo "Error: found third-party binarylibs but none matches current arch '${arch_suffix}':${wrong_arch_dirs}"
        echo "Please download/extract the ${arch_suffix} package (openGauss-third_party_binarylibs_*_${arch_suffix})."
        exit 1
    fi

    for third_pkg in "${search_dir}"/openGauss-third_party_binarylibs*.tar.gz; do
        if [[ -f "${third_pkg}" ]];then
            echo "Error: third-party binarylibs package found but not extracted: $(get_display_path "${third_pkg}")"
            echo "Please extract it before build."
            exit 1
        fi
    done

    return 1
}

function check_third_party_path() {
    local search_dir="${THIRD_PARTY_PATH}"
    check_open_euler_version
    if [[ x"${search_dir}" == x"" ]];then
        search_dir="${OGDB_CODE_PATH}"
    fi

    if [[ ! -d "${search_dir}" ]];then
        echo "Error: third-party binarylibs search path does not exist: $(get_display_path "${search_dir}")"
        exit 1
    fi
    search_dir=$(readlink -f "${search_dir}")
    print_third_party_check_info "${search_dir}"

    if find_third_party_path "${search_dir}";then
        return
    fi

    echo "Error: no valid third-party binarylibs found under: $(get_display_path "${search_dir}")"
    print_expected_binarylibs "${search_dir}"
    echo "Please download and extract openGauss-third_party_binarylibs_* or specify the search path with --third-party-path <path>."
    exit 1
}

function download_source() {
    echo "Prepare CBB/DSS source start"
    if [[ x"${proxy_user}" != x"" ]];then
        export http_proxy=http://${proxy_user}:${proxy_pwd}@${proxy_url}
        export https_proxy=${http_proxy}
        export no_proxy=127.0.0.1,.huawei.com,localhost,local,.local
    fi

    local repo_name
    local repo_path
    local repo_url
    for repo_name in CBB DSS; do
        repo_path="${OGDB_CODE_PATH}/${repo_name}"
        repo_url="https://gitcode.com/opengauss/${repo_name}.git"
        if [[ ! -e "${repo_path}" ]] ||
           { [[ -d "${repo_path}" ]] && [[ -z "$(find "${repo_path}" -mindepth 1 -print -quit 2>/dev/null)" ]]; }; then
            git clone -b 7.0.0 "${repo_url}" "${repo_path}"
        elif is_git_repository "${repo_path}"; then
            echo "Reuse existing ${repo_name} source: ${repo_path}"
        else
            echo "Error: ${repo_path} exists but is not a Git work tree."
            echo "Please move it aside or provide a valid ${repo_name} source repository."
            exit 1
        fi
    done

    echo "Prepare CBB/DSS source success"
}

function clean_dss_build_outputs() {
    echo "Clean DSS package output start"
    rm -rf "${OGDB_CODE_PATH}/dss" "${OGDB_CODE_PATH}/dss_symbols"
    echo "Clean DSS package output success"
}

function apply_cbb_patches() {
    local patch_dir="${OGDB_CODE_PATH}/build/patches"
    if [[ ! -d "${patch_dir}" ]];then
        return
    fi
    cd "${OGDB_CODE_PATH}/CBB"
    for patch in "${patch_dir}"/*.patch; do
        if [[ -f "${patch}" ]];then
            echo "Applying patch: ${patch}"
            # If the patch is already applied, skip it instead of prompting for -R.
            if git apply --reverse --check "${patch}" >/dev/null 2>&1; then
                echo "Patch ${patch} already applied, skipping."
            elif git apply --check "${patch}" >/dev/null 2>&1; then
                git apply "${patch}" || patch -p1 < "${patch}"
            else
                echo "Warning: patch ${patch} cannot be applied, skipping."
            fi
        fi
    done
    cd "${OGDB_CODE_PATH}"
}

function build_package() {
    if [[ x"${THIRD_PATH}" == x"" ]];then
        check_third_party_path
    fi
    export GCCFOLDER=${THIRD_PATH}/buildtools/gcc10.3
    export LD_LIBRARY_PATH=$GCCFOLDER/gcc/lib64:$GCCFOLDER/isl/lib:$GCCFOLDER/mpc/lib/:$GCCFOLDER/mpfr/lib/:$GCCFOLDER/gmp/lib/:$LD_LIBRARY_PATH
    local os_version=$(get_open_euler_version 2>/dev/null || true)
    if [[ "${os_version}" == 24.03* ]]; then
        # openEuler 24.03 ships cmake linked against system libstdc++ (gcc12).
        # Put /usr/lib64 first so system libstdc++ wins over bundled gcc10.3 libs.
        export LD_LIBRARY_PATH=/usr/lib64:$LD_LIBRARY_PATH
        # CBB/DSS build scripts reset LD_LIBRARY_PATH internally; use LD_PRELOAD
        # as a safety net to force the system libstdc++ for all child processes.
        if [[ -f /usr/lib64/libstdc++.so.6 ]]; then
            export LD_PRELOAD=/usr/lib64/libstdc++.so.6${LD_PRELOAD:+:$LD_PRELOAD}
        fi
    elif ! is_open_euler; then
        # 非 openEuler（如 Ubuntu）：系统 cmake 等工具链接的是系统新版 libstdc++，
        # 与 gcc10.3 binarylibs 自带的旧 libstdc++ 冲突（报 GLIBCXX_3.4.xx not found）。
        # 让系统 libstdc++ 优先（新版向后兼容，gcc10.3 自身运行不受影响）。
        local sys_libdir=""
        for d in /usr/lib64 /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu /usr/lib; do
            if [[ -f "${d}/libstdc++.so.6" ]]; then
                sys_libdir="${d}"
                break
            fi
        done
        if [[ -n "${sys_libdir}" ]]; then
            export LD_LIBRARY_PATH=${sys_libdir}:$LD_LIBRARY_PATH
            export LD_PRELOAD=${sys_libdir}/libstdc++.so.6${LD_PRELOAD:+:$LD_PRELOAD}
        fi
    fi
    export PATH=${THIRD_PATH}/buildtools/gcc10.3/gcc/bin:${PATH}
    # Ubuntu/Debian place C runtime startup files (crt1.o, crti.o) under /usr/lib/x86_64-linux-gnu
    if [ -d /usr/lib/x86_64-linux-gnu ]; then
        export LIBRARY_PATH=/usr/lib/x86_64-linux-gnu:${LIBRARY_PATH:-}
    fi
    # Ubuntu/Debian use multiarch include path for glibc bits headers
    if [ -d /usr/include/x86_64-linux-gnu ]; then
        export C_INCLUDE_PATH=/usr/include/x86_64-linux-gnu:${C_INCLUDE_PATH:-}
        export CPLUS_INCLUDE_PATH=/usr/include/x86_64-linux-gnu:${CPLUS_INCLUDE_PATH:-}
    fi
    echo "Start to compile CBB."
    local cbb_cmake_file="${OGDB_CODE_PATH}/CBB/CMakeLists.txt"
    local cbb_cmake_backup
    cbb_cmake_backup=$(mktemp)
    cp -p "${cbb_cmake_file}" "${cbb_cmake_backup}"
    (
        trap 'cp -p "${cbb_cmake_backup}" "${cbb_cmake_file}"; rm -f "${cbb_cmake_backup}"' EXIT
        sed -i "s/OPTION(ENABLE_EXPORT_API \"Enable hidden internal api\" OFF)/OPTION(ENABLE_EXPORT_API \"Enable hidden internal api\" ON)/g" "${cbb_cmake_file}"
        # Ubuntu gcc 默认开启 -Wformat-security，与 -Werror 叠加会导致编译失败；
        # gcc13+ 新增的 -Wenum-int-mismatch 同理（该选项仅对 C 有效，需用生成器
        # 表达式限定 C 语言，否则 C++ 文件编译会报 "not valid for C++"）；
        # gcc12+ 内建 __FILE_NAME__ 宏，重定义会报 -Wbuiltin-macro-redefined。
        # RHEL/openEuler 的 gcc 默认不产生这些告警，无影响。
        sed -i "/add_compile_options(-Werror)/a add_compile_options(-Wno-format-security -Wno-builtin-macro-redefined -Wno-maybe-uninitialized -Wno-stringop-overread -Wno-dangling-pointer -Wno-unused-result -Wno-array-bounds)\nadd_compile_options(\$<\$<COMPILE_LANGUAGE:C>:-Wno-enum-int-mismatch>)" "${cbb_cmake_file}"
        cd "${OGDB_CODE_PATH}/CBB"
        bash build.sh -3rd "${THIRD_PATH}" -m "${BUILD_TYPE}" -t cmake
    )
    echo "Start to compile DSS."
    (
        # Ubuntu gcc 默认开启 -Wformat-security、gcc13+ 新增 -Wenum-int-mismatch，
        # 与 -Werror 叠加会导致编译失败（后者仅对 C 有效，需限定 C 语言，否则
        # C++ 编译报 "not valid for C++"）。
        # DSS 为独立仓，此处构建期打补丁并在退出时还原，不改动 DSS 源码仓内容。
        local dss_cmake_file="${OGDB_CODE_PATH}/DSS/CMakeLists.txt"
        local dss_cmake_backup
        dss_cmake_backup=$(mktemp)
        cp -p "${dss_cmake_file}" "${dss_cmake_backup}"
        trap 'cp -p "${dss_cmake_backup}" "${dss_cmake_file}"; rm -f "${dss_cmake_backup}"' EXIT
        # Ubuntu 的 ld 默认 --as-needed：lz4 排在引用它的 libcbb.a 之前会被判定
        # "暂不需要"而丢弃，导致 LZ4F_* undefined reference；追加 --no-as-needed
        # 与 RHEL/openEuler 的 ld 默认行为对齐（oe 上本就不需要，无影响）。
        sed -i "/add_compile_options(-Werror)/a add_compile_options(-Wno-format-security -Wno-builtin-macro-redefined -Wno-maybe-uninitialized -Wno-stringop-overread -Wno-dangling-pointer -Wno-unused-result -Wno-array-bounds)\nadd_compile_options(\$<\$<COMPILE_LANGUAGE:C>:-Wno-enum-int-mismatch>)\nset(CMAKE_EXE_LINKER_FLAGS \"\${CMAKE_EXE_LINKER_FLAGS} -Wl,--no-as-needed\")\nset(CMAKE_SHARED_LINKER_FLAGS \"\${CMAKE_SHARED_LINKER_FLAGS} -Wl,--no-as-needed\")" "${dss_cmake_file}"
        cd "${OGDB_CODE_PATH}/DSS/build/linux/opengauss"
        bash build.sh -3rd "${THIRD_PATH}" -m "${BUILD_TYPE}" -t cmake
    )
    echo "Start to copy bin/lib source."
    mkdir -p "${OGDB_CODE_PATH}"/dss/{lib,bin}
    cp -arf ${OGDB_CODE_PATH}/CBB/output/bin/* "${OGDB_CODE_PATH}"/dss/bin/
    cp -arf ${OGDB_CODE_PATH}/CBB/output/lib/* "${OGDB_CODE_PATH}"/dss/lib/
    cp -arf ${OGDB_CODE_PATH}/DSS/output/bin/* "${OGDB_CODE_PATH}"/dss/bin/
    cp -arf ${OGDB_CODE_PATH}/DSS/output/lib/* "${OGDB_CODE_PATH}"/dss/lib/
    echo "end to copy bin/lib source."

    echo "Start to separate debug symbols."
    rm -rf "${OGDB_CODE_PATH}/dss_symbols"
    mkdir -p "${OGDB_CODE_PATH}"/dss_symbols/{bin,lib}
    for dir in bin lib; do
        for f in "${OGDB_CODE_PATH}"/dss/${dir}/*; do
            [ -e "$f" ] || continue
            [ -f "$f" ] || continue
            [ -L "$f" ] && continue
            if ! file "$f" | grep -q "ELF"; then
                continue
            fi
            base_name=$(basename "$f")
            sym_file="${OGDB_CODE_PATH}/dss_symbols/${dir}/${base_name}.symbol"
            if [[ "$base_name" == *.so* ]]; then
                objcopy --only-keep-debug "$f" "$sym_file"
                objcopy --strip-unneeded "$f"
                objcopy --add-gnu-debuglink="$sym_file" "$f"
            else
                objcopy --only-keep-debug "$f" "$sym_file"
                objcopy --strip-all "$f"
                objcopy --add-gnu-debuglink="$sym_file" "$f"
            fi
        done
    done
    echo "End to separate debug symbols."
}

function source_state() {
    local repo_path=$1
    (
        cd "${repo_path}"
        { git rev-parse HEAD; git diff --binary HEAD --; git ls-files --others --exclude-standard -z | xargs -0 -r sha256sum; } |
            sha256sum | awk '{print $1}'
    )
}

function is_git_repository() {
    local repo_path=$1
    local repo_root
    repo_root=$(git -C "${repo_path}" rev-parse --show-toplevel 2>/dev/null || true)
    [[ -n "${repo_root}" ]] &&
        [[ "$(readlink -f "${repo_root}" 2>/dev/null || true)" == "$(readlink -f "${repo_path}" 2>/dev/null || true)" ]]
}

function files_state() {
    find "$@" -type f -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | awk '{print $1}'
}

function tree_state() {
    local directory=$1
    (cd "${directory}" && find . -type f -printf '%P %s %T@\n' | sort | sha256sum | awk '{print $1}')
}

function write_dss_build_info() {
    local build_info_file="${OGDB_CODE_PATH}/dss/.build_type"
    local third_party_path
    local third_party_gcc
    third_party_path=$(readlink -f "${THIRD_PATH}")
    third_party_gcc="${third_party_path}/buildtools/gcc10.3/gcc/bin/gcc"

    {
        echo "format=2"
        echo "build_type=${BUILD_TYPE,,}"
        echo "arch=$(uname -m)"
        echo "cbb_source=$(source_state "${OGDB_CODE_PATH}/CBB")"
        echo "dss_source=$(source_state "${OGDB_CODE_PATH}/DSS")"
        echo "third_party_path=${third_party_path}"
        echo "third_party_state=$(tree_state "${third_party_path}")"
        echo "third_party_gcc_version=$("${third_party_gcc}" -dumpfullversion -dumpversion)"
        echo "third_party_gcc_target=$("${third_party_gcc}" -dumpmachine)"
        echo "artifacts=$(files_state "${OGDB_CODE_PATH}/dss/bin" "${OGDB_CODE_PATH}/dss/lib" \
            "${OGDB_CODE_PATH}/dss_symbols/bin" "${OGDB_CODE_PATH}/dss_symbols/lib")"
    } > "${build_info_file}"
}

function get_build_info() {
    local key=$1
    (grep -m1 "^${key}=" "${OGDB_CODE_PATH}/dss/.build_type" 2>/dev/null | cut -d= -f2-) || true
}

function cache_error() {
    echo "Error: $1"
    echo "Please run 'bash build_ograc.sh debug --with-dss' first to do a full two-node debug build."
    exit 1
}

function check_build_info() {
    local key=$1
    local expected=$2
    local actual
    actual=$(get_build_info "${key}")
    [[ -n "${actual}" ]] && [[ "${actual}" == "${expected}" ]] ||
        cache_error "The cached DSS ${key} no longer matches the current build environment."
}

function validate_incremental_cache() {
    local build_info_file="${OGDB_CODE_PATH}/dss/.build_type"
    [[ -f "${build_info_file}" ]] || cache_error "The DSS build information is missing."
    check_build_info format 2
    check_build_info build_type debug
    check_build_info arch "$(uname -m)"

    local required_dir
    for required_dir in "${OGDB_CODE_PATH}/dss/bin" "${OGDB_CODE_PATH}/dss/lib" \
        "${OGDB_CODE_PATH}/dss_symbols/bin" "${OGDB_CODE_PATH}/dss_symbols/lib"; do
        [[ -d "${required_dir}" ]] &&
            [[ -n "$(find "${required_dir}" -mindepth 1 -maxdepth 1 -type f -print -quit 2>/dev/null)" ]] ||
            cache_error "DSS artifacts are missing from ${required_dir}."
    done

    is_git_repository "${OGDB_CODE_PATH}/CBB" ||
        cache_error "The CBB source repository is missing."
    is_git_repository "${OGDB_CODE_PATH}/DSS" ||
        cache_error "The DSS source repository is missing."
    check_build_info cbb_source "$(source_state "${OGDB_CODE_PATH}/CBB")"
    check_build_info dss_source "$(source_state "${OGDB_CODE_PATH}/DSS")"

    local third_party_path
    local requested_path
    local third_party_gcc
    third_party_path=$(get_build_info third_party_path)
    [[ -d "${third_party_path}" ]] || cache_error "The cached third-party binarylibs are unavailable."
    if [[ -n "${THIRD_PARTY_PATH}" ]]; then
        requested_path=$(readlink -f "${THIRD_PARTY_PATH}" 2>/dev/null || true)
        [[ -n "${requested_path}" ]] || cache_error "The requested third-party path does not exist."
        case "${third_party_path}" in
            "${requested_path}"|"${requested_path}"/*) ;;
            *) cache_error "The requested third-party path differs from the full DSS build." ;;
        esac
    fi

    check_build_info third_party_state "$(tree_state "${third_party_path}")"
    third_party_gcc="${third_party_path}/buildtools/gcc10.3/gcc/bin/gcc"
    [[ -x "${third_party_gcc}" ]] || cache_error "The cached DSS GCC toolchain is unavailable."
    check_build_info third_party_gcc_version "$("${third_party_gcc}" -dumpfullversion -dumpversion)"
    check_build_info third_party_gcc_target "$("${third_party_gcc}" -dumpmachine)"
    check_build_info artifacts "$(files_state "${OGDB_CODE_PATH}/dss/bin" "${OGDB_CODE_PATH}/dss/lib" \
        "${OGDB_CODE_PATH}/dss_symbols/bin" "${OGDB_CODE_PATH}/dss_symbols/lib")"
    echo "Reusing verified DSS artifacts from the previous full debug build."
}

echo "build dss start."
cd ${OGDB_CODE_PATH}
if [[ ${CHECK_ONLY} == "--validate-cache" ]];then
    validate_incremental_cache
    exit 0
fi
if [[ ${WITHOUT_DEPS_ARG} == "--without-deps" ]];then
    if [[ ! -d "${OGDB_CODE_PATH}/dss/bin" || ! -d "${OGDB_CODE_PATH}/dss/lib" ||
          ! -f "${OGDB_CODE_PATH}/dss/lib/libdssapi.so" ]];then
        echo "Error: --without-deps requires existing DSS artifacts in ${OGDB_CODE_PATH}/dss."
        exit 1
    fi
    echo "Reuse existing DSS artifacts in ${OGDB_CODE_PATH}/dss for offline --without-deps build."
    exit 0
fi
check_third_party_path
if [[ ${CHECK_ONLY} == "--check-only" ]];then
    echo "third-party binarylibs check success: $(get_display_path "${THIRD_PATH}")"
    echo "THIRD_PATH=${THIRD_PATH}"
    exit 0
fi
if [[ ${BUILD_TYPE} == "Debug" ]];then
    sed -i 's/"_LOG_LEVEL": 7,/"_LOG_LEVEL": 255,/g' "${OGDB_CODE_PATH}"/pkg/deploy/action/dss/config.py
fi
clean_dss_build_outputs
download_source
apply_cbb_patches
build_package
write_dss_build_info
cd -
echo "build dss success."

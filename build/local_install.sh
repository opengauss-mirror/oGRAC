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



CURRENT_PATH=$(dirname $(readlink -f $0))
CODE_PATH=$(cd "${CURRENT_PATH}/.."; pwd)
WORK_DIR=$(cd "${CURRENT_PATH}/../../"; pwd)
BUILD_ARGS=""
PATCH="" # 是否在oGRAC中创建元数据
BUILD_TYPE="release"
INCREMENTAL_BUILD="FALSE"
USER="ogracdba"
COMPATIBILITY_MODE="A"

function prepare() {
  echo "Prepare env start."

  local os_id=""
  local os_version_id=""
  if [[ -f /etc/os-release ]]; then
      # Values may be unquoted (Ubuntu: ID=ubuntu) or quoted (openEuler: ID="openEuler")
      os_id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"' | head -1)
      os_version_id=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"' | head -1)
  fi

  if [[ "${os_id}" == "ubuntu" || "${os_id}" == "debian" ]]; then
      # Ubuntu/Debian: yum package names mapped to apt equivalents.
      # apt has no direct equivalent of yum --skip-broken (one bad package aborts
      # the whole install), so install per-package and continue on failure.
      apt-get update
      local apt_pkgs=(libaio-dev openssl libssl-dev
      libndctl-dev libdaxctl-dev ncurses-base libncurses-dev libtirpc-dev
      expect ant bison iputils-ping iproute2 wget
      make gcc g++ gdb gdbserver
      python3 python3-dev git net-tools cmake automake autoconf
      byacc libtool m4 tar unzip
      lz4 liblz4-dev patch xz-utils flex libnuma-dev unixodbc unixodbc-dev patchelf)
      local failed_pkgs=()
      for pkg in "${apt_pkgs[@]}"; do
          apt-get install -y "${pkg}" || failed_pkgs+=("${pkg}")
      done
      if [ ${#failed_pkgs[@]} -ne 0 ]; then
          echo "WARNING: the following packages failed to install, please check manually: ${failed_pkgs[*]}"
      fi
      # Ubuntu 24.04 t64 迁移把 libaio 库名改成了 libaio.so.1t64，
      # 代码里写死 dlopen("libaio.so.1")，补一个软链保持兼容（幂等）。
      if [ -f /usr/lib/x86_64-linux-gnu/libaio.so.1t64 ] && [ ! -e /usr/lib/x86_64-linux-gnu/libaio.so.1 ]; then
          ln -s /usr/lib/x86_64-linux-gnu/libaio.so.1t64 /usr/lib/x86_64-linux-gnu/libaio.so.1
          ldconfig
      fi
  else
      yum install -y libaio-devel openssl openssl-devel \
      ndctl-devel ncurses ncurses-devel libtirpc-devel \
      expect ant bison iputils iproute wget\
      libtirpc-devel make gcc gcc-c++ gdb gdb-gdbserver\
      python3 python3-devel git net-tools cmake automake\
      byacc libtool m4 tar xz --skip-broken || return 1
  fi

  bash "${CURRENT_PATH}/prepare_bison.sh" || return 1

  # On openEuler 24.03 install third-party libraries directly from OS repositories.
  # On other OS versions they are built from source by compile_opensource_new.sh.
  if [[ "${os_id}" == "openEuler" && "${os_version_id}" == "24.03" ]]; then
      echo "openEuler 24.03 detected: install third-party libraries from OS repos (protobuf-all from source)"
      # These packages are required by compile_opensource_new.sh on 2403.
      # They should be installed once during env preparation (root needed);
      # the compile step itself no longer runs yum.
      yum install -y protobuf-c protobuf-c-devel \
                     zlib zlib-devel \
                     pcre2 pcre2-devel \
                     libzstd libzstd-devel zstd \
                     openssl openssl-devel openssl-libs || true
  fi

  echo "Prepare env success."
}

function oGRAC_patch() {
    escaped_variable=$(echo "${WORK_DIR}" | sed 's/\//\\\//g')
    escaped_code_path=$(echo "${CODE_PATH}" | sed 's/\//\\\//g')
    sed -i "s/\/home\/regress\/ogracKernel/${escaped_code_path}/g" ${CODE_PATH}/pkg/install/install.py
    sed -i "s/\/home\/regress/${escaped_variable}/g" ${CODE_PATH}/pkg/install/Common.py
    sed -i "s/\/home\/regress/${escaped_variable}/g" ${CODE_PATH}/pkg/install/funclib.py
    sed -i "s/192.168.86.1/127.0.0.1/g" ${CODE_PATH}/pkg/install/funclib.py
}

function compile() {
    if [[ "${INCREMENTAL_BUILD}" == "TRUE" ]]; then
        compile_incrementally
        return
    fi

    oGRAC_patch
    export local_build=true
    cd ${CODE_PATH}/build || exit 1
    bash Makefile.sh package-${BUILD_TYPE} ${BUILD_ARGS}
    if [[ $? -ne 0  ]]; then
        echo "build_ograc failed."
        exit 1
    fi
    echo "build_ograc success. (build_type=${BUILD_TYPE})"
}

function compile_incrementally() {
    BUILD_TYPE=${BUILD_TYPE,,}
    if [[ "${BUILD_TYPE}" != "debug" ]]; then
        echo "Error: incremental compile is supported for debug builds only."
        exit 1
    fi

    echo "Starting incremental compile..."
    cd ${CODE_PATH}/build || exit 1
    if ! bash Makefile.sh check-incremental-debug; then
        echo "Please run 'bash local_install.sh compile -b debug' first to do a full debug build."
        exit 1
    fi

    oGRAC_patch
    export local_build=true
    if ! bash Makefile.sh incremental-package-debug; then
        echo "Incremental compile or package failed."
        exit 1
    fi
    echo "Incremental compile and package completed."
}

function check_compatibility_mode() {
    if [ "$COMPATIBILITY_MODE" != "A" ] && [ "$COMPATIBILITY_MODE" != "B" ] && [ "$COMPATIBILITY_MODE" != "C" ]; then
        echo "Error: compatibility mode only support A, B or C."
        exit 2
    fi
}

function clean() {
    kill -9 $(pidof ogracd) > /dev/null 2>&1
    kill -9 $(pidof cms) > /dev/null 2>&1
    if [[ -f "${WORK_DIR}/ograc_data/.dockerenv_created_by_local_install" ]]; then
        rm -f /.dockerenv
    fi
    rm -rf ${WORK_DIR}/ograc_data/* /home/${USER}/install /home/${USER}/data /data/data/*
    rm -f "${WORK_DIR}/ograc_data/.dockerenv_created_by_local_install"
    local install_home="/home/${USER}/install"
    if [[ -f "/home/${USER}/.bashrc" ]]; then
        sed -i \
          -e '/^export RUN_MODE=/d' \
          -e '/^export OGDB_HOME=/d' \
          -e '/^export OGDB_DATA=/d' \
          -e '/^export CMS_HOME=/d' \
          -e '/^export GCC_HOME=/d' \
          -e "\|^export PATH=\"${install_home}/bin\":\$PATH$|d" \
          -e "\|^export LD_LIBRARY_PATH=\"${install_home}/lib\":\"${install_home}/add-ons\":\$LD_LIBRARY_PATH$|d" \
          "/home/${USER}/.bashrc"
    fi
}

function install() {
    id "${USER}"
    if [[ $? -ne 0 ]]; then
        echo "add user ${USER}."
        useradd -m -s /bin/bash ${USER}
        echo "${USER}:${USER}" | chpasswd
    fi
    clean
    mkdir -p "${WORK_DIR}"/ograc_data -m 755
    if [[ ! -e /.dockerenv ]]; then
        touch /.dockerenv
        touch "${WORK_DIR}/ograc_data/.dockerenv_created_by_local_install"
    fi
    chown -R ${USER}:${USER} "${WORK_DIR}"/ograc_data
    cd ${CODE_PATH}/oGRAC-DATABASE-*-64bit || exit 1
    mkdir -p /home/${USER}/logs
    # logs 由 root 创建，若不 chown，随后 su - ${USER} 启动 cms 会报 Permission denied。
    chown -R ${USER}:${USER} /home/${USER}
    run_mode=ogracd_in_cluster
    python3 install.py -U ${USER}:${USER} -R /home/${USER}/install \
    -D /home/${USER}/data -l /home/${USER}/logs/install.log \
    -M ${run_mode} --single-node -Z _LOG_LEVEL=255 -N 0 -W 192.168.0.1 -g \
    withoutroot -d -c --COMPATIBILITY_MODE=${COMPATIBILITY_MODE} \
    -Z _SYS_PASSWORD=huawei@1234 -Z SESSIONS=1000
    if [[ $? -ne 0  ]]; then
        echo "install oGRAC failed."
        exit 1
    fi
}

function usage() {
    echo 'Usage: bash local_install.sh compile [OPTION]'
    echo 'Options:'
    echo '  -b, --build_type=<type>       Build type, default is release.'
    echo '  --incremental                 Incremental compile, supported for debug builds only.'
    echo '  -u, --user=<user>             User name, default is ogracdba.'
    echo '  -c, --compatibility=<dbcompatibility>        compatibility mode, default is A.'
    echo '  -h, --help                    Display thishelp and exit.'
}

function parse_params()
{
    ARGS=$(getopt -o b:u:c:h --long build_type:,user:,compatibility:,incremental,help -n "$0" -- "$@")
    if [ $? != 0 ]; then
        echo "Terminating..."
        exit 1
    fi
    eval set -- "${ARGS}"
    while true
    do
        case "$1" in
            -b | --build_type)
                BUILD_TYPE=$2
                shift 2
                ;;
            -u | --user)
                USER=$2
                shift 2
                ;;
            -c | --compatibility)
                COMPATIBILITY_MODE=$2
                check_compatibility_mode
                shift 2
                ;;
            --incremental)
                INCREMENTAL_BUILD="TRUE"
                shift
                ;;
            --)
                shift
                break
                ;;
            -h | --help)
                usage
                exit 0
                ;;
        esac
    done
}

function help() {
    echo 'Usage: bash local_install.sh [OPTION]'
    echo 'Options:'
    echo '  prepare                       Prepare compile and install dependencies.'
    echo '  compile [--incremental]       Compile oGRAC; --incremental reuses a debug build cache.'
    echo '  install                       Install and start oGRAC.'
    echo '  clean                         Uninstall and clean env.'
}

function main()
{
    if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
        help
        exit 0
    fi
    mode=$1
    shift
    parse_params "$@"
    if [[ "${INCREMENTAL_BUILD}" == "TRUE" ]] && [[ "${mode}" != "compile" ]]; then
        echo "Error: --incremental is supported by compile mode only."
        exit 1
    fi
    case $mode in
        prepare)
            prepare
            exit $?
            ;;
        compile)
            compile
            exit 0
            ;;
        install)
            install
            exit 0
            ;;
        clean)
            clean
            exit 0
            ;;
        *)
            help
            exit 1
            ;;
    esac
}

main "$@"

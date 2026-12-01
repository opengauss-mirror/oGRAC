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
CURRENT_PATH=$(dirname $(readlink -f $0))
source "${CURRENT_PATH}"/common.sh
OGDB_CODE_PATH="${CURRENT_PATH}"/..
BUILD_PACK_NAME="openGauss-oGRAC"
ENV_TYPE=${OS_ARCH}
BUILD_TYPE="release"

function buildOGRACPackage() {
  echo "compiling oGRAC"
  bash "${CURRENT_PATH}"/Makefile.sh "${OG_BUILD_TYPE}"
}

function buildRPM() {
    echo "Prepare path for tar of source"

    echo "Get database package dir"
    # 同级还有 oGRAC-DATABASE-*.tar.gz/.sha256/-SYMBOL，必须精确匹配 -64bit 目录，
    # 否则 glob 展开成多个参数，cd 会报 "too many arguments"。
    cd ${OGRACDB_OUTPUT}/bin/oGRAC-DATABASE-*-64bit || {
        echo "oGRAC-DATABASE dir not found or ambiguous"
        return 1
    }
    local OGRAC_DATABASE_DIR=`pwd`

    cd ${CURRENT_PATH}
    local RPMALL_TOP_DIR="${OGRACDB_OUTPUT}/rpm"

    if [ -d ${RPMALL_TOP_DIR} ]; then
        rm -rf ${RPMALL_TOP_DIR}
    fi

    mkdir -p ${RPMALL_TOP_DIR}/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
    mkdir -p ${RPMALL_TOP_DIR}/SOURCES/{ograc,log}
    local ROOT_RPMTAR_PATH="${RPMALL_TOP_DIR}/SOURCES"
    echo "Prepare common"
    # 单节点部署不走 pkg/deploy/action 编排链路，也不依赖 pkg/deploy/config，
    # 因此只打包单节点安装链路（ograc/server）与日志处理脚本（common）。
    cp -arf "${OGDB_CODE_PATH}"/common ${ROOT_RPMTAR_PATH}
    cp -arf "${CURRENT_PATH}"/versions.yml ${ROOT_RPMTAR_PATH}/

    echo "Prepare ograc"
    # 单节点部署复用仓库既有的单节点安装链路（install.py + oGRAC-RUN 包），
    # 因此直接打包 oGRAC-DATABASE 包内容（含 install.py/funclib.py/installdb.sh
    # 与 oGRAC-RUN 压缩包），而不是解压后的 RUN 目录。
    # 用 cp -a 保留 install.py(505)、*.sha256(400) 等权限位。
    mkdir -p ${ROOT_RPMTAR_PATH}/ograc/server
    cp -af ${OGRAC_DATABASE_DIR}/. ${ROOT_RPMTAR_PATH}/ograc/server/
    touch ${ROOT_RPMTAR_PATH}/installed_by_rpm
    echo "1" > ${ROOT_RPMTAR_PATH}/installed_by_rpm
    echo "Generate tar"
    bash "${CURRENT_PATH}"/rpm_build_allinone.sh
}

function usage() {
  echo 'Usage: bash build_ograc_rpm.sh [OPTION]'
  echo 'Options:'
  echo '  -b, --build_type=<type>   Build type, release or debug. Default is release.'
  echo '  -h, --help                Display this help and exit.'
}

function parse_params() {
  ARGS=$(getopt -o b:h --long build_type:,help -n "$(basename $0)" -- "$@")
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
      -h | --help)
        usage
        exit 0
        ;;
      --)
        shift
        break
        ;;
      *)
        usage
        exit 1
        ;;
    esac
  done

  BUILD_TYPE=${BUILD_TYPE,,}
  if [[ "${BUILD_TYPE}" != "release" && "${BUILD_TYPE}" != "debug" ]]; then
    echo "Error: build type only support release or debug."
    exit 2
  fi
}

parse_params "$@"

OG_BUILD_TYPE="package-${BUILD_TYPE}"

# 导出构建类型，供 rpm_build_allinone.sh 透传给 spec 的 Release 段，
# 使 release/debug 产出不同包名（ograc_all_in_one-1.0.0-00.release/debug.x86_64.rpm）。
export BUILD_TYPE

buildOGRACPackage
buildRPM

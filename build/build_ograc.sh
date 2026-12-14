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
source "${CURRENT_PATH}"/function.sh

OGDB_CODE_PATH=$(readlink -f "${CURRENT_PATH}/..")
BUILD_TARGET_NAME="ograc_connector"
BUILD_PACK_NAME="openGauss-oGRAC"
ENV_TYPE=${OS_ARCH}
TMP_PKG_PATH=${OGDB_CODE_PATH}/package
OGDB_TARGET_PATH=${OGRACDB_BIN}/${BUILD_TARGET_NAME}/ogracKernel
DSSENABLED="FALSE"
INCREMENTAL_BUILD="FALSE"
THIRD_PARTY_PATH=""
OGRAC_IMAGE="${OGDB_CODE_PATH}/image"
WITHOUT_DEPS_ARG=""

mkdir -p ${TMP_PKG_PATH}

function packageTarget() {
  echo "Start packageTarget..."
  cd "${OGRACDB_BIN}"
  echo "Current directory: $(pwd)"
  ls -la
  tar -zcf ograc.tar.gz ${BUILD_TARGET_NAME}/
  if [ -d ${OGRAC_IMAGE} ]; then
    rm -rf ${OGRAC_IMAGE}
  fi
  mkdir -p ${OGRAC_IMAGE}
  mv -f ograc.tar.gz ${OGRAC_IMAGE}
  cd ${CURRENT_PATH}
  bash "${CURRENT_PATH}"/packet_build_ograc.sh
}

function buildCtOmPackage() {
  bash "${CURRENT_PATH}"/build_ograc_om.sh
  bash "${CURRENT_PATH}"/packet_build_og_om.sh
  if [ $? -ne 0 ]; then
      echo "build og_om fail"
      return 1
  fi
}

function buildDssPackage() {
  bash "${CURRENT_PATH}"/build_dss.sh "${BUILD_TYPE}" "${THIRD_PARTY_PATH}" "${WITHOUT_DEPS_ARG}"
}

function usage() {
  echo "Usage: ${0##*/} {debug|release} [--incremental] [--with-dss] [--third-party-path <path>] [--without-deps]"
  echo "  --incremental is supported for debug builds only."
  echo "  With --with-dss, it reuses DSS artifacts from a previous full debug --with-dss build."
}

function buildKernelPackage() {
  THIRD_PARTY_PATH="${THIRD_PARTY_PATH}" bash "${CURRENT_PATH}"/Makefile.sh "${OG_BUILD_TYPE}" ${WITHOUT_DEPS_ARG}
}

function newPackageTarget() {
  echo "Start newPackageTarget..."
  local current_time=$(date "+%Y%m%d%H%M%S")
  local pkg_dir_name="${BUILD_TARGET_NAME}"
  local ograc_version=$(grep 'Version:' "${CURRENT_PATH}"/versions.yml | awk '{print $2}')
  local build_type_suffix=""
  if [[ ${BUILD_TYPE} == "debug" ]]; then
    build_type_suffix="-debug"
  fi
  local os_distro_part="${OS_DISTRO_NAME}"
  if [[ -z "${os_distro_part}" ]]; then
    os_distro_part=$(echo "${OS_SUFFIX}" | tr '[:upper:]' '[:lower:]')
  fi
  local pkg_name="${BUILD_PACK_NAME}-${ograc_version}"
  if [[ -n "${os_distro_part}" ]]; then
    pkg_name="${pkg_name}-${os_distro_part}"
  fi
  if [[ ${BUILD_MODE} == "single" ]]; then
    pkg_name="${pkg_name}-${BUILD_MODE}"
  fi
  pkg_name="${pkg_name}${build_type_suffix}-${ENV_TYPE}.tgz"
  local pkg_real_path=${TMP_PKG_PATH}/${pkg_dir_name}
  echo "Current directory: $(pwd)"
  ls -la
  rm -rf "${pkg_real_path}"
  mkdir -p ${pkg_real_path}/{action,repo,config,common,dss,odbc}
  cp -arf "${CURRENT_PATH}"/versions.yml ${pkg_real_path}/
  cp -arf "${OGRACDB_BIN}"/ograc*.tar.gz ${pkg_real_path}/repo/
  cp -arf "${OGDB_CODE_PATH}"/temp/og_om/og_om*.tar.gz ${pkg_real_path}/repo/
  cp -arf "${OGDB_CODE_PATH}"/pkg/deploy/action/* ${pkg_real_path}/action/
  cp -arf "${OGDB_CODE_PATH}"/pkg/deploy/config/* ${pkg_real_path}/config/
  cp -arf "${OGDB_CODE_PATH}"/common/* ${pkg_real_path}/common/
  cp -arf "${OGDB_CODE_PATH}"/output/lib/libogodbc.so ${pkg_real_path}/odbc/
  if [[ ${BUILD_MODE} == "single" ]]; then
    cp -rf "${OGDB_CODE_PATH}"/pkg/deploy/single_options/* ${pkg_real_path}/action/oGRAC
  fi
  if [[ ${DSSENABLED} == "TRUE" ]]; then
    cp -arf "${OGDB_CODE_PATH}"/dss/* ${pkg_real_path}/dss/
  fi

  sed -i "/main \$@/i CSTOOL_TYPE=${BUILD_TYPE}" ${pkg_real_path}/action/storage_deploy/dbstor/check_usr_pwd.sh
  sed -i "/main \$@/i CSTOOL_TYPE=${BUILD_TYPE}" ${pkg_real_path}/action/storage_deploy/dbstor/check_dbstor_compat.sh
  sed -i "/main \$@/i CSTOOL_TYPE=${BUILD_TYPE}" ${pkg_real_path}/action/storage_deploy/inspection/inspection_scripts/kernal/check_link_cnt.sh
  echo "Start pkg ${pkg_name}..."
  # Clean Python bytecode cache before packaging
  find ${pkg_real_path} -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
  find ${pkg_real_path} -name "*.pyc" -delete 2>/dev/null || true
  find ${pkg_real_path} -name "*.pyo" -delete 2>/dev/null || true

  cd ${TMP_PKG_PATH}
  echo "Current directory: $(pwd)"
  ls -la
  tar -zcf "${pkg_name}" ${pkg_dir_name}
  rm -rf ${TMP_PKG_PATH}/${pkg_dir_name}
  rm -rf ${pkg_dir_name}
  echo "Packing ${pkg_name} success"

  # Unified symbols package: only generated for release builds
  if [[ ${BUILD_TYPE} == "release" ]]; then
    local sym_pkg_name="${BUILD_PACK_NAME}-${ograc_version}"
    if [[ -n "${os_distro_part}" ]]; then
      sym_pkg_name="${sym_pkg_name}-${os_distro_part}"
    fi
    if [[ ${BUILD_MODE} == "single" ]]; then
      sym_pkg_name="${sym_pkg_name}-${BUILD_MODE}"
    fi
    sym_pkg_name="${sym_pkg_name}${build_type_suffix}-${ENV_TYPE}-symbols.tgz"
    echo "Start packing symbols ${sym_pkg_name}..."

    mkdir -p ${TMP_PKG_PATH}/${pkg_dir_name}_symbols/ograc_symbols
    # Collect DSS symbols
    if [[ ${DSSENABLED} == "TRUE" ]] && [ -d "${OGDB_CODE_PATH}/dss_symbols" ]; then
      mkdir -p ${TMP_PKG_PATH}/${pkg_dir_name}_symbols/ograc_symbols/dss
      cp -arf "${OGDB_CODE_PATH}"/dss_symbols/* ${TMP_PKG_PATH}/${pkg_dir_name}_symbols/ograc_symbols/dss/
    fi
    # Collect oGRAC database/CM/other component symbols (already categorized)
    if [ -d "${OGDB_CODE_PATH}/output/symbol" ]; then
      cp -arf "${OGDB_CODE_PATH}"/output/symbol/* ${TMP_PKG_PATH}/${pkg_dir_name}_symbols/ograc_symbols/
    fi

    cd ${TMP_PKG_PATH}/${pkg_dir_name}_symbols
    tar -zcf "${TMP_PKG_PATH}/${sym_pkg_name}" ograc_symbols
    cd - > /dev/null
    rm -rf ${TMP_PKG_PATH}/${pkg_dir_name}_symbols
    echo "Packing ${sym_pkg_name} success"
  fi
}

function prepare() {
  if [[ ${BUILD_MODE} == "multiple" ]] || [[ -z ${BUILD_MODE} ]]; then
    echo "compiling multiple process"
    if [[ ${BUILD_TYPE} == "debug" ]]; then
      echo "compiling multiple process debug"
      buildKernelPackage
    else
      echo "compiling multiple process release"
      buildKernelPackage
    fi
  elif [[ ${BUILD_MODE} == "single" ]]; then
    echo "compiling single process"
    if [[ ${BUILD_TYPE} == "debug" ]]; then
      echo "compiling single process debug"
      buildKernelPackage
    else
      echo "compiling single process release"
      buildKernelPackage
    fi
  else
    echo "unsupported build mode"
    exit 1
  fi

  rm -rf "${OGDB_TARGET_PATH}"
  mkdir -p "${OGDB_TARGET_PATH}"
  chmod 700 "${OGDB_TARGET_PATH}"
  local database_pack_dir_name
  database_pack_dir_name=$(func_get_package_dir_name "DATABASE")
  cp -arf "${OGRACDB_BIN}/${database_pack_dir_name}" "${OGDB_TARGET_PATH}/"
}

BUILD_TYPE=${1,,}
if [[ ${BUILD_TYPE} != "debug" ]] && [[ ${BUILD_TYPE} != "release" ]]; then
  usage
  exit 0
fi

shift

while [[ $# -gt 0 ]]; do
  case "$1" in
    --incremental)
      INCREMENTAL_BUILD="TRUE"
      shift
      ;;
    --with-dss)
      DSSENABLED="TRUE"
      shift
      ;;
    --third-party-path)
      if [[ -z "$2" ]]; then
        echo "Error: missing value for --third-party-path."
        usage
        exit 1
      fi
      THIRD_PARTY_PATH="$2"
      shift 2
      ;;
    --third-party-path=*)
      THIRD_PARTY_PATH="${1#*=}"
      if [[ -z "${THIRD_PARTY_PATH}" ]]; then
        echo "Error: missing value for --third-party-path."
        usage
        exit 1
      fi
      shift
      ;;
    --without-deps)
      WITHOUT_DEPS_ARG="--without-deps"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option: $1"
      usage
      exit 1
      ;;
  esac
done

if [[ ${INCREMENTAL_BUILD} == "TRUE" ]]; then
  if [[ ${BUILD_TYPE} != "debug" ]]; then
    echo "Error: incremental build is supported for debug builds only."
    exit 1
  fi
  OG_BUILD_TYPE="incremental-package-debug"
else
  OG_BUILD_TYPE="package-${BUILD_TYPE}"
fi

if [[ ${DSSENABLED} == "TRUE" ]] && [[ ${INCREMENTAL_BUILD} == "TRUE" ]]; then
  bash "${CURRENT_PATH}"/build_dss.sh debug "${THIRD_PARTY_PATH}" --validate-cache
elif [[ ${DSSENABLED} == "TRUE" ]]; then
  bash "${CURRENT_PATH}"/build_dss.sh "${BUILD_TYPE}" "${THIRD_PARTY_PATH}" --check-only "${WITHOUT_DEPS_ARG}"
fi

prepare
buildCtOmPackage
packageTarget
if [[ ${DSSENABLED} == "TRUE" ]] && [[ ${INCREMENTAL_BUILD} != "TRUE" ]]; then
  buildDssPackage
fi
newPackageTarget

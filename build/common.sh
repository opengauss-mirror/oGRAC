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

declare OS_SUFFIX=""
declare OS_DISTRO_NAME=""
declare OS_MAJOR_VERSION=""
declare OS_MINOR_VERSION=""

declare OPENSSL_LIB_PATH=""
declare SECUREC_LIB_PATH=""
declare PCRE_LIB_PATH=""
declare Z_LIB_PATH=""
declare ZSTD_LIB_PATH=""
declare XNET_LIB_PATH=""
declare OS_ARCH=""
declare WHOLE_COMMIT_ID=""
declare git_id=""
declare driver_commit_id=""
declare jdbc_commit_id=""
declare logicrep_commit_id=""
declare ogsql_commit_id=""

OS_NAME=$(uname -s)
ARCH=$(getconf LONG_BIT)

SYMBOLFIX=symbol
SO=so

CODE_HOME_PATH=$(echo $(dirname $(pwd)))
OGRACDB_CI_PATH=${CODE_HOME_PATH}/CI
OGRACDB_HOME=${CODE_HOME_PATH}/pkg

OGRACDB_SRC=${OGRACDB_HOME}/src
OGRACDB_INSTALL=${OGRACDB_HOME}/install
OGRACDB_BUILD=${CODE_HOME_PATH}/build
OGRACDB_LIBRARY=${CODE_HOME_PATH}/library
OGRACDB_OPEN_SOURCE=${CODE_HOME_PATH}/open_source
OGRACDB_PLATFORM=${CODE_HOME_PATH}/platform
OGRACDB_OUTPUT=${CODE_HOME_PATH}/output
OGRACDB_LIB=${OGRACDB_OUTPUT}/lib
OGRACDB_SYMBOL=${OGRACDB_OUTPUT}/symbol
OGRACDB_OBJ=${OGRACDB_OUTPUT}/obj
OGRACDB_BIN=${OGRACDB_OUTPUT}/bin

OG_SRC_BUILD_DIR=${OGRACDB_BUILD}/pkg/src
OG_TEST_BUILD_DIR=${OGRACDB_BUILD}/pkg/test

DBG_SYMBOL_SCRIPT=seperate_dbg_symbol.sh

if [[ "${OS_NAME}" != "Linux" ]]; then
    echo "Not on Linux OS"
    exit 1
else
    # Use the machine type; uname -i/-p may report "unknown" on Linux.
    OS_ARCH=$(uname -m)
fi

OPENSSL_LIB_PATH=${OGRACDB_LIBRARY}/openssl/lib
PCRE_LIB_PATH=${OGRACDB_LIBRARY}/pcre/lib
Z_LIB_PATH=${OGRACDB_LIBRARY}/zlib/lib
ODBC_LIB_PATH=${OGRACDB_LIBRARY}/odbc/lib
ZSTD_LIB_PATH=${OGRACDB_LIBRARY}/Zstandard/lib
SECUREC_LIB_PATH=${OGRACDB_LIBRARY}/security/lib
KMC_LIB_PATH=${OGRACDB_LIBRARY}/kmc/lib
XNET_LIB_PATH=${OGRACDB_LIBRARY}/xnet/lib

SUSE_VERSION_PATH=/etc/SuSE-release
REDHAT_VERSION_PATH=/etc/redhat-release
CENTOS_VERSION_PATH=/etc/centos-release
KYLIN_VERSION_PATH=/etc/kylin-release
NEOKYLIN_VERSION_PATH=/etc/neokylin-release
EULER_VERSION_PATH=/etc/euleros-release
OPENEULER_VERSION_PATH=/etc/openEuler-release
UBUNTU_VERSION_PATH=/etc/os-release

if [[ -f "${SUSE_VERSION_PATH}" ]]; then
    OS_MAJOR_VERSION=$(cat ${SUSE_VERSION_PATH} | grep VERSION |cut -d ' ' -f 3)
    OS_MINOR_VERSION=$(cat ${SUSE_VERSION_PATH} | grep PATCHLEVEL |cut -d ' ' -f 3)
    OS_SUFFIX=SUSE"${OS_MAJOR_VERSION}SP${OS_MINOR_VERSION}"
    OS_DISTRO_NAME="suse${OS_MAJOR_VERSION}sp${OS_MINOR_VERSION}"
elif [[ -f "${KYLIN_VERSION_PATH}" ]]; then
    if [[ -n $(cat ${KYLIN_VERSION_PATH} | grep 'Kylin') ]]; then
        OS_SUFFIX=KYLIN
        OS_DISTRO_NAME="kylin"
    fi
elif [[ -f "${NEOKYLIN_VERSION_PATH}" ]]; then
    if [[ -n $(cat ${NEOKYLIN_VERSION_PATH} | grep 'NeoKylin') ]]; then
        OS_SUFFIX=NEOKYLINREDHAT
        OS_DISTRO_NAME="neokylin"
    fi
elif [[ -f "${REDHAT_VERSION_PATH}" ]]; then
    if [[ -n $(cat ${REDHAT_VERSION_PATH} | grep '2.0 (SP3)') ]]; then
        OS_SUFFIX=RHEL20SP3
        OS_DISTRO_NAME="redhat20sp3"
    elif [[ -n $(cat ${REDHAT_VERSION_PATH} | grep '2.0 (SP5)') ]]; then
        OS_SUFFIX=RHEL20SP5
        OS_DISTRO_NAME="redhat20sp5"
    elif [[ -n $(cat ${REDHAT_VERSION_PATH} | grep '2.0 (SP8)') ]]; then
        OS_SUFFIX=RHEL20SP8
        OS_DISTRO_NAME="redhat20sp8"
    elif [[ -n $(cat ${REDHAT_VERSION_PATH} | grep '2.0 (SP9') ]]; then
        OS_SUFFIX=RHEL20SP9
        OS_DISTRO_NAME="redhat20sp9"
    elif [[ -n $(cat ${REDHAT_VERSION_PATH} | grep '2.0 (SP10') ]]; then
        OS_SUFFIX=RHEL20SP10
        OS_DISTRO_NAME="redhat20sp10"
    elif [[ -n $(cat ${REDHAT_VERSION_PATH} | grep 'Red Hat') ]]; then
        OS_SUFFIX=RHEL
        OS_DISTRO_NAME="redhat"
    elif [[ -f "${CENTOS_VERSION_PATH}" ]]; then
        cent_os_str=$(cat ${CENTOS_VERSION_PATH} | grep 'CentOS')
        if [[ -n "${cent_os_str}" ]]; then
            OS_SUFFIX=LINUX
            OS_DISTRO_NAME="centos"
        fi
    fi
elif [[ -f "${EULER_VERSION_PATH}" ]]; then
    if [[ -n $(cat ${EULER_VERSION_PATH} | grep '2.0 (SP10') ]]; then
        OS_SUFFIX=EULER20SP10
        OS_DISTRO_NAME="euler20sp10"
    fi
elif [[ -f "${OPENEULER_VERSION_PATH}" ]]; then
    if [[ -n $(cat ${OPENEULER_VERSION_PATH} | grep -w '20.03') ]]; then
        OS_SUFFIX="OPENEULER2003"
        OS_DISTRO_NAME="openEuler20.03"
    elif [[ -n $(cat ${OPENEULER_VERSION_PATH} | grep -w '22.03') ]]; then
        OS_SUFFIX="OPENEULER2203"
        OS_DISTRO_NAME="openEuler22.03"
    elif [[ -n $(cat ${OPENEULER_VERSION_PATH} | grep -w '22.09') ]]; then
        OS_SUFFIX="OPENEULER2209"
        OS_DISTRO_NAME="openEuler22.09"
    elif [[ -n $(cat ${OPENEULER_VERSION_PATH} | grep -w '23.03') ]]; then
        OS_SUFFIX="OPENEULER2303"
        OS_DISTRO_NAME="openEuler23.03"
    elif [[ -n $(cat ${OPENEULER_VERSION_PATH} | grep -w '23.09') ]]; then
        OS_SUFFIX="OPENEULER2309"
        OS_DISTRO_NAME="openEuler23.09"
    elif [[ -n $(cat ${OPENEULER_VERSION_PATH} | grep -w '24.03') ]]; then
        OS_SUFFIX="OPENEULER2403"
        OS_DISTRO_NAME="openEuler24.03"
    fi
elif [[ -f "${UBUNTU_VERSION_PATH}" ]]; then
    if [[ -n $(cat ${UBUNTU_VERSION_PATH} | grep -w 'Ubuntu') ]]; then
        OS_SUFFIX="LINUX"
    fi
else
    echo "Unsupported OS System"
    exit 1
fi

# Fallback: use lowercase OS_SUFFIX if OS_DISTRO_NAME not set
if [[ -z "${OS_DISTRO_NAME}" ]]; then
    OS_DISTRO_NAME=$(echo "${OS_SUFFIX}" | tr '[:upper:]' '[:lower:]')
fi

# CMS sysSentry/xalarm: auto-detect by OS (logic in build/detect_syssentry.sh; keep in sync with OgracDetectSysSentry.cmake).
source "$(dirname "${BASH_SOURCE[0]}")/detect_syssentry.sh"
echo "xalarm compile opts by OS: arch=$(uname -m) distro=${OS_DISTRO_NAME} xalarmd=${ENABLE_XALARMD} xalarm_report_len=${ENABLE_XALARM_REPORT_EVENT_LEN}"


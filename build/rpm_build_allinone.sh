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

set +x
umask 0022
CURRENT_PATH=$(dirname $(readlink -f $0))
source "${CURRENT_PATH}"/common.sh
SCRIPT_NAME=${CURRENT_PATH}/$(basename $0)
SCRIPT_TOP_DIR=$(cd ${CURRENT_PATH}; pwd)
RPMSOURCE_PATH="${OGRACDB_OUTPUT}/rpm/SOURCES"
MODULE_NAME=ograc_all_in_one
SPEC_FILE="${CURRENT_PATH}/${MODULE_NAME}.spec"

function tar_console_rpm()
{
    echo "Begin to tar component rpm. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    local name="$(getSpecParamVal "${SPEC_FILE}" Name)"
    local version="$(getSpecParamVal "${SPEC_FILE}" Version)"
    if [ -d "${RPMSOURCE_PATH}" ]; then
        cd ${RPMSOURCE_PATH}
        if [ $? -ne 0 ]; then
            echo "Failed to cd ${RPMSOURCE_PATH}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
            return 1
        fi
        echo "Current directory: $(pwd)"
        echo "Contents of current directory:"
        ls -la
        rm -f ${RPMSOURCE_PATH}/${name}.tar.gz
        echo "Generating all-in-one tar..."
        tar zcvf ${name}.tar.gz * || echo "Generate all-in-one tar failed and errcode is: $?"
        if [ $? -ne 0 ]; then
            echo "Failed to make ${name}.tar.gz package. [Line:${LINENO}, File:${SCRIPT_NAME}]"
            return 1
        fi

        echo "Succeed in making ${name}.tar.gz package. [Line:${LINENO}, File:${SCRIPT_NAME} "
        rm -rf ${RPMSOURCE_PATH}/opt
        return 0
    else
        echo "${RPMSOURCE_PATH} is not exist. [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi

    return 0
}

function build_console_rpm()
{
    echo "Begin to build rpm ${MODULE_NAME}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    local name="$(getSpecParamVal "${SPEC_FILE}" Name)"
    local RPM_TOP_DIR="${OGRACDB_OUTPUT}/rpm"
    cp -rf ${SPEC_FILE} ${RPM_TOP_DIR}/SPECS/
    if [ $? -ne 0 ]; then
        echo "Failed to copy files: ${name} to ${RPM_TOP_DIR}, [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi

    echo "Begin to build rpm to ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    cd ${RPM_TOP_DIR}/SPECS

    # Ubuntu/Debian 等非 rpm 系系统构建时关闭自动依赖探测（其 rpmdb 为空，
    # 自动探测的依赖装到这类系统会误报 Failed dependencies）。
    local no_autoreqprov=""
    if grep -qE '^ID=(ubuntu|debian)' /etc/os-release 2>/dev/null; then
        no_autoreqprov="--define '_disable_autoreqprov 1'"
    fi

    # 构建类型（release/debug）由 build_ograc_rpm.sh 通过环境变量传入，
    # 透传给 spec 的 Release 段，使两种构建产出不同包名，避免互相覆盖。
    local build_type_define=""
    if [ -n "${BUILD_TYPE}" ]; then
        build_type_define="--define 'ograc_build_type ${BUILD_TYPE}'"
        echo "Build type: ${BUILD_TYPE}"
    fi

    echo "rpmbuild --define '_topdir ${RPM_TOP_DIR}' --define '_build_id_links none' ${no_autoreqprov} ${build_type_define} -bb ${MODULE_NAME}.spec"
    eval "rpmbuild --define '_topdir ${RPM_TOP_DIR}' --define '_build_id_links none' ${no_autoreqprov} ${build_type_define} -bb ${MODULE_NAME}.spec"
    if [ $? -ne 0 ]; then
        echo "Failed to build rpm package to ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi
    echo "Succeed in building rpm package. [Line:${LINENO}, File:${SCRIPT_NAME}"
    return 0
}

function clear_venv()
{
    local RPM_TOP_DIR="${OGRACDB_OUTPUT}/rpm"
    echo "Begin to delete ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    if [ -d "${RPM_TOP_DIR}" ]; then
        rm -rf "${RPM_TOP_DIR}"
        echo "Succeed in deleting ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    fi
    return 0
}

###############################################################################################
## 获取spec文件的参数值
###############################################################################################
function getSpecParamVal()
{
    local specFile="$1"
    local paraName="$2"
    local paraVal=""

    [ -f "${specFile}" ] || { return 1; }

    paraVal=$(grep -w  ^"${paraName}" "${specFile}" | awk -F":" '{print $2}')
    echo ${paraVal}
    return 0
}


function check_rpmbuild()
{
    if ! command -v rpmbuild >/dev/null 2>&1; then
        echo "rpmbuild not found. Please install it first (RHEL/openEuler: yum install rpm-build; Ubuntu/Debian: apt install rpm). [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi
    return 0
}

function main()
{
    check_rpmbuild
    if [ $? -ne 0 ]; then
        return 1
    fi

    tar_console_rpm
    if [ $? -ne 0 ]; then
        echo "Failed to tar console rpm. [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi

    build_console_rpm
    if [ $? -ne 0 ]; then
        echo "Failed to build rpm. [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi

    # clear_venv
    return 0
}

main
ret=$?
if [ $ret -eq 0 ]; then
    echo "Succeed in building all-in-one oGRAC rpm. [Line:${LINENO}, File:${SCRIPT_NAME}]"
else
    echo "Failed to build all-in-one oGRAC rpm. [Line:${LINENO}, File:${SCRIPT_NAME}]"
fi
exit $ret
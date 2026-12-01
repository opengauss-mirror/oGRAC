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
SCRIPT_NAME=${CURRENT_PATH}/$(basename $0)

SCRIPT_TOP_DIR=$(cd ${CURRENT_PATH}; pwd)
CI_TOP_DIR=$(cd ${SCRIPT_TOP_DIR}/..; pwd)


MODULE_NAME=og_om


og_om_component_path="${CI_TOP_DIR}/opt/og_om"

RPM_TMP_PATH="${CI_TOP_DIR}/temp/${MODULE_NAME}"
RPM_PKG_PATH="${RPM_TMP_PATH}/package"
SPEC_FILE="${CURRENT_PATH}/${MODULE_NAME}.spec"

#将源文件构建成tar.gz包
function tar_console_rpm()
{
    echo "Begin to tar component rpm. [Line:${LINENO}, File:${SCRIPT_NAME}]"

    local name="$(getSpecParamVal "${SPEC_FILE}" Name)"
    local version="$(getSpecParamVal "${SPEC_FILE}" Version)"

    if [ -d "${og_om_component_path}" ]; then
        cd ${og_om_component_path}
        if [ $? -ne 0 ]; then
            echo "Failed to cd ${og_om_component_path}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
            return 1
        fi
#        tar zcvf ${name}.tar.gz *
        echo "当前目录: $(pwd)"
        echo "目录内容:"
        ls -la
        rm -f ${og_om_component_path}/${name}.tar.gz
        echo "开始执行tar命令..."
        tar zcvf ${name}.tar.gz * || echo "tar命令失败，错误码: $?"
        if [ $? -ne 0 ]; then
            echo "Failed to make ${name}.tar.gz package. [Line:${LINENO}, File:${SCRIPT_NAME}]"
            return 1
        fi

        echo "Succeed in making ${name}.tar.gz package. [Line:${LINENO}, File:${SCRIPT_NAME} "
        return 0

    else
        echo "${og_om_component_path} is not exist. [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi

    return 0
}

#构建oam-console rpm包
function build_console_rpm()
{
    echo "Begin to build rpm ${MODULE_NAME}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    local name="$(getSpecParamVal "${SPEC_FILE}" Name)"
    local RPM_TOP_DIR="${CI_TOP_DIR}/temp/${MODULE_NAME}/rpm"

    echo "Begin to mkdir ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    if [ -d ${RPM_TOP_DIR} ]; then
        rm -rf ${RPM_TOP_DIR}
    fi

    mkdir -p ${RPM_TOP_DIR}/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
    if [ $? -ne 0 ]; then
        echo "Failed to mkdir ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi

    echo "Begin to copy files: ${name}.tar.gz to ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    cp -rf ${og_om_component_path}/${name}.tar.gz ${RPM_TOP_DIR}/SOURCES && cp -rf ${SPEC_FILE} ${RPM_TOP_DIR}/SPECS/
    if [ $? -ne 0 ]; then
        echo "Failed to copy files: ${name} to ${RPM_TOP_DIR}, [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi

    echo "Begin to build rpm to ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    if ! command -v rpmbuild >/dev/null 2>&1; then
        echo "rpmbuild not found. Please install it first (RHEL/openEuler: yum install rpm-build; Ubuntu/Debian: apt install rpm). [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi
    cd ${RPM_TOP_DIR}/SPECS

    # Ubuntu/Debian 等非 rpm 系系统构建时关闭自动依赖探测（其 rpmdb 为空，
    # 自动探测的依赖装到这类系统会误报 Failed dependencies）。
    local no_autoreqprov=""
    if grep -qE '^ID=(ubuntu|debian)' /etc/os-release 2>/dev/null; then
        no_autoreqprov="--define '_disable_autoreqprov 1'"
    fi

    echo "rpmbuild --define '_topdir ${RPM_TOP_DIR}' --define '_build_id_links none' ${no_autoreqprov} -bb ${MODULE_NAME}.spec"
    eval "rpmbuild --define '_topdir ${RPM_TOP_DIR}' --define '_build_id_links none' ${no_autoreqprov} -bb ${MODULE_NAME}.spec"
    if [ $? -ne 0 ]; then
        echo "Failed to build rpm package to ${RPM_TOP_DIR}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
        return 1
    fi
    echo "Succeed in building rpm package. [Line:${LINENO}, File:${SCRIPT_NAME}"
    return 0
}

function clear_venv()
{
    echo "Begin to delete ${og_om_component_path}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
    if [ -d "${og_om_component_path}" ]; then
        rm -rf "${og_om_component_path}"
        echo "Succeed in deleting ${og_om_component_path}. [Line:${LINENO}, File:${SCRIPT_NAME}]"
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


function main()
{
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

    clear_venv
    return 0
}

main
ret=$?
if [ $ret -eq 0 ]; then
    echo "Succeed in building oam-console rpm. [Line:${LINENO}, File:${SCRIPT_NAME}]"
else
    echo "Failed to build oam-console rpm. [Line:${LINENO}, File:${SCRIPT_NAME}]"
fi
exit $ret
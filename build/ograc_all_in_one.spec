# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.

Name:ograc_all_in_one
Version:1.0.0
# Release 段带构建类型（release/debug），避免两种构建产出同名包互相覆盖，
# 也便于装机后用 rpm -q 区分；上游未传 ograc_build_type 时按 release 处理。
%define _ograc_build_type %{?ograc_build_type}%{!?ograc_build_type:release}
Release:00.%{_ograc_build_type}
# 自包含数据库包。rpm 系系统（oe/RHEL）保留自动依赖探测（安装时校验目标机依赖）；
# Ubuntu/Debian 构建时通过 --define '_disable_autoreqprov 1' 关闭，
# 否则非 rpm 系系统 rpmdb 为空，安装时会误报 Failed dependencies。
%if 0%{?_disable_autoreqprov}
AutoReqProv:no
%endif
License:#None
Group:Applications/Productivity
Source:ograc_all_in_one.tar.gz
Summary:ograc_all_in_one service
BuildRoot:%{_tmppath}/%{name}-%{version}-%{release}-root
Vendor:Huawei Technologies Co., Ltd
%define user_path /opt/ograc
%define __os_install_post %{nil}
%define config_file /opt/config_params_lun.json
# 单节点部署参数。运行模式必须用 ogracd_in_cluster，与仓库既有的单节点安装链路
# build/local_install.sh install（官方单节点指南同款）保持一致：
# install.py 由此走 ClusterNode0Config，建库时使用 create_cluster_database.sample.sql
# （含 node0/node1 两组 logfile），与 install.py 固定传入的两个参数个数匹配；
# 若改用 ogracd 则走单实例模板（仅一组 logfile），参数个数不匹配会导致建库失败。
%define ogdb_user ograc
%define ogdb_group ograc
%define ogdb_install_path /home/ograc/install
%define ogdb_data_path /home/ograc/data
%define ogdb_log_path /home/ograc/logs/install.log
%define ogdb_run_mode ogracd_in_cluster
%define ogdb_node_id 0
%define ogdb_compatibility A
%define ogdb_sys_password huawei@1234
%define ograc_state_dir /var/lib/ograc
%define ograc_state_file %{ograc_state_dir}/ograc_all_in_one.json

%description
This package include:
ServiceTool ograc module

%prep
%setup -c -n %{name}-%{version}

%install
install -d $RPM_BUILD_ROOT%{user_path}/
cp -a * $RPM_BUILD_ROOT%{user_path}/

%clean
#!/bin/bash
[ "$RPM_BUILD_ROOT" != "/" ] && rm -rf $RPM_BUILD_ROOT
rm -rf $RPM_BUILD_DIR/%{name}-%{version}

# 脚本段解释器必须显式指定（rpm 忽略脚本体首行 #!，默认 /bin/sh）。
# 统一强制 bash，避免不同发行版的 /bin/sh 行为差异。
%pre -p /bin/bash
set -e
CONFIG_SOURCE="%{config_file}"
STATE_FILE="%{ograc_state_file}"
CONFIG_VALUES=$(python3 - "${CONFIG_SOURCE}" "${STATE_FILE}" <<'PY'
import grp
import json
import os
import pwd
import re
import shlex
import sys
import tempfile

source_file, state_file = sys.argv[1:3]
if os.path.exists("/.dockerenv"):
    raise ValueError("Wrong docker container env option of -d: RPM host install cannot run with /.dockerenv present")

config = {}
values = {
    "OGDB_USER": "%{ogdb_user}",
    "OGDB_GROUP": "%{ogdb_group}",
    "OGDB_INSTALL_PATH": "%{ogdb_install_path}",
    "OGDB_DATA_PATH": "%{ogdb_data_path}",
    "OGDB_LOG_PATH": "%{ogdb_log_path}",
}

if os.path.exists(source_file):
    with open(source_file, "r") as source:
        config = json.load(source)
    if not isinstance(config, dict):
        raise ValueError("RPM install config must be a JSON object")
    for key in values:
        value = config.get(key)
        if value is None or value == "":
            continue
        if not isinstance(value, str):
            raise ValueError("{} must be a string".format(key))
        values[key] = value

sys_password = config.get("SYS_PASSWORD", "") or ""
if not isinstance(sys_password, str):
    raise ValueError("SYS_PASSWORD must be a string")
if sys_password and os.stat(source_file).st_mode & 0o077:
    raise ValueError("config containing SYS_PASSWORD must not be accessible by group or other users; use chmod 600")

name_pattern = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*[$]?$")
for key in ("OGDB_USER", "OGDB_GROUP"):
    if not name_pattern.match(values[key]) or values[key] == "root":
        raise ValueError("invalid {}: {}".format(key, values[key]))

path_pattern = re.compile(r"^/[A-Za-z0-9._/+:@-]*$")
for key in ("OGDB_INSTALL_PATH", "OGDB_DATA_PATH", "OGDB_LOG_PATH"):
    if not path_pattern.match(values[key]):
        raise ValueError("{} must be an absolute path without whitespace or shell characters".format(key))
    values[key] = os.path.normpath(values[key])
    if not values[key].strip("/"):
        raise ValueError("{} cannot be /".format(key))

install_path = values["OGDB_INSTALL_PATH"]
data_path = values["OGDB_DATA_PATH"]
if os.path.commonpath([install_path, data_path]) in (install_path, data_path):
    raise ValueError("OGDB_INSTALL_PATH and OGDB_DATA_PATH cannot overlap")
if os.path.lexists(data_path):
    if os.path.islink(data_path) or not os.path.isdir(data_path):
        raise ValueError("OGDB_DATA_PATH must be a directory")
    if os.listdir(data_path):
        raise ValueError("OGDB_DATA_PATH must be empty or not exist")

user = values["OGDB_USER"]
group = values["OGDB_GROUP"]

if sys_password:
    invalid_symbols = ["|", "&", "$", ">", "<", "\"", "'", "`"]
    for symbol in invalid_symbols:
        if symbol in sys_password:
            raise ValueError("There is invalid symbol {!r} in SYS_PASSWORD".format(symbol))
    if len(sys_password) < 8 or len(sys_password) > 64:
        raise ValueError("The length of SYS_PASSWORD must be 8 to 64")
    if sys_password == user or sys_password == user[::-1]:
        raise ValueError("SYS_PASSWORD cannot be the same as OGDB_USER or its reverse")

    upper_cases = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    lower_cases = set("abcdefghijklmnopqrstuvwxyz")
    digits = set("1234567890")
    special_cases = set(r"""`~!@#$%^&*()-_=+\|[{}]:'",<.>/? """)
    password_chars = set(sys_password)
    char_types = sum(bool(password_chars & cases) for cases in (upper_cases, lower_cases, digits, special_cases))
    if char_types < 3:
        raise ValueError("SYS_PASSWORD must contain at least three different types of characters")
    unsupported_chars = password_chars - (upper_cases | lower_cases | digits | special_cases)
    if unsupported_chars:
        raise ValueError("SYS_PASSWORD contains unsupported characters")

try:
    user_info = pwd.getpwnam(user)
except KeyError:
    user_info = None
    home = os.path.join("/home", user)
else:
    if user_info.pw_uid == 0:
        raise ValueError("OGDB_USER cannot have uid 0")
    if not user_info.pw_dir or not os.path.isabs(user_info.pw_dir):
        raise ValueError("existing OGDB_USER must have an absolute home directory")
    home = user_info.pw_dir

try:
    group_info = grp.getgrnam(group)
except KeyError:
    if user_info is not None:
        raise ValueError("OGDB_GROUP must exist when OGDB_USER already exists")
else:
    if group_info.gr_gid == 0:
        raise ValueError("OGDB_GROUP cannot have gid 0")
    if user_info is not None and user_info.pw_gid != group_info.gr_gid:
        raise ValueError("OGDB_GROUP must be the primary group of OGDB_USER")

values["OGDB_HOME"] = os.path.normpath(home)
if not values["OGDB_HOME"].strip("/"):
    raise ValueError("OGDB_USER home directory cannot be /")
user_profile = os.path.join(values["OGDB_HOME"], ".bashrc")
if os.path.exists(user_profile):
    with open(user_profile, "r") as profile:
        if any(re.match(r"^\s*export\s+OGDB_HOME=", line) for line in profile):
            raise ValueError("Database has been installed already")
state_dir = os.path.dirname(state_file)
os.makedirs(state_dir, mode=0o700, exist_ok=True)
os.chmod(state_dir, 0o700)
fd, temporary_file = tempfile.mkstemp(prefix=".ograc_all_in_one.", dir=state_dir, text=True)
try:
    with os.fdopen(fd, "w") as state:
        json.dump(values, state, indent=2, sort_keys=True)
        state.write("\n")
    os.chmod(temporary_file, 0o600)
    os.replace(temporary_file, state_file)
except Exception:
    try:
        os.unlink(temporary_file)
    except OSError:
        pass
    raise

for key, value in values.items():
    print("{}={}".format(key, shlex.quote(value)))
PY
)
eval "${CONFIG_VALUES}"

if ! getent group "${OGDB_GROUP}" > /dev/null 2>&1; then
    groupadd "${OGDB_GROUP}"
fi
if ! id -u "${OGDB_USER}" > /dev/null 2>&1; then
    useradd -m -d "${OGDB_HOME}" -s /bin/bash -g "${OGDB_GROUP}" "${OGDB_USER}"
fi

OGDB_LOG_DIR=$(dirname "${OGDB_LOG_PATH}")
mkdir -p "${OGDB_HOME}" "${OGDB_INSTALL_PATH}" "${OGDB_DATA_PATH}"
if [ ! -d "${OGDB_LOG_DIR}" ]; then
    if [ -e "${OGDB_LOG_DIR}" ]; then
        echo "OGDB_LOG_PATH parent must be a directory: ${OGDB_LOG_DIR}" >&2
        exit 1
    fi
    mkdir -p "$(dirname "${OGDB_LOG_DIR}")"
    mkdir "${OGDB_LOG_DIR}"
    chmod 700 "${OGDB_LOG_DIR}"
    chown "${OGDB_USER}:${OGDB_GROUP}" "${OGDB_LOG_DIR}"
fi
# 用户已存在时 useradd -m 不会重跑，家目录可能缺少 shell profile；
# install.py 需要读取 ~/.bashrc，缺失会直接报错，这里按 /etc/skel 补齐。
for f in .bashrc .profile; do
    if [ ! -f "${OGDB_HOME}/${f}" ]; then
        if [ -f "/etc/skel/${f}" ]; then
            cp -a "/etc/skel/${f}" "${OGDB_HOME}/${f}"
        else
            touch "${OGDB_HOME}/${f}"
        fi
    fi
done
chmod 700 "${OGDB_INSTALL_PATH}" "${OGDB_DATA_PATH}"
chown "${OGDB_USER}:${OGDB_GROUP}" "${OGDB_HOME}/.bashrc" "${OGDB_HOME}/.profile"
chown -R "${OGDB_USER}:${OGDB_GROUP}" "${OGDB_INSTALL_PATH}" "${OGDB_DATA_PATH}"

exit 0

%post -p /bin/bash
set -e
STATE_FILE="%{ograc_state_file}"
CONFIG_VALUES=$(python3 - "${STATE_FILE}" <<'PY'
import json
import os
import shlex
import sys

with open(sys.argv[1], "r") as state_file:
    values = json.load(state_file)
for key in ("OGDB_USER", "OGDB_GROUP", "OGDB_HOME", "OGDB_INSTALL_PATH", "OGDB_DATA_PATH", "OGDB_LOG_PATH"):
    value = values.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError("invalid or missing {} in RPM install state".format(key))
    if key.endswith("PATH") or key == "OGDB_HOME":
        if not os.path.isabs(value) or not value.strip("/"):
            raise ValueError("invalid {} in RPM install state".format(key))
    print("{}={}".format(key, shlex.quote(value)))
PY
)
eval "${CONFIG_VALUES}"

chmod +x -R %{user_path}
cd %{user_path}/ograc/server

# 系统密码优先取外部配置 /opt/config_params_lun.json 中的 SYS_PASSWORD；
# 未提供时使用与 build/local_install.sh 一致的默认值。
SYS_PASSWORD=""
if [ -f "%{config_file}" ]; then
    SYS_PASSWORD=$(python3 -c "import json;print(json.load(open('%{config_file}')).get('SYS_PASSWORD', '') or '')" 2>/dev/null || true)
fi
if [ -z "${SYS_PASSWORD}" ]; then
    SYS_PASSWORD="%{ogdb_sys_password}"
fi

# RPM 在宿主机使用本地文件系统目录，不传容器模式的 -d，数据和 GCC 目录直接创建在数据目录下。
# 非容器默认配置不生成地址，且 SHARED_PATH 默认为 +vg1，这里按单节点本地文件系统显式设置。
# 保留集群建库模板需要的两个地址，--single-node 使 CMS 仅注册 node0。
# 密码通过标准输入传递，避免出现在进程命令行和 RPM 回显中。
printf '%s\n' "${SYS_PASSWORD}" | python3 install.py -U "${OGDB_USER}:${OGDB_GROUP}" -R "${OGDB_INSTALL_PATH}" -D "${OGDB_DATA_PATH}" \
    -l "${OGDB_LOG_PATH}" -M %{ogdb_run_mode} --single-node -N %{ogdb_node_id} -W 192.168.0.1 -g withoutroot -c \
    --COMPATIBILITY_MODE=%{ogdb_compatibility} -Z SESSIONS=1000 \
    -Z _LOG_LEVEL=255 -Z "INTERCONNECT_ADDR=127.0.0.1;192.168.86.2" -Z LSNR_ADDR=127.0.0.1 \
    -Z "SHARED_PATH=${OGDB_DATA_PATH}/data" -C "SHARED_PATH=${OGDB_DATA_PATH}/data"

%preun -p /bin/bash
set -e
if [ "$1" != "0" ]; then
    exit 0
fi
STATE_FILE="%{ograc_state_file}"
CONFIG_VALUES=$(python3 - "${STATE_FILE}" <<'PY'
import json
import os
import shlex
import sys

with open(sys.argv[1], "r") as state_file:
    values = json.load(state_file)
for key in ("OGDB_USER", "OGDB_GROUP", "OGDB_HOME", "OGDB_INSTALL_PATH", "OGDB_DATA_PATH", "OGDB_LOG_PATH"):
    value = values.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError("invalid or missing {} in RPM install state".format(key))
    if key.endswith("PATH") or key == "OGDB_HOME":
        if not os.path.isabs(value) or not value.strip("/"):
            raise ValueError("invalid {} in RPM install state".format(key))
    print("{}={}".format(key, shlex.quote(value)))
PY
)
eval "${CONFIG_VALUES}"

echo "Stopping cms and ogracd..."
kill -9 $(pidof ogracd) > /dev/null 2>&1 || true
kill -9 $(pidof cms) > /dev/null 2>&1 || true
echo "Removing install and data directory."
rm -rf -- "${OGDB_INSTALL_PATH}" "${OGDB_DATA_PATH}"
echo "Removing user env."
if [ -f "${OGDB_HOME}/.bashrc" ]; then
    sed -i \
      -e '/^export RUN_MODE=/d' \
      -e '/^export OGDB_HOME=/d' \
      -e '/^export OGDB_DATA=/d' \
      -e '/^export CMS_HOME=/d' \
      -e '/^export GCC_HOME=/d' \
      -e "\|^export PATH=\"${OGDB_INSTALL_PATH}/bin\":\$PATH$|d" \
      -e "\|^export LD_LIBRARY_PATH=\"${OGDB_INSTALL_PATH}/lib\":\"${OGDB_INSTALL_PATH}/add-ons\":\$LD_LIBRARY_PATH$|d" \
      "${OGDB_HOME}/.bashrc"
fi
exit 0

%postun -p /bin/bash
# $1 为 0 表示真正卸载（1 是升级），避免升级时删掉新版本刚释放的文件和安装状态。
if [ "$1" = "0" ]; then
    echo "Removing package directory."
    rm -rf %{user_path} 2>/dev/null
    rm -f %{ograc_state_file}
    rmdir %{ograc_state_dir} 2>/dev/null || true
    echo "Uninstall successfully, ograc_all_in_one has been removed."
fi
exit 0

%files
%defattr(-,root,root)
%{user_path}

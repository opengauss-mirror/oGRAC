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
# -------------------------------------------------------------------------

################################################################################
# oGRAC 模拟容器 PID1 初始化脚本
#
# 职责：
#   1. 回收孤儿进程。docker exec 会话、脚本后台进程退出后会被 reparent 到
#      PID1；若 PID1 不 wait 回收（如 sleep infinity），容器内会累积僵尸进程。
#   2. 收到 docker stop 的 SIGTERM 时，先通过 ograc_sim.sh stop 优雅停止
#      oGRAC 服务再退出，避免数据库进程被 SIGKILL 强杀。
#
# 由 ograc_sim.sh 的 start_container 作为容器启动命令调用，不依赖宿主机
# docker-init/tini：
#   docker run ... ograc:dev bash /path/to/ograc_init.sh
################################################################################

set -u

INIT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
SIM_SCRIPT="${INIT_DIR}/ograc_sim.sh"

log() { echo "[$(date '+%H:%M:%S')] [init] $*"; }

# 优雅停机：先停 oGRAC 服务再退出（受 timeout 保护，避免 docker stop 卡死）
shutdown() {
    trap - TERM INT
    log "收到停止信号，优雅停止 oGRAC 服务..."
    if [ -x "${SIM_SCRIPT}" ]; then
        timeout 25 bash "${SIM_SCRIPT}" stop silent >/dev/null 2>&1 || true
    fi
    log "退出"
    exit 0
}
trap shutdown TERM INT

log "PID1 就绪（回收孤儿进程；SIGTERM 时优雅停机）"

# 循环保持 PID1 存活并 wait 回收子进程（bash 收到 SIGCHLD 会自动 reap，
# 含 reparent 到 PID1 的孤儿，因此不会累积僵尸）
while :; do
    sleep 3600 &
    wait $!
done

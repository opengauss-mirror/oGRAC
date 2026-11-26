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
# oGRAC 模拟环境一体化脚本（多实例：用户名_首次创建时间戳）
#
# 实例 ID 示例: zhangzq_08051005
# 目录: /home/$USER/ogracsim/<INSTANCE_ID>/{install,dbdata,dbdata1,lundisks}
# 容器: ograc-sim-<INSTANCE_ID>
#
# 宿主机: create / rebuild / enter / ct-list / ct-start / ct-stop / ct-clean / ct-status
# 集群:   init / make / install / start / stop / restart / clean / status / sql / verify / log / info
#
# 选实例: -i ID | INSTANCE_ID=... | 默认读 .current
# 示例:
#   sudo bash docker/lun-sim/ograc_sim.sh create
#   sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 install
#   sudo bash docker/lun-sim/ograc_sim.sh ct-list
# 注意: 必须用 bash（勿用 sh；本机 /bin/sh→bash 的 POSIX 模式会禁用 < <()）
################################################################################

# 被 sh 调用时 bash 进入 POSIX 模式，过程替换等语法会报错；改用 bash 重新执行
if [ -z "${BASH_VERSION:-}" ]; then
    echo "[ERROR] 本脚本需要 bash，请执行: sudo bash $0 $*" >&2
    exit 1
fi
if shopt -qo posix 2>/dev/null; then
    exec /bin/bash "$0" "$@"
fi

set -euo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || realpath "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_PATH}")" && pwd)"
OGRAC_SRC="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# ---------- 基础配置 ----------
# 运行用户：优先显式 SIM_USER，其次 sudo 发起者 / 登录用户；无个人用户名的
# root 环境直接回落 root（实例名会变成 root_xxx），不硬编码任何机器用户名
SIM_USER="${SIM_USER:-${SUDO_USER:-$(logname 2>/dev/null || whoami)}}"
SIM_USER="${SIM_USER:-root}"
SIM_ROOT="${SIM_ROOT:-/home/${SIM_USER}/ogracsim}"
# 保存本次调用身份。脚本后续可能读取 .current 对应的 instance.env，
# 其中的 SIM_USER 等字段不能影响下一次 create。
OGRAC_CALLER_SIM_USER="${SIM_USER}"
OGRAC_CALLER_SIM_ROOT="${SIM_ROOT}"
OGRAC_CALLER_DEPLOY_USER="${DEPLOY_USER:-}"
OGRAC_CALLER_CLUSTER_ID="${CLUSTER_ID:-}"
CURRENT_FILE="${SIM_ROOT}/.current"
IMAGE_NAME="ograc:dev"
CODE_MOUNT="${OGRAC_SRC}"
LUN_COUNT=4
# 稀疏文件；可用环境变量覆盖，如 LUN_SIZE=100G
LUN_SIZE="${LUN_SIZE:-200G}"
LUN_PREFIX="sim"
# dtc_task_proc 线程数（对应 ogracd.ini 的 OGRAC_TASK_NUM）；内核支持下限 16（OG_DTC_MIN_TASK_NUM），
# connector 默认写 256，模拟环境压到 16，可用 DTC_TASK_NUM 覆盖
DTC_TASK_NUM="${DTC_TASK_NUM:-16}"
# rcy_proc 线程数（对应 ogracd.ini 的 LOG_REPLAY_PROCESSES）；内核支持 [1,512]，
# connector 默认写 128，模拟环境压到 8，可用 RCY_PROC_NUM 覆盖
RCY_PROC_NUM="${RCY_PROC_NUM:-8}"
FORCE_REBUILD="${FORCE_REBUILD:-0}"
CLI_INSTANCE_ID=""
CLEAN_ALL=0
# 集群 redo 日志文件总数（默认 50 = 每节点 25 个）。
# 注意：connector 建库时由 ograc_ctl.py::_patch_redo_config 按
# config_params_lun.json 的 redo_num【每节点数量】生成 logfile 列表（总数 = 2*redo_num），
# 因此这里以集群总数 REDO_NUM 为准，写配置时换算为每节点 REDO_NUM/2；REDO_NUM 必须为偶数。
REDO_NUM="${REDO_NUM:-50}"

# 实例派生变量（保留 docker -e / 环境注入；resolve / create 后覆盖）
INSTANCE_ID="${INSTANCE_ID:-}"
INSTANCE_SLOT="${INSTANCE_SLOT:-}"
SIM_BASE="${SIM_BASE:-}"
CONTAINER_NAME="${CONTAINER_NAME:-}"
LUN_IMG_DIR="${LUN_IMG_DIR:-}"
DBDATA0_HOST_DIR="${DBDATA0_HOST_DIR:-}"
DBDATA1_HOST_DIR="${DBDATA1_HOST_DIR:-}"
INSTALL_HOST_DIR="${INSTALL_HOST_DIR:-}"
WWN_BASE="${WWN_BASE:-}"
FILEIO_START="${FILEIO_START:-}"
NODE0_CMS_PORT="${NODE0_CMS_PORT:-}"
NODE1_CMS_PORT="${NODE1_CMS_PORT:-}"
NODE0_DSS_PORT="${NODE0_DSS_PORT:-}"
NODE1_DSS_PORT="${NODE1_DSS_PORT:-}"
NODE0_OGRAC_PORT="${NODE0_OGRAC_PORT:-}"
NODE1_OGRAC_PORT="${NODE1_OGRAC_PORT:-}"
NODE0_INTERCONNECT_PORT="${NODE0_INTERCONNECT_PORT:-}"
NODE1_INTERCONNECT_PORT="${NODE1_INTERCONNECT_PORT:-}"
SHM_KEY="${SHM_KEY:-}"
SHM_KEY1="${SHM_KEY1:-}"
# 备集群实际部署节点数：standby 默认保留历史行为（只部署 node0），
# 可在 create standby 1|2 时选择；primary 固定为双节点。
STANDBY_NODE_COUNT="${STANDBY_NODE_COUNT:-1}"

log()  { echo "[$(date '+%H:%M:%S')] $*"; }
die()  { echo "[$(date '+%H:%M:%S')] [ERROR] $*" >&2; exit 1; }
err()  { echo "[$(date '+%H:%M:%S')] [ERROR] $*" >&2; }

in_ograc_sim() {
    # 仅认显式注入或容器 hostname；勿用 /.dockerenv（嵌套 Docker 宿主机也有该文件，
    # 且脚本启动时会从 .current 加载 INSTANCE_ID / OGRAC_SIM_BASE，会误判为容器内）
    [ "${OGRAC_IN_CONTAINER:-0}" = "1" ] && return 0
    local hn
    hn="$(uname -n 2>/dev/null || true)"
    [ -z "${hn}" ] && [ -r /etc/hostname ] && hn="$(tr -d '[:space:]' < /etc/hostname)"
    if [[ "${hn}" == ograc-sim-* ]]; then
        return 0
    fi
    return 1
}

require_host_root() {
    if in_ograc_sim; then
        echo "[ERROR] 命令 '${1:-}' 请在宿主机执行（不要在 ograc-sim 容器内跑）" >&2
        exit 1
    fi
    if [ "$(id -u)" -ne 0 ]; then
        echo "[ERROR] 请使用 sudo 执行: sudo bash $0 ${1:-...}" >&2
        exit 1
    fi
}

# 根据 INSTANCE_ID + INSTANCE_SLOT 派生全部路径/端口/WWN
apply_instance_vars() {
    [ -n "${INSTANCE_ID}" ] || die "INSTANCE_ID 为空"
    [ -n "${INSTANCE_SLOT}" ] || die "INSTANCE_SLOT 为空"
    SIM_BASE="${SIM_ROOT}/${INSTANCE_ID}"
    CONTAINER_NAME="ograc-sim-${INSTANCE_ID}"
    LUN_IMG_DIR="${SIM_BASE}/lundisks"
    DBDATA0_HOST_DIR="${SIM_BASE}/dbdata"
    DBDATA1_HOST_DIR="${SIM_BASE}/dbdata1"
    INSTALL_HOST_DIR="${SIM_BASE}/install"
    WWN_BASE="naa.60014056$(printf '%04x' "${INSTANCE_SLOT}")00"
    FILEIO_START=$((5 + INSTANCE_SLOT * 4))
    local off=$((INSTANCE_SLOT * 100))
    NODE0_CMS_PORT=$((18520 + off))
    NODE1_CMS_PORT=$((18521 + off))
    NODE0_DSS_PORT=$((19100 + off))
    NODE1_DSS_PORT=$((19101 + off))
    NODE0_OGRAC_PORT=$((19300 + off))
    NODE1_OGRAC_PORT=$((19301 + off))
    NODE0_INTERCONNECT_PORT=$((19410 + off))
    NODE1_INTERCONNECT_PORT=$((19420 + off))
    NODE0_REPL_PORT=$((19600 + off))
    NODE1_REPL_PORT=$((19601 + off))
    CLUSTER_ID="${CLUSTER_ID:-${INSTANCE_SLOT}}"
    SIM_ROLE="${SIM_ROLE:-primary}"   # primary=双节点主集群; standby=可选单/双节点
    if [ "${SIM_ROLE}" = "standby" ]; then
        case "${STANDBY_NODE_COUNT}" in
            1|2) : ;;
            *) die "STANDBY_NODE_COUNT 必须为 1 或 2，当前: ${STANDBY_NODE_COUNT}" ;;
        esac
    else
        STANDBY_NODE_COUNT=2
    fi
    SHM_KEY=$((17 + INSTANCE_SLOT * 2))
    SHM_KEY1=$((18 + INSTANCE_SLOT * 2))
    DEPLOY_USER="${DEPLOY_USER:-${SIM_USER}_ograc}"
}

# primary 固定双节点；standby 按实例创建时的选择处理实际节点数。
cluster_has_node1() {
    [ "${SIM_ROLE}" != "standby" ] || [ "${STANDBY_NODE_COUNT}" = "2" ]
}

cluster_node_ids() {
    echo 0
    if cluster_has_node1; then
        echo 1
    fi
    return 0
}

write_instance_env() {
    mkdir -p "${SIM_BASE}"
    cat > "${SIM_BASE}/instance.env" <<EOF
INSTANCE_ID=${INSTANCE_ID}
INSTANCE_SLOT=${INSTANCE_SLOT}
SIM_USER=${SIM_USER}
DEPLOY_USER=${DEPLOY_USER}
SIM_BASE=${SIM_BASE}
CONTAINER_NAME=${CONTAINER_NAME}
WWN_BASE=${WWN_BASE}
FILEIO_START=${FILEIO_START}
NODE0_CMS_PORT=${NODE0_CMS_PORT}
NODE1_CMS_PORT=${NODE1_CMS_PORT}
NODE0_DSS_PORT=${NODE0_DSS_PORT}
NODE1_DSS_PORT=${NODE1_DSS_PORT}
NODE0_OGRAC_PORT=${NODE0_OGRAC_PORT}
NODE1_OGRAC_PORT=${NODE1_OGRAC_PORT}
NODE0_INTERCONNECT_PORT=${NODE0_INTERCONNECT_PORT}
NODE1_INTERCONNECT_PORT=${NODE1_INTERCONNECT_PORT}
NODE0_REPL_PORT=${NODE0_REPL_PORT}
NODE1_REPL_PORT=${NODE1_REPL_PORT}
CLUSTER_ID=${CLUSTER_ID}
SIM_ROLE=${SIM_ROLE}
STANDBY_NODE_COUNT=${STANDBY_NODE_COUNT}
SHM_KEY=${SHM_KEY}
SHM_KEY1=${SHM_KEY1}
CREATED_AT='$(date '+%Y-%m-%d %H:%M:%S')'
EOF
    echo "${INSTANCE_ID}" > "${CURRENT_FILE}"
    chown "${SIM_USER}:${SIM_USER}" "${CURRENT_FILE}" "${SIM_BASE}/instance.env" 2>/dev/null || true
}

load_instance_env() {
    local envf="${1:-${SIM_BASE}/instance.env}"
    [ -f "${envf}" ] || die "实例配置不存在: ${envf}"
    # shellcheck disable=SC1090
    set -a
    # shellcheck source=/dev/null
    source "${envf}"
    set +a
    apply_instance_vars
}

list_instance_ids() {
    local d
    [ -d "${SIM_ROOT}" ] || return 0
    for d in "${SIM_ROOT}"/*/; do
        [ -d "${d}" ] || continue
        [ -f "${d}/instance.env" ] || continue
        basename "${d}"
    done
}

alloc_instance_slot() {
    local used="" id slot s diff conflict
    for id in $(list_instance_ids); do
        if [ -f "${SIM_ROOT}/${id}/instance.env" ]; then
            slot=$(grep -E '^INSTANCE_SLOT=' "${SIM_ROOT}/${id}/instance.env" | cut -d= -f2)
            used="${used} ${slot}"
        fi
    done
    slot=0
    while true; do
        # 同机 host 网络、端口公式固定：与已有 slot 相差 2/3/5 时
        # dss/ograc/repl 端口会互相占用（如 slot2 的 dss=19300 撞 slot0 的 ograc=19300），必须跳过
        conflict=0
        for s in ${used}; do
            diff=$((slot - s)); [ "${diff}" -lt 0 ] && diff=$(( -diff ))
            if [ "${diff}" -eq 2 ] || [ "${diff}" -eq 3 ] || [ "${diff}" -eq 5 ]; then
                conflict=1
                break
            fi
        done
        if [ "${conflict}" -eq 0 ] && ! echo " ${used} " | grep -q " ${slot} "; then
            echo "${slot}"
            return 0
        fi
        slot=$((slot + 1))
        [ "${slot}" -gt 50 ] && die "无可用 INSTANCE_SLOT"
    done
}

gen_instance_id() {
    local ts id
    ts="$(date '+%m%d%H%M')"
    id="${SIM_USER}_${ts}"
    # 同一分钟冲突则追加秒
    if [ -d "${SIM_ROOT}/${id}" ]; then
        id="${SIM_USER}_$(date '+%m%d%H%M%S')"
    fi
    echo "${id}"
}

# 解析要操作的实例（create 除外）
resolve_instance() {
    local need="${1:-1}"  # 1=必须存在
    if [ -n "${CLI_INSTANCE_ID}" ]; then
        INSTANCE_ID="${CLI_INSTANCE_ID}"
    elif [ -n "${INSTANCE_ID:-}" ] && [ -f "${SIM_ROOT}/${INSTANCE_ID}/instance.env" ]; then
        :
    elif [ -f "${CURRENT_FILE}" ]; then
        INSTANCE_ID="$(tr -d '[:space:]' < "${CURRENT_FILE}")"
    else
        INSTANCE_ID=""
    fi
    if [ -z "${INSTANCE_ID}" ]; then
        [ "${need}" = "0" ] && return 1
        die "未指定实例。请用 -i ID，或先 create。查看: sudo bash $0 ct-list"
    fi
    if [ ! -f "${SIM_ROOT}/${INSTANCE_ID}/instance.env" ]; then
        [ "${need}" = "0" ] && return 1
        die "实例不存在: ${INSTANCE_ID}（${SIM_ROOT}/${INSTANCE_ID}/instance.env）"
    fi
    SIM_BASE="${SIM_ROOT}/${INSTANCE_ID}"
    load_instance_env "${SIM_BASE}/instance.env"
}

container_running() {
    docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "${CONTAINER_NAME}"
}

docker_exec_cluster() {
    require_host_root "$*"
    resolve_instance
    if ! container_running; then
        echo "[ERROR] 容器 ${CONTAINER_NAME} 未运行，请先: sudo bash $0 -i ${INSTANCE_ID} ct-start" >&2
        exit 1
    fi
    local script_in_ct="${SCRIPT_DIR}/ograc_sim.sh"
    docker exec \
        -e "OGRAC_IN_CONTAINER=1" \
        -e "OGRAC_SIM_BASE=${SIM_BASE}" \
        -e "INSTANCE_ID=${INSTANCE_ID}" \
        -e "INSTANCE_SLOT=${INSTANCE_SLOT}" \
        -e "SIM_USER=${SIM_USER}" \
        -e "DEPLOY_USER=${DEPLOY_USER:-${SIM_USER}_ograc}" \
        -e "NODE0_CMS_PORT=${NODE0_CMS_PORT}" \
        -e "NODE1_CMS_PORT=${NODE1_CMS_PORT}" \
        -e "NODE0_DSS_PORT=${NODE0_DSS_PORT}" \
        -e "NODE1_DSS_PORT=${NODE1_DSS_PORT}" \
        -e "NODE0_OGRAC_PORT=${NODE0_OGRAC_PORT}" \
        -e "NODE1_OGRAC_PORT=${NODE1_OGRAC_PORT}" \
        -e "NODE0_INTERCONNECT_PORT=${NODE0_INTERCONNECT_PORT}" \
        -e "NODE1_INTERCONNECT_PORT=${NODE1_INTERCONNECT_PORT}" \
        -e "NODE0_REPL_PORT=${NODE0_REPL_PORT}" \
        -e "NODE1_REPL_PORT=${NODE1_REPL_PORT}" \
        -e "CLUSTER_ID=${CLUSTER_ID}" \
        -e "SIM_ROLE=${SIM_ROLE}" \
        -e "STANDBY_NODE_COUNT=${STANDBY_NODE_COUNT}" \
        -e "PRIMARY_INSTANCE_ID=${PRIMARY_INSTANCE_ID:-}" \
        -e "SHM_KEY=${SHM_KEY}" \
        -e "SHM_KEY1=${SHM_KEY1}" \
        -e "DTC_TASK_NUM=${DTC_TASK_NUM}" \
        -e "RCY_PROC_NUM=${RCY_PROC_NUM}" \
        -e "CMS_SKIP_VOTE_RECONNECT=${CMS_SKIP_VOTE_RECONNECT:-TRUE}" \
        -e "TPCC_DB=${TPCC_DB:-}" \
        -e "TPCC_USER=${TPCC_USER:-}" \
        -e "TPCC_PASSWORD=${TPCC_PASSWORD:-}" \
        -e "TPCC_NODE0_IP=${TPCC_NODE0_IP:-}" \
        -e "TPCC_NODE1_IP=${TPCC_NODE1_IP:-}" \
        -e "TPCC_JDBC_CONN=${TPCC_JDBC_CONN:-}" \
        -e "TPCC_JDBC_CONN_BUILD=${TPCC_JDBC_CONN_BUILD:-}" \
        -e "TPCC_JDBC_CONN_RUN=${TPCC_JDBC_CONN_RUN:-}" \
        -e "TPCC_PROPS_RUN=${TPCC_PROPS_RUN:-}" \
        -e "TPCC_PROPS_BUILD=${TPCC_PROPS_BUILD:-}" \
        -e "TPCC_SETUP_HBA=${TPCC_SETUP_HBA:-}" \
        -e "TPCC_HBA_ENTRY=${TPCC_HBA_ENTRY:-}" \
        -e "TPCC_RUN_MINS=${TPCC_RUN_MINS:-}" \
        -e "TPCC_COPY_SRC=${TPCC_COPY_SRC:-}" \
        -e "TPCC_JDBC_DRIVER=${TPCC_JDBC_DRIVER:-}" \
        -e "TPCC_JDBC_URL_PREFIX=${TPCC_JDBC_URL_PREFIX:-}" \
        -e "TPCC_LOAD_WORKERS=${TPCC_LOAD_WORKERS:-}" \
        -e "TPCC_WARMUP_SECONDS=${TPCC_WARMUP_SECONDS:-}" \
        -e "TPCC_INTERVAL_SECONDS=${TPCC_INTERVAL_SECONDS:-}" \
        "${CONTAINER_NAME}" bash "${script_in_ct}" "$@"
}

# 交互式 login 需要 TTY
docker_exec_login() {
    require_host_root "$*"
    resolve_instance
    if ! container_running; then
        echo "[ERROR] 容器 ${CONTAINER_NAME} 未运行，请先: sudo bash $0 -i ${INSTANCE_ID} ct-start" >&2
        exit 1
    fi
    local script_in_ct="${SCRIPT_DIR}/ograc_sim.sh"
    docker exec -it \
        -e "OGRAC_IN_CONTAINER=1" \
        -e "OGRAC_SIM_BASE=${SIM_BASE}" \
        -e "INSTANCE_ID=${INSTANCE_ID}" \
        -e "INSTANCE_SLOT=${INSTANCE_SLOT}" \
        -e "SIM_USER=${SIM_USER}" \
        -e "DEPLOY_USER=${DEPLOY_USER:-${SIM_USER}_ograc}" \
        -e "NODE0_CMS_PORT=${NODE0_CMS_PORT}" \
        -e "NODE1_CMS_PORT=${NODE1_CMS_PORT}" \
        -e "NODE0_DSS_PORT=${NODE0_DSS_PORT}" \
        -e "NODE1_DSS_PORT=${NODE1_DSS_PORT}" \
        -e "NODE0_OGRAC_PORT=${NODE0_OGRAC_PORT}" \
        -e "NODE1_OGRAC_PORT=${NODE1_OGRAC_PORT}" \
        -e "NODE0_INTERCONNECT_PORT=${NODE0_INTERCONNECT_PORT}" \
        -e "NODE1_INTERCONNECT_PORT=${NODE1_INTERCONNECT_PORT}" \
        -e "NODE0_REPL_PORT=${NODE0_REPL_PORT}" \
        -e "NODE1_REPL_PORT=${NODE1_REPL_PORT}" \
        -e "CLUSTER_ID=${CLUSTER_ID}" \
        -e "SIM_ROLE=${SIM_ROLE}" \
        -e "STANDBY_NODE_COUNT=${STANDBY_NODE_COUNT}" \
        -e "PRIMARY_INSTANCE_ID=${PRIMARY_INSTANCE_ID:-}" \
        -e "SHM_KEY=${SHM_KEY}" \
        -e "SHM_KEY1=${SHM_KEY1}" \
        "${CONTAINER_NAME}" bash "${script_in_ct}" "$@"
}

# ==================== LUN 管理（按实例） ====================

# 清扫 configfs 中所有遗留 fileio backstore（历史 ct-clean 因 glob 匹配不到而残留；
# 这些 backstore 持有已删除 img 文件的句柄，导致对应块一直无法释放）
purge_stale_backstores() {
    local core_base="/sys/kernel/config/target/core"
    local d
    for d in "${core_base}"/fileio_*/sim*; do
        [ -d "${d}" ] || continue
        log "  清扫遗留 backstore: $(basename "${d}")"
        echo 0 > "${d}/enable" 2>/dev/null || true
        find "${d}" -mindepth 1 -depth -type d -exec rmdir {} \; 2>/dev/null
        rmdir "${d}" 2>/dev/null || true
    done
    # 顺手清掉已空的 fileio_N 父目录
    for d in "${core_base}"/fileio_*; do
        [ -d "${d}" ] || continue
        if [ -z "$(find "${d}" -mindepth 1 -maxdepth 1 -type d 2>/dev/null)" ]; then
            rmdir "${d}" 2>/dev/null || true
        fi
    done
}

clean_instance_luns() {
    log "清理实例 LUN/tcm_loop: ${INSTANCE_ID} (WWN_BASE=${WWN_BASE}, fileio=${FILEIO_START}..$((FILEIO_START+3)))"

    docker rm -f "${CONTAINER_NAME}" 2>/dev/null || true

    local loopback_base="/sys/kernel/config/target/loopback"
    local i wwn_dir tpg lun
    if [ -d "${loopback_base}" ]; then
        # 双 target 拓扑：每 LUN 有 node0/node1 两个 WWN 目录（01..2*LUN_COUNT）
        for i in $(seq 1 $((LUN_COUNT * 2))); do
            wwn_dir="${loopback_base}/${WWN_BASE}$(printf '%02d' ${i})"
            [ -d "${wwn_dir}" ] || continue
            log "  清理 tcm_loop: $(basename "${wwn_dir}")"
            for tpg in "${wwn_dir}"/tpgt_*; do
                [ -d "${tpg}" ] || continue
                for lun in "${tpg}"/lun/lun_*; do
                    [ -d "${lun}" ] || continue
                    find "${lun}" -maxdepth 1 -type l -delete 2>/dev/null || true
                    rmdir "${lun}" 2>/dev/null || true
                done
                echo "NULL" > "${tpg}/nexus" 2>/dev/null || true
                rmdir "${tpg}" 2>/dev/null || true
            done
            rmdir "${wwn_dir}" 2>/dev/null || true
        done
    fi

    local core_base="/sys/kernel/config/target/core"
    local bs_idx bs_dir lun_dir
    for bs_idx in $(seq ${FILEIO_START} $((FILEIO_START + LUN_COUNT - 1))); do
        bs_dir="${core_base}/fileio_${bs_idx}"
        [ -d "${bs_dir}" ] || continue
        # 注意：backstore 目录名是 sim<N>_<INSTANCE_ID>（sim 后是数字），
        # glob 必须用 sim* 而不是 sim_*，否则一个都匹配不到，backstore 残留
        # 会一直持有已删除 img 文件的句柄，磁盘空间无法释放（历史多实例累计可达 100G+）
        for lun_dir in "${bs_dir}"/sim*; do
            [ -d "${lun_dir}" ] || continue
            # 仅删本实例（LUN 名含 INSTANCE_ID）
            case "$(basename "${lun_dir}")" in
                *"${INSTANCE_ID}"*) ;;
                *) continue ;;
            esac
            log "  清理 backstore: $(basename "${lun_dir}")"
            echo 0 > "${lun_dir}/enable" 2>/dev/null || true
            find "${lun_dir}" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -r | while read -r sub; do
                rmdir "${sub}" 2>/dev/null || true
            done
            rmdir "${lun_dir}" 2>/dev/null || true
        done
        if [ -z "$(find "${bs_dir}" -mindepth 1 -maxdepth 1 -type d 2>/dev/null)" ]; then
            rmdir "${bs_dir}" 2>/dev/null || true
        fi
    done

    if [ -d "${SIM_BASE}" ]; then
        log "  清理实例目录: ${SIM_BASE}"
        rm -rf "${SIM_BASE}"
    fi
    if [ -f "${CURRENT_FILE}" ] && [ "$(tr -d '[:space:]' < "${CURRENT_FILE}")" = "${INSTANCE_ID}" ]; then
        rm -f "${CURRENT_FILE}"
        # 指向剩余最新实例
        local last
        last="$(list_instance_ids | tail -1 || true)"
        [ -n "${last}" ] && echo "${last}" > "${CURRENT_FILE}" && chown "${SIM_USER}:${SIM_USER}" "${CURRENT_FILE}" 2>/dev/null || true
    fi
    log "实例清理完成: ${INSTANCE_ID}"
}

ensure_pr_metadata_dir() {
    local pr_dir="/var/target/pr"
    if [ ! -d "${pr_dir}" ]; then
        log "创建 LIO PR 元数据目录: ${pr_dir}"
        mkdir -p "${pr_dir}" || die "无法创建 LIO PR 元数据目录: ${pr_dir}"
    fi
    chmod 755 /var/target "${pr_dir}" 2>/dev/null || die "无法设置 LIO PR 元数据目录权限: ${pr_dir}"
}

create_luns() {
    local tag="${INSTANCE_ID}"
    log "创建 ${LUN_COUNT} 个 ${LUN_SIZE} 模拟 LUN（每 LUN 2 个 loopback target：node0/node1 各一），实例: ${tag}, WWN_BASE=${WWN_BASE}"

    mkdir -p "${LUN_IMG_DIR}"
    modprobe target_core_mod 2>/dev/null || true
    modprobe target_core_file 2>/dev/null || true
    modprobe tcm_loop 2>/dev/null || true
    ensure_pr_metadata_dir
    mkdir -p /sys/kernel/config/target/loopback

    # 双 target 拓扑下同一 LUN 的两条路径 VPD WWID 相同，若 multipathd 在跑会把它们
    # 聚合成 /dev/mapper/mpathX，节点路径绑定失效；提示先关掉或 blacklist。
    if pgrep -x multipathd >/dev/null 2>&1; then
        log "[WARN] 检测到 multipathd 运行中：同一 LUN 的两条路径 WWID 相同，会被聚合，"
        log "[WARN] 导致 node0/node1 路径绑定失效。请先停用 multipathd 或加 blacklist 后再 create。"
    fi

    # 按 LUN 创建前后差分识别 /dev/sdX（本机 tcm_loop 的 sysfs 路径不含 WWN）
    local i lun_name img_file bs_idx bs_dir lun_dir size_bytes
    local node wwn wwn_idx tpg_dir found_dev
    local new_devs=() before_devs after_devs
    before_devs="$(ls -d /sys/block/sd* 2>/dev/null | xargs -n1 basename 2>/dev/null | sort || true)"

    for i in $(seq 1 ${LUN_COUNT}); do
        lun_name="${LUN_PREFIX}${i}_${tag}"
        img_file="${LUN_IMG_DIR}/${lun_name}.img"
        bs_idx=$((FILEIO_START + i - 1))
        bs_dir="/sys/kernel/config/target/core/fileio_${bs_idx}"
        lun_dir="${bs_dir}/${lun_name}"

        log "  [${i}/${LUN_COUNT}] 创建 ${lun_name} (${LUN_SIZE}) fileio_${bs_idx}"

        truncate -s ${LUN_SIZE} "${img_file}"
        size_bytes=$(stat -c%s "${img_file}")

        mkdir -p "${bs_dir}"
        if [ -d "${lun_dir}" ]; then
            echo 0 > "${lun_dir}/enable" 2>/dev/null || true
            rmdir "${lun_dir}" 2>/dev/null || true
        fi
        mkdir -p "${lun_dir}"
        echo "fd_dev_name=${img_file}" > "${lun_dir}/control"
        echo "fd_dev_size=${size_bytes}" > "${lun_dir}/control"
        echo 512 > "${lun_dir}/attrib/block_size"
        echo 1 > "${lun_dir}/enable" 2>/dev/null || true
        if [ "$(cat "${lun_dir}/enable" 2>/dev/null)" != "1" ]; then
            die "无法 enable backstore: ${lun_dir}"
        fi

    done

    # 双节点 PR 拓扑：同一个 fileio backstore 挂两个 loopback target（WWN/nexus 不同）。
    # LIO 的 PR 状态（key 列表/reservation holder）挂在 se_device 上，两个 nexus 天然共享；
    # 注册按 I_T nexus 区分，所以 node0 与 node1 能各自注册 key 并存，kick(PREEMPT) 时
    # LIO 会摘除对方 key 并把 reservation 转移给发起 preempt 的节点——真实 SAN 语义。
    # WWN 编号：node0 用 01..LUN_COUNT，node1 用 LUN_COUNT+1..2*LUN_COUNT。
    # 创建顺序必须“先全部 node0、再全部 node1”，保证 /dev/sdX 按该顺序出现，
    # dev_list.txt 才能按“前 LUN_COUNT 个=node0、后 LUN_COUNT 个=node1”切分；
    # 若按 LUN 内先 node0 后 node1 交叉创建，设备会按 0001,0005,0002,0006…
    # 交错出现，前一半/后一半切分会把两个节点的路径混在一起（实测踩坑）。
    for node in 0 1; do
        for i in $(seq 1 ${LUN_COUNT}); do
            lun_name="${LUN_PREFIX}${i}_${tag}"
            bs_idx=$((FILEIO_START + i - 1))
            lun_dir="/sys/kernel/config/target/core/fileio_${bs_idx}/${lun_name}"
            wwn_idx=$((i + node * LUN_COUNT))
            wwn="${WWN_BASE}$(printf '%02d' ${wwn_idx})"
            tpg_dir="/sys/kernel/config/target/loopback/${wwn}/tpgt_1"
            mkdir -p "${tpg_dir}"
            printf "${wwn}" > "${tpg_dir}/nexus"
            mkdir -p "${tpg_dir}/lun/lun_0"
            ln -sf "${lun_dir}" "${tpg_dir}/lun/lun_0/${lun_name}"

            found_dev=""
            local try
            for try in 1 2 3 4 5 6 7 8 9 10; do
                sleep 0.3
                after_devs="$(ls -d /sys/block/sd* 2>/dev/null | xargs -n1 basename 2>/dev/null | sort || true)"
                found_dev="$(comm -13 <(echo "${before_devs}") <(echo "${after_devs}") | head -1 || true)"
                [ -n "${found_dev}" ] && break
            done
            if [ -z "${found_dev}" ] || [ ! -b "/dev/${found_dev}" ]; then
                die "创建 ${lun_name} (node${node}) 后未出现新的 SCSI 块设备"
            fi
            new_devs+=("/dev/${found_dev}")
            before_devs="${after_devs}"
            log "    -> /dev/${found_dev} (WWN=${wwn}, node${node})"
        done
    done

    : > "${LUN_IMG_DIR}/dev_list.txt"
    for found_dev in "${new_devs[@]}"; do
        echo "${found_dev}" >> "${LUN_IMG_DIR}/dev_list.txt"
    done

    log "新增 SCSI 设备（${#new_devs[@]} 个）："
    for found_dev in "${new_devs[@]}"; do
        echo "  ${found_dev}"
    done

    cat > "${LUN_IMG_DIR}/lun_info.txt" <<EOF
实例 ID: ${INSTANCE_ID}
INSTANCE_SLOT: ${INSTANCE_SLOT}
WWN_BASE: ${WWN_BASE}
FILEIO_START: ${FILEIO_START}
创建时间: $(date '+%Y-%m-%d %H:%M:%S')
创建用户: ${SIM_USER}
LUN 数量: ${LUN_COUNT}
LUN 大小: ${LUN_SIZE}
拓扑: 每 LUN 2 个 loopback target（node0 WWN ${WWN_BASE}01..0${LUN_COUNT}，node1 WWN ${WWN_BASE}$((LUN_COUNT+1))..$(printf '%02d' $((LUN_COUNT*2)))），共享同一 fileio backstore，支持真实 SCSI-3 PR
后端目录: ${LUN_IMG_DIR}
EOF
    log "LUN 创建完成: ${LUN_IMG_DIR}/lun_info.txt"
}

get_lun_devs() {
    local dev_list="${LUN_IMG_DIR}/dev_list.txt"
    if [ -f "${dev_list}" ]; then
        cat "${dev_list}"
    fi
}

# ==================== Docker 管理 ====================

build_image() {
    local dockerfile="${OGRAC_SRC}/docker/lun-sim/Dockerfile"
    if [ ! -f "${dockerfile}" ]; then
        die "Dockerfile 不存在: ${dockerfile}"
    fi
    if [ "${FORCE_REBUILD}" != "1" ] && \
       docker images --format '{{.Repository}}:{{.Tag}}' | grep -q "^${IMAGE_NAME}$"; then
        log "镜像 ${IMAGE_NAME} 已存在，跳过构建（FORCE_REBUILD=1 或 rebuild 可强制重建；旧镜像若含预装 package 需重建）"
        return
    fi
    log "构建 Docker 镜像 ${IMAGE_NAME}（仅基础环境，不含 oGRAC 二进制）..."
    docker build -t ${IMAGE_NAME} -f "${dockerfile}" "${OGRAC_SRC}" 2>&1 | tail -20
    log "镜像构建完成（编译/部署请在容器内: init → make → install）"
}

ensure_home_traverse() {
    local user_home="/home/${SIM_USER}"
    if [ -d "${user_home}" ]; then
        chmod 711 "${user_home}" 2>/dev/null || true
        if command -v setfacl >/dev/null 2>&1; then
            setfacl -m "u:${DEPLOY_UID}:x" -m "u:${OGUSER_UID}:x" "${user_home}" 2>/dev/null || true
        fi
    fi
}

start_container() {
    docker rm -f "${CONTAINER_NAME}" 2>/dev/null || true

    local devs=()
    while read -r dev; do
        [ -n "${dev}" ] && devs+=("${dev}")
    done < <(get_lun_devs)

    if [ ${#devs[@]} -eq 0 ]; then
        die "未找到模拟 LUN 设备，请先执行 create"
    fi

    local device_args="" sg_dev
    for dev in "${devs[@]}"; do
        device_args+=" --device ${dev}"
        sg_dev=$(sg_map 2>/dev/null | grep "$(basename ${dev})" | awk '{print $1}')
        [ -n "${sg_dev}" ] && device_args+=" --device ${sg_dev}"
    done

    log "启动容器 ${CONTAINER_NAME}，挂载设备: ${devs[*]}"
    log "实例: ${INSTANCE_ID} slot=${INSTANCE_SLOT} ports cms=${NODE0_CMS_PORT}/${NODE1_CMS_PORT} ograc=${NODE0_OGRAC_PORT}/${NODE1_OGRAC_PORT}"

    ensure_third_party_libs || log "三方库暂不可用（可稍后在容器内 init 时重新检查）"

    mkdir -p "${DBDATA0_HOST_DIR}" "${DBDATA1_HOST_DIR}" "${INSTALL_HOST_DIR}" "${LUN_IMG_DIR}"
    mkdir -p "${SIM_ROOT}"
    chmod 755 "${SIM_ROOT}" "${SIM_BASE}" "${DBDATA0_HOST_DIR}" "${DBDATA1_HOST_DIR}" "${INSTALL_HOST_DIR}" "${LUN_IMG_DIR}"
    ensure_home_traverse
    DEPLOY_USER="${DEPLOY_USER:-${SIM_USER}_ograc}"
    # /home is shared for cross-cluster data access, but login profiles must
    # remain private: installers write node-specific DSS/CMS paths into them.
    local ograc_user_home="${SIM_BASE}/userhomes/${OGUSER}"
    local deploy_user_home="${SIM_BASE}/userhomes/${DEPLOY_USER}"
    mkdir -p "${ograc_user_home}" "${deploy_user_home}"
    chmod 755 "${SIM_BASE}/userhomes"
    chmod 750 "${ograc_user_home}" "${deploy_user_home}"
    chown "${OGUSER_UID}:${OGUSER_GID}" "${ograc_user_home}"
    chown "${DEPLOY_UID}:${DEPLOY_GID}" "${deploy_user_home}"
    chown -R "${OGUSER_UID}:${OGUSER_GID}" "${DBDATA0_HOST_DIR}" "${DBDATA1_HOST_DIR}" 2>/dev/null || true
    chown -R "${DEPLOY_UID}:${DEPLOY_GID}" "${INSTALL_HOST_DIR}" 2>/dev/null || true
    chown "${SIM_USER}:${SIM_USER}" "${SIM_ROOT}" 2>/dev/null || true
    chmod 775 "${SIM_BASE}" 2>/dev/null || true
    chown "${SIM_USER}:${DEPLOY_GID}" "${SIM_BASE}" 2>/dev/null || true

    # PID1 使用仓库内 reaping init（ograc_init.sh）：回收孤儿进程防僵尸，
    # 并在 docker stop 时优雅停止 oGRAC。不依赖宿主机 docker-init/tini。
    local init_script="${CODE_MOUNT}/docker/lun-sim/ograc_init.sh"
    local stop_timeout=30

    docker run -d --name "${CONTAINER_NAME}" \
        --privileged \
        --network=host \
        --hostname "${CONTAINER_NAME}" \
        --stop-timeout ${stop_timeout} \
        ${device_args} \
        -v /home:/home \
        -v "${ograc_user_home}:/home/${OGUSER}" \
        -v "${deploy_user_home}:/home/${DEPLOY_USER}" \
        -v "${OGRAC_SRC}:${CODE_MOUNT}" \
        -v "${INSTALL_HOST_DIR}:${INSTALL_HOST_DIR}" \
        -v "${LUN_IMG_DIR}:${LUN_IMG_DIR}" \
        -v "${DBDATA0_HOST_DIR}:${DBDATA0_HOST_DIR}" \
        -v "${DBDATA1_HOST_DIR}:${DBDATA1_HOST_DIR}" \
        -e "OGRAC_IN_CONTAINER=1" \
        -e "OGRAC_SIM_BASE=${SIM_BASE}" \
        -e "INSTANCE_ID=${INSTANCE_ID}" \
        -e "INSTANCE_SLOT=${INSTANCE_SLOT}" \
        -e "SIM_USER=${SIM_USER}" \
        -e "DEPLOY_USER=${DEPLOY_USER}" \
        -e "NODE0_CMS_PORT=${NODE0_CMS_PORT}" \
        -e "NODE1_CMS_PORT=${NODE1_CMS_PORT}" \
        -e "NODE0_DSS_PORT=${NODE0_DSS_PORT}" \
        -e "NODE1_DSS_PORT=${NODE1_DSS_PORT}" \
        -e "NODE0_OGRAC_PORT=${NODE0_OGRAC_PORT}" \
        -e "NODE1_OGRAC_PORT=${NODE1_OGRAC_PORT}" \
        -e "NODE0_INTERCONNECT_PORT=${NODE0_INTERCONNECT_PORT}" \
        -e "NODE1_INTERCONNECT_PORT=${NODE1_INTERCONNECT_PORT}" \
        -e "SIM_ROLE=${SIM_ROLE}" \
        -e "STANDBY_NODE_COUNT=${STANDBY_NODE_COUNT}" \
        -e "SHM_KEY=${SHM_KEY}" \
        -e "SHM_KEY1=${SHM_KEY1}" \
        ${IMAGE_NAME} \
        bash "${init_script}"

    sleep 2
    docker exec "${CONTAINER_NAME}" chmod 1777 /tmp 2>/dev/null || true
    # 容器内创建部署用户 ${SIM_USER}_ograc
    docker exec -e "SIM_USER=${SIM_USER}" -e "DEPLOY_USER=${DEPLOY_USER}" \
        "${CONTAINER_NAME}" bash -lc '
        groupadd -g 9015 "${DEPLOY_USER}" 2>/dev/null || true
        id -u "${DEPLOY_USER}" >/dev/null 2>&1 || \
          useradd -u 9015 -g 9015 -m -s /bin/bash -d "/home/${DEPLOY_USER}" "${DEPLOY_USER}" 2>/dev/null || true
        mkdir -p /data "/home/${DEPLOY_USER}"
        chown "${DEPLOY_USER}:${DEPLOY_USER}" /data
        echo -n "Ograc@12345" > "/home/${DEPLOY_USER}/.sys_pw"
        chown "${DEPLOY_USER}:${DEPLOY_USER}" "/home/${DEPLOY_USER}/.sys_pw"
        chmod 600 "/home/${DEPLOY_USER}/.sys_pw"
    ' 2>/dev/null || true
    log "部署用户: ${DEPLOY_USER} (uid=${DEPLOY_UID})"
    docker exec "${CONTAINER_NAME}" chmod 755 /data 2>/dev/null || true
    # 补装基础包：已装齐则直接跳过（不触发 yum 元数据刷新，避免镜像不可达时长时间卡死）；
    # 缺包时 timeout 300 兜底，网络异常也不阻塞 create
    docker exec "${CONTAINER_NAME}" bash -lc '
        pkgs="iputils libaio chrpath numactl vim-enhanced git less which sudo tar gzip wget curl findutils lsof tree gdb"
        missing=""
        for p in ${pkgs}; do rpm -q "$p" >/dev/null 2>&1 || missing="${missing} ${p}"; done
        if [ -n "${missing}" ]; then
            echo "[init] missing pkgs:${missing}, yum install (timeout 300)"
            timeout 45 yum install -y ${missing} >/dev/null 2>&1 || true
        fi
    ' 2>/dev/null || true

    log "容器启动成功: ${CONTAINER_NAME}"
    # 写入容器本地辅助（/etc/ograc_sim.env + /usr/local/bin/login{1,2}/ogsql/dsscmd）
    docker exec \
        -e "OGRAC_IN_CONTAINER=1" \
        -e "OGRAC_SIM_BASE=${SIM_BASE}" \
        -e "INSTANCE_ID=${INSTANCE_ID}" \
        -e "INSTANCE_SLOT=${INSTANCE_SLOT}" \
        -e "SIM_USER=${SIM_USER}" \
        "${CONTAINER_NAME}" bash "${SCRIPT_DIR}/ograc_sim.sh" info >/dev/null 2>&1 || true
    for dev in "${devs[@]}"; do
        docker exec "${CONTAINER_NAME}" sg_inq ${dev} 2>/dev/null | grep -E 'Vendor|Product' | head -2
    done
    log "进入容器: docker exec -it -w ${CODE_MOUNT} ${CONTAINER_NAME} bash"
    log "SQL: su - ograc → login1 / login2；DSS: dsscmd"
}

stop_container() {
    log "停止容器 ${CONTAINER_NAME}..."
    docker stop "${CONTAINER_NAME}" 2>/dev/null || true
    docker rm "${CONTAINER_NAME}" 2>/dev/null || true
    log "容器已停止"
}

enter_container() {
    if ! docker ps --format '{{.Names}}' | grep -qx "${CONTAINER_NAME}"; then
        die "容器未运行，请先 create 或 ct-start"
    fi
    exec docker exec -it -e "OGRAC_IN_CONTAINER=1" -w "${CODE_MOUNT}" "${CONTAINER_NAME}" bash
}

show_status() {
    echo "===== oGRAC 实例状态: ${INSTANCE_ID} ====="
    echo ""
    echo "[实例]"
    echo "  INSTANCE_ID=${INSTANCE_ID}"
    echo "  SLOT=${INSTANCE_SLOT}  CONTAINER=${CONTAINER_NAME}"
    echo "  CMS=${NODE0_CMS_PORT}/${NODE1_CMS_PORT}  OGRAC=${NODE0_OGRAC_PORT}/${NODE1_OGRAC_PORT}"
    echo "  WWN_BASE=${WWN_BASE}  FILEIO_START=${FILEIO_START}"
    echo ""
    echo "[LUN 镜像]"
    if [ -d "${LUN_IMG_DIR}" ]; then
        ls -lh "${LUN_IMG_DIR}"/*.img 2>/dev/null || echo "  无"
        [ -f "${LUN_IMG_DIR}/lun_info.txt" ] && cat "${LUN_IMG_DIR}/lun_info.txt"
    else
        echo "  无"
    fi
    echo ""
    echo "[Docker]"
    docker ps -a --filter "name=^/${CONTAINER_NAME}$" --format "table {{.Names}}\t{{.Status}}" 2>/dev/null \
        || docker ps -a --filter "name=${CONTAINER_NAME}" --format "table {{.Names}}\t{{.Status}}" 2>/dev/null || echo "  无"
    echo ""
    echo "[路径]"
    echo "  SIM_BASE=${SIM_BASE}"
    echo "  install=${INSTALL_HOST_DIR}"
    echo "  dbdata=${DBDATA0_HOST_DIR}"
}

ct_list() {
    echo "===== oGRAC 模拟实例列表 (SIM_ROOT=${SIM_ROOT}) ====="
    local id envf st ports cur=""
    [ -f "${CURRENT_FILE}" ] && cur="$(tr -d '[:space:]' < "${CURRENT_FILE}")"
    printf "%-22s %-6s %-10s %-28s %s\n" "INSTANCE_ID" "SLOT" "STATUS" "CONTAINER" "PORTS(cms/ograc)"
    if [ ! -d "${SIM_ROOT}" ]; then
        echo "(无实例)"
        return 0
    fi
    # legacy 扁平布局
    if [ -d "${SIM_ROOT}/install" ] || [ -d "${SIM_ROOT}/lundisks" ]; then
        echo "(legacy 扁平目录存在于 ${SIM_ROOT}，请 ct-clean 旧环境后使用多实例布局)"
    fi
    local any=0
    for id in $(list_instance_ids); do
        any=1
        envf="${SIM_ROOT}/${id}/instance.env"
        # shellcheck disable=SC1090
        slot=$(grep -E '^INSTANCE_SLOT=' "${envf}" | cut -d= -f2)
        cname=$(grep -E '^CONTAINER_NAME=' "${envf}" | cut -d= -f2)
        p0=$(grep -E '^NODE0_CMS_PORT=' "${envf}" | cut -d= -f2)
        p1=$(grep -E '^NODE0_OGRAC_PORT=' "${envf}" | cut -d= -f2)
        if docker ps --format '{{.Names}}' | grep -qx "${cname}"; then
            st="Up"
        elif docker ps -a --format '{{.Names}}' | grep -qx "${cname}"; then
            st="Exited"
        else
            st="None"
        fi
        mark=""
        [ "${id}" = "${cur}" ] && mark=" *"
        printf "%-22s %-6s %-10s %-28s %s%s\n" "${id}" "${slot}" "${st}" "${cname}" "${p0}/${p1}" "${mark}"
    done
    [ "${any}" = "0" ] && echo "(无实例，请 create)"
    echo "* = .current 默认实例"
}

do_create_instance() {
    # create 使用本次调用的身份和配置，避免被启动时加载的旧 instance.env 污染。
    SIM_USER="${OGRAC_CALLER_SIM_USER}"
    SIM_ROOT="${OGRAC_CALLER_SIM_ROOT}"
    CURRENT_FILE="${SIM_ROOT}/.current"
    DEPLOY_USER="${OGRAC_CALLER_DEPLOY_USER:-${SIM_USER}_ograc}"
    CLUSTER_ID="${OGRAC_CALLER_CLUSTER_ID}"

    local role="${1:-primary}"
    local node_count=""
    shift || true
    if [ "${role}" = "standby" ]; then
        case "${1:-}" in
            "") node_count=1 ;;
            1|2) node_count="$1"; shift ;;
            --nodes|--node-count)
                [ $# -ge 2 ] || die "${1} 需要节点数（1 或 2）"
                node_count="$2"
                shift 2
                ;;
            *) die "备集群节点数必须为 1 或 2，用法: create standby [1|2]" ;;
        esac
        [ $# -eq 0 ] || die "create standby 参数过多: $*"
    else
        [ "${role}" = "primary" ] || die "未知 SIM_ROLE=${role}（支持 primary/standby）"
        [ $# -eq 0 ] || die "primary 不支持指定节点数（主集群固定双节点）"
        node_count=2
    fi

    mkdir -p "${SIM_ROOT}"
    chown "${SIM_USER}:${SIM_USER}" "${SIM_ROOT}" 2>/dev/null || true
    INSTANCE_ID="$(gen_instance_id)"
    INSTANCE_SLOT="$(alloc_instance_slot)"
    # 位置参数（create standby）优先；无参数时固定 primary。
    # 不能回落到 ${SIM_ROLE:-primary}：脚本启动时会加载 .current 实例环境，
    # 若 .current 是备集群，SIM_ROLE 已被置为 standby，create 会被静默建成备集群。
    SIM_ROLE="${role}"
    STANDBY_NODE_COUNT="${node_count}"
    case "${SIM_ROLE}" in
        primary|standby) : ;;
        *) die "未知 SIM_ROLE=${SIM_ROLE}（支持 primary/standby）" ;;
    esac
    apply_instance_vars
    log "新建实例 INSTANCE_ID=${INSTANCE_ID} SLOT=${INSTANCE_SLOT} ROLE=${SIM_ROLE} NODE_COUNT=${STANDBY_NODE_COUNT}"
    write_instance_env
    create_luns
    build_image
    start_container
    log "create 完成: -i ${INSTANCE_ID}"
}

# 集群侧 err：打印错误但不强制 exit（与原 dev_sim.sh 一致）
# --- 全局配置 -------------------------------------------------------------

# 运行用户（oGRAC 数据库进程的运行用户）
OGUSER="ograc"
OGGROUP="ograc"
OGUSER_UID=9016
OGUSER_GID=9016

# 部署/编译用户：${SIM_USER}_ograc（如 zhangzq_ograc），不在镜像中预创建
DEPLOY_UID=9015
DEPLOY_GID=9015
DEPLOY_USER="${DEPLOY_USER:-${SIM_USER}_ograc}"

# 源码目录（与宿主机同路径挂载；按本脚本位置推导）
SRC_DIR="${OGRAC_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
BUILD_DIR="${SRC_DIR}/build"
OUTPUT_DIR="${SRC_DIR}/output"
BUILD_BIN="${OUTPUT_DIR}/bin/ogracd"
BUILD_TYPE_STATE_FILE="${BUILD_DIR}/.ograc_build_type"

# 三方库路径（从当前源码路径查找）
THIRD_PARTY_HOST="${OGRAC_SRC}"
THIRD_PARTY_2403="${THIRD_PARTY_HOST}/openGauss-third_party_binarylibs_openEuler_2403_arm"
THIRD_PARTY_2003="${THIRD_PARTY_HOST}/openGauss-third_party_binarylibs_openEuler_2003_arm"
THIRD_PARTY_ARM="${THIRD_PARTY_HOST}/openGauss-third_party_binarylibs_openEuler_arm"
THIRD_PARTY_2203="${THIRD_PARTY_HOST}/openGauss-third_party_binarylibs_openEuler_2203_arm"
THIRD_PARTY_URL_BASE="${THIRD_PARTY_URL_BASE:-https://opengauss.obs.cn-south-1.myhuaweicloud.com/6.0.0/binarylibs/gcc10.3}"

# 选择三方库：传 HOST 父目录给 --third-party-path（本机 2003/arm 常是指向 2203 的 symlink，
# 传具体子目录经 build_dss readlink -f 后 basename 会变成 2203，在 20.03 上校验失败）
if [ -d "${THIRD_PARTY_2403}" ] || [ -d "${THIRD_PARTY_2003}" ] || [ -d "${THIRD_PARTY_ARM}" ] || [ -d "${THIRD_PARTY_2203}" ]; then
    THIRD_PARTY_PATH="${THIRD_PARTY_HOST}"
else
    THIRD_PARTY_PATH=""
fi

# 三方库自带的 gcc/cmake 初始扫描；init/make 前会按当前系统版本重新校正
_tp_tools=""
for _cand in "${THIRD_PARTY_2003}" "${THIRD_PARTY_ARM}" "${THIRD_PARTY_2203}" "${THIRD_PARTY_2403}"; do
    if [ -x "${_cand}/buildtools/gcc10.3/gcc/bin/gcc" ]; then
        _tp_tools="${_cand}"
        break
    fi
done
GCC_BIN="${_tp_tools}/buildtools/gcc10.3/gcc/bin/gcc"
CMAKE_BIN="${_tp_tools}/buildtools/cmake-3.31.7/bin/cmake"

# oGRAC 安装 / 数据目录（多实例：/home/$USER/ogracsim/<INSTANCE_ID>/...）
# 容器内由 docker -e 注入；也可读 instance.env
if [ -z "${OGRAC_SIM_BASE:-}" ]; then
    if [ -n "${INSTANCE_ID:-}" ] && [ -d "/home/${SIM_USER}/ogracsim/${INSTANCE_ID}" ]; then
        OGRAC_SIM_BASE="/home/${SIM_USER}/ogracsim/${INSTANCE_ID}"
    elif [ -f "/home/${SIM_USER}/ogracsim/.current" ]; then
        _cur="$(tr -d '[:space:]' < "/home/${SIM_USER}/ogracsim/.current")"
        OGRAC_SIM_BASE="/home/${SIM_USER}/ogracsim/${_cur}"
    else
        # 自动发现带 instance.env 的目录
        OGRAC_SIM_BASE="$(ls -d /home/*/ogracsim/*/instance.env 2>/dev/null | head -1 | xargs -r dirname || true)"
    fi
fi
OGRAC_SIM_BASE="${OGRAC_SIM_BASE:-}"
if [ -n "${OGRAC_SIM_BASE}" ] && [ -f "${OGRAC_SIM_BASE}/instance.env" ]; then
    set -a
    # shellcheck disable=SC1090
    source "${OGRAC_SIM_BASE}/instance.env"
    set +a
fi
OGRAC_HOME="${OGRAC_SIM_BASE}/install/ograc"
INSTALL_HOME="${OGRAC_HOME}/ograc/server"
INSTALL_BIN="${INSTALL_HOME}/bin/ogracd"
DSS_HOME="${OGRAC_HOME}/dss"
CMS_BIN="${OGRAC_HOME}/cms/service/bin/cms"

DATA_ROOT="${OGRAC_SIM_BASE}/dbdata"
OGDB_DATA="${DATA_ROOT}/local/ograc/tmp/data"
OGRA_CD_INI="${OGDB_DATA}/cfg/ogracd.ini"

OGLOG="${OGRAC_HOME}/log/ograc/run/ogracd.rlog"
DEPLOY_LOG="${OGRAC_HOME}/log/deploy/deploy.log"

CONNECTOR_BASE="/data"
ACTION_DIR="${CONNECTOR_BASE}/ograc_connector/action"
CONFIG_FILE="config_params_lun.json"
SYS_PW_FILE="/home/ograc/.sys_pw"
SYS_PW="Ograc@12345"
LSNR_ADDR="${LSNR_ADDR:-0.0.0.0}"

TPCC_HOME="${OGRAC_SIM_BASE}/tpcc"
TPCC_SRC_DIR="${TPCC_HOME}/src"
TPCC_RUN_DIR="${TPCC_HOME}/run"
TPCC_LOG_DIR="${TPCC_HOME}/log"
TPCC_PID_FILE="${TPCC_HOME}/tpcc.pid"
TPCC_ENV_FILE="${TPCC_HOME}/tpcc.env"
TPCC_META_FILE="${TPCC_HOME}/tpcc_source.env"
TPCC_DB="${TPCC_DB:-postgres}"
TPCC_USER="${TPCC_USER:-TPCC}"
TPCC_PASSWORD="${TPCC_PASSWORD:-Huawei@123}"
TPCC_NODE0_IP="${TPCC_NODE0_IP:-127.0.0.1}"
TPCC_NODE1_IP="${TPCC_NODE1_IP:-127.0.0.1}"
TPCC_JDBC_CONN="${TPCC_JDBC_CONN:-}"
TPCC_JDBC_CONN_BUILD="${TPCC_JDBC_CONN_BUILD:-}"
TPCC_JDBC_CONN_RUN="${TPCC_JDBC_CONN_RUN:-}"
TPCC_PROPS_RUN="${TPCC_PROPS_RUN:-props.ograc}"
TPCC_PROPS_BUILD="${TPCC_PROPS_BUILD:-props_build.ograc}"
TPCC_SETUP_HBA="${TPCC_SETUP_HBA:-0}"
TPCC_HBA_ENTRY="${TPCC_HBA_ENTRY:-}"
TPCC_RUN_MINS="${TPCC_RUN_MINS:-3}"
TPCC_COPY_SRC="${TPCC_COPY_SRC:-auto}"
TPCC_JDBC_DRIVER="${TPCC_JDBC_DRIVER:-}"
TPCC_JDBC_URL_PREFIX="${TPCC_JDBC_URL_PREFIX:-}"
TPCC_DEFAULT_WAREHOUSES="${TPCC_DEFAULT_WAREHOUSES:-10}"
TPCC_DEFAULT_TERMINALS="${TPCC_DEFAULT_TERMINALS:-10}"
TPCC_LOAD_WORKERS="${TPCC_LOAD_WORKERS:-}"
TPCC_WARMUP_SECONDS="${TPCC_WARMUP_SECONDS:-30}"
TPCC_INTERVAL_SECONDS="${TPCC_INTERVAL_SECONDS:-10}"

LUN_DEV_LIST_FILE="${OGRAC_SIM_BASE}/lundisks/dev_list.txt"

discover_lun_devices() {
    local -a found=()
    if [ -f "${LUN_DEV_LIST_FILE}" ]; then
        while read -r d; do
            [ -n "${d}" ] && [ -b "${d}" ] && found+=("${d}")
        done < "${LUN_DEV_LIST_FILE}"
    fi
    if [ ${#found[@]} -lt 4 ]; then
        found=()
        while read -r name; do
            [ -n "${name}" ] && found+=("/dev/${name}")
        done < <(lsblk -d -o NAME,SIZE,VENDOR,MODEL -n 2>/dev/null | \
            awk '$3 ~ /LIO/ {print $1}')
    fi
    if [ ${#found[@]} -lt 4 ]; then
        err "未找到模拟 LUN（dev_list=${LUN_DEV_LIST_FILE}）"
        err "新拓扑每 LUN 双路径（node0 前 4 个 / node1 后 4 个）共 ${LUN_COUNT}*2 个设备，至少需要 4 个"
        err "请先在宿主机执行: sudo bash docker/lun-sim/ograc_sim.sh create"
        return 1
    fi
    # 新拓扑：每 LUN 两个路径，node0 用前 4 个、node1 用后 4 个；
    # 旧 4 设备实例（单 target/单 nexus）退化为两节点共用同一组，PR 语义受限。
    if [ ${#found[@]} -ge 8 ]; then
        LUN_DEVICES=("${found[0]}" "${found[1]}" "${found[2]}" "${found[3]}" \
                     "${found[4]}" "${found[5]}" "${found[6]}" "${found[7]}")
    else
        LUN_DEVICES=("${found[0]}" "${found[1]}" "${found[2]}" "${found[3]}")
    fi
    return 0
}

node_lun_devices() {
    local node_id="${1:-0}"
    NODE_LUN_DEVS=()
    if [ "${node_id}" = "1" ] && [ "${#LUN_DEVICES[@]}" -ge 8 ]; then
        NODE_LUN_DEVS=("${LUN_DEVICES[@]:4:4}")
    else
        NODE_LUN_DEVS=("${LUN_DEVICES[@]:0:4}")
    fi
}

LUN_DEVICES=()
# 不在加载时强制发现（create 前尚无 LUN）；由 check_container / 集群命令按需调用

# 双节点端口（优先 instance.env / docker -e，否则 slot0 默认）
NODE0_ID=0
NODE1_ID=1
NODE0_CMS_PORT="${NODE0_CMS_PORT:-18520}"
NODE1_CMS_PORT="${NODE1_CMS_PORT:-18521}"
NODE0_DSS_PORT="${NODE0_DSS_PORT:-19100}"
NODE1_DSS_PORT="${NODE1_DSS_PORT:-19101}"
NODE0_OGRAC_PORT="${NODE0_OGRAC_PORT:-19300}"
NODE1_OGRAC_PORT="${NODE1_OGRAC_PORT:-19301}"
NODE0_INTERCONNECT_PORT="${NODE0_INTERCONNECT_PORT:-19410}"
NODE1_INTERCONNECT_PORT="${NODE1_INTERCONNECT_PORT:-19420}"
NODE0_REPL_PORT="${NODE0_REPL_PORT:-19600}"
NODE1_REPL_PORT="${NODE1_REPL_PORT:-19601}"
CLUSTER_ID="${CLUSTER_ID:-0}"
SIM_ROLE="${SIM_ROLE:-primary}"
SHM_KEY="${SHM_KEY:-17}"
SHM_KEY1="${SHM_KEY1:-18}"

# （容器内以 root 运行，无需 sudo 密码）

# --- 辅助函数 -------------------------------------------------------------

log()  { echo "[$(date '+%H:%M:%S')] $*"; }
err()  { echo "[$(date '+%H:%M:%S')] [ERROR] $*" >&2; }

# 以 root 执行（容器内直接执行，无需 sudo）
as_root() {
    bash -c "$*" 2>&1
}

third_party_arch_suffix() {
    local arch
    arch="$(uname -m 2>/dev/null || uname -p 2>/dev/null)"
    if [ "${arch}" = "aarch64" ]; then
        echo "arm"
    else
        echo "x86_64"
    fi
}

os_release_value() {
    local key="$1"
    [ -f /etc/os-release ] || return 0
    grep -E "^${key}=" /etc/os-release | head -1 | cut -d= -f2 | tr -d '"'
}

is_open_euler() {
    local os_id
    os_id="$(os_release_value ID)"
    [ "${os_id}" = "openEuler" ] || [ "${os_id}" = "openeuler" ]
}

expected_third_party_names() {
    local arch_suffix os_version
    arch_suffix="$(third_party_arch_suffix)"
    if is_open_euler; then
        os_version="$(os_release_value VERSION_ID)"
        case "${os_version}" in
            24.03*) echo "openGauss-third_party_binarylibs_openEuler_2403_${arch_suffix}" ;;
            22.03*) echo "openGauss-third_party_binarylibs_openEuler_2203_${arch_suffix}" ;;
            20.03*)
                echo "openGauss-third_party_binarylibs_openEuler_${arch_suffix}"
                echo "openGauss-third_party_binarylibs_openEuler_2003_${arch_suffix}"
                ;;
            *)
                err "unsupported openEuler version: ${os_version:-unknown}; supported: 20.03, 22.03, 24.03"
                return 1
                ;;
        esac
        return 0
    fi

    for cand in "${THIRD_PARTY_HOST}"/openGauss-third_party_binarylibs*; do
        [ -d "${cand}" ] && basename "${cand}"
    done
}

set_third_party_tools() {
    local cand="$1"
    THIRD_PARTY_PATH="${THIRD_PARTY_HOST}"
    _tp_tools="${cand}"
    GCC_BIN="${_tp_tools}/buildtools/gcc10.3/gcc/bin/gcc"
    CMAKE_BIN="${_tp_tools}/buildtools/cmake-3.31.7/bin/cmake"
}

download_third_party_package() {
    local name="$1"
    local tarball="${THIRD_PARTY_HOST}/${name}.tar.gz"
    local url="${THIRD_PARTY_URL_BASE}/${name}.tar.gz"

    log "本地未找到三方库，按当前系统版本下载: ${name}.tar.gz"
    log "  源: ${url}"
    log "  目标: ${tarball}"
    mkdir -p "${THIRD_PARTY_HOST}" || return 1
    if command -v curl >/dev/null 2>&1; then
        curl -fSL --retry 3 --connect-timeout 20 -o "${tarball}" "${url}" || return 1
    elif command -v wget >/dev/null 2>&1; then
        wget --no-check-certificate -O "${tarball}" "${url}" || return 1
    else
        err "缺少 curl/wget，无法自动下载三方库"
        return 1
    fi
}

ensure_third_party_libs() {
    local name cand tarball
    local names=()
    local expected_names

    if ! expected_names="$(expected_third_party_names)"; then
        return 1
    fi
    while read -r name; do
        [ -n "${name}" ] && names+=("${name}")
    done <<< "${expected_names}"

    for name in "${names[@]}"; do
        cand="${THIRD_PARTY_HOST}/${name}"
        if [ -d "${cand}" ]; then
            set_third_party_tools "${cand}"
            log "三方库已存在: ${cand}"
            return 0
        fi
    done

    for name in "${names[@]}"; do
        tarball="${THIRD_PARTY_HOST}/${name}.tar.gz"
        if [ -f "${tarball}" ]; then
            log "解压三方库: ${tarball}"
            tar -zxf "${tarball}" -C "${THIRD_PARTY_HOST}" || return 1
            cand="${THIRD_PARTY_HOST}/${name}"
            [ -d "${cand}" ] || return 1
            set_third_party_tools "${cand}"
            return 0
        fi
    done

    for name in "${names[@]}"; do
        if download_third_party_package "${name}"; then
            tarball="${THIRD_PARTY_HOST}/${name}.tar.gz"
            tar -zxf "${tarball}" -C "${THIRD_PARTY_HOST}" || return 1
            rm -f "${tarball}"
            cand="${THIRD_PARTY_HOST}/${name}"
            [ -d "${cand}" ] || return 1
            set_third_party_tools "${cand}"
            log "三方库就绪: ${cand}"
            return 0
        fi
        log "  ${name}.tar.gz 下载失败，尝试下一个候选..."
    done

    err "未找到可用三方库，请在 ${THIRD_PARTY_HOST} 放置匹配当前系统的 openGauss-third_party_binarylibs_*"
    return 1
}

# 以 ograc 用户执行（带 CAP_SYS_RAWIO，否则 SCSI PR / reghl 会 EPERM）
as_ograc() {
    setpriv --reuid=${OGUSER} --regid=${OGGROUP} --init-groups \
        --inh-caps=+sys_rawio,+sys_admin --ambient-caps=+sys_rawio,+sys_admin \
        -- env HOME=/home/${OGUSER} USER=${OGUSER} LOGNAME=${OGUSER} \
        bash -c "$*" 2>&1
}

# 后台启动（同样带 rawio capability）
# 用 setsid 脱离终端并独立进程组；退出后由容器 PID1（ograc_init.sh）回收，避免僵尸
as_ograc_bg() {
    setpriv --reuid=${OGUSER} --regid=${OGGROUP} --init-groups \
        --inh-caps=+sys_rawio,+sys_admin --ambient-caps=+sys_rawio,+sys_admin \
        -- env HOME=/home/${OGUSER} USER=${OGUSER} LOGNAME=${OGUSER} \
        setsid bash -c "$*" </dev/null >/dev/null 2>&1 &
    disown 2>/dev/null || true
}

# Same as as_ograc_bg, but also prints the background process PID (every step
# setpriv->setsid->bash uses exec, so the final PID is the launched service
# process itself), letting callers precisely track/clean up the process they
# started.
as_ograc_bg_pid() {
    setpriv --reuid=${OGUSER} --regid=${OGGROUP} --init-groups \
        --inh-caps=+sys_rawio,+sys_admin --ambient-caps=+sys_rawio,+sys_admin \
        -- env HOME=/home/${OGUSER} USER=${OGUSER} LOGNAME=${OGUSER} \
        setsid bash -c "$*" </dev/null >/dev/null 2>&1 &
    local bg_pid=$!
    disown 2>/dev/null || true
    echo "${bg_pid}"
}

# Serialize mutating operations of one instance (start/stop/restart/clean/
# deploy/standby-*): when two flows run concurrently, the later one could
# unreghl/kill the DSS that the earlier flow just started, unregistering the
# healthy DSS's SCSI PR and making it exit silently (unstable deployment).
# Only one mutating operation may run per instance at a time; if the lock
# cannot be acquired within 120s the operation fails.
#
# Implementation notes (lessons learned):
#  - "child shell holds fd + flock 9" does not work: daemons started by
#    as_ograc_bg inherit that fd, so after the child shell exits the lock is
#    held by the daemon forever and every later operation stalls 120s with
#    "operation in progress"; calling fcntl(F_SETFD) from python inside the
#    child only touches the python process's own fd table.
#  - Therefore flock(1) uses -o: the lock fd is closed right before exec'ing
#    the sub-command, the flock parent holds it until the command ends, and
#    the long-running daemons never inherit the lock fd.
#  - The sub-command re-enters this script (--locked-run <func>) so function
#    definitions and instance environment variables stay available;
#    OGRAC_SIM_LOCKED=1 prevents the re-entry from locking again and deadlock.
run_instance_locked() {
    if [ "${OGRAC_SIM_LOCKED:-}" = "1" ]; then
        "$@"
        return $?
    fi
    local lock_file="/tmp/ograc_sim_${INSTANCE_ID}_${OGUSER}.lock"
    local rc
    OGRAC_SIM_LOCKED=1 flock -E 250 -o -w 120 "${lock_file}" bash "${SCRIPT_PATH}" --locked-run "$@"
    rc=$?
    if [ "${rc}" = "250" ]; then
        err "another ograc_sim mutating operation is in progress (${lock_file}), retry later"
        return 1
    fi
    return "${rc}"
}

# 确保部署/编译用户存在：${SIM_USER}_ograc（uid=9015）
ensure_deploy_user() {
    DEPLOY_USER="${DEPLOY_USER:-${SIM_USER}_ograc}"
    groupadd -g "${DEPLOY_GID}" "${DEPLOY_USER}" 2>/dev/null || true
    if ! id -u "${DEPLOY_USER}" >/dev/null 2>&1; then
        useradd -u "${DEPLOY_UID}" -g "${DEPLOY_GID}" -m -s /bin/bash \
            -d "/home/${DEPLOY_USER}" "${DEPLOY_USER}" 2>/dev/null || true
    fi
    mkdir -p "/home/${DEPLOY_USER}" /data
    chown "${DEPLOY_USER}:${DEPLOY_USER}" /data 2>/dev/null || true
    chown -R "${DEPLOY_USER}:${DEPLOY_USER}" "/home/${DEPLOY_USER}" 2>/dev/null || true
    if [ ! -f "/home/${DEPLOY_USER}/.sys_pw" ]; then
        echo -n "${SYS_PW}" > "/home/${DEPLOY_USER}/.sys_pw"
        chown "${DEPLOY_USER}:${DEPLOY_USER}" "/home/${DEPLOY_USER}/.sys_pw"
        chmod 600 "/home/${DEPLOY_USER}/.sys_pw"
    fi
}

# 写入 login1/login2/ogsql、dsscmd（容器本地 /usr/local/bin + /etc/ograc_sim.env）
# 注意：/home 被多实例共享，不能把实例路径写进 /home/ograc/bin
# login1 → 节点1(node0)，login2 → 节点2(node1)
setup_sql_helpers() {
    [ -n "${OGRAC_SIM_BASE:-}" ] && [ -d "${OGRAC_SIM_BASE}" ] || return 0

    cat > /etc/ograc_sim.env <<EOF
# 由 ograc_sim 生成（容器本地，勿放 /home）
OGRAC_SIM_BASE=${OGRAC_SIM_BASE}
INSTANCE_ID=${INSTANCE_ID:-}
INSTANCE_SLOT=${INSTANCE_SLOT:-0}
OGRAC_HOME=${OGRAC_SIM_BASE}/install/ograc
DATA_ROOT=${OGRAC_SIM_BASE}/dbdata
OGUSER=${OGUSER}
EOF
    chmod 644 /etc/ograc_sim.env

    _write_login_wrapper() {
        local name="$1" node_id="$2"
        cat > "/usr/local/bin/${name}" <<EOF
#!/bin/bash
# ${name}: 交互登录节点$((node_id + 1)) (node${node_id})
set -e
[ -r /etc/ograc_sim.env ] || { echo "[ERROR] 缺少 /etc/ograc_sim.env，请在容器内执行 ograc_sim.sh install/start" >&2; exit 1; }
# shellcheck disable=SC1091
. /etc/ograc_sim.env
if [ "${node_id}" = "0" ]; then
  home="\${OGRAC_HOME}"
  data="\${DATA_ROOT}/local/ograc/tmp/data"
else
  home="\${OGRAC_HOME}1"
  data="\${DATA_ROOT}1/local/ograc/tmp/data"
fi
export HOME=/home/\${OGUSER:-ograc}
export USER=\${OGUSER:-ograc}
export LOGNAME=\${OGUSER:-ograc}
export DSS_HOME=\${home}/dss
export CMS_HOME=\${home}/cms
export OGDB_HOME=\${home}/ograc/server
export OGDB_DATA=\${data}
export PATH=\${home}/dss/bin:\${home}/cms/service/bin:\${home}/ograc/server/bin:\${PATH}
export LD_LIBRARY_PATH=\${home}/dss/lib:\${home}/cms/service/lib:\${home}/cms/service/add-ons:\${home}/ograc/server/lib:\${home}/ograc/server/add-ons:\${LD_LIBRARY_PATH:-}
exec "\${home}/ograc/server/bin/ogsql" / as sysdba -D "\${data}" "\$@"
EOF
        chmod 755 "/usr/local/bin/${name}"
    }

    _write_login_wrapper login1 0
    _write_login_wrapper login2 1
    # 裸 ogsql → 默认节点1(node0)
    ln -sfn login1 /usr/local/bin/ogsql

    # dsscmd：容器内 node0/node1 共享同一 dssserver，统一指向 ${OGRAC_HOME}/dss。
    # 包装会清掉 install 写入 ~/.bashrc 的 dss/bin PATH，确保 /usr/local/bin 的
    # dsscmd 能命中；内部流程都显式带 -D 或全路径调用，不受影响。
    cat > /usr/local/bin/dsscmd <<EOF
#!/bin/bash
# dsscmd: 自动设置 DSS_HOME 后调用真实 dsscmd
[ -r /etc/ograc_sim.env ] || { echo "[ERROR] 缺少 /etc/ograc_sim.env，请在容器内执行 ograc_sim.sh install/start" >&2; exit 1; }
# shellcheck disable=SC1091
. /etc/ograc_sim.env
DSS_HOME="\${OGRAC_HOME}/dss"
[ -x "\${DSS_HOME}/bin/dsscmd" ] || { echo "[ERROR] 未安装 DSS: \${DSS_HOME}/bin/dsscmd" >&2; exit 1; }
export DSS_HOME
export LD_LIBRARY_PATH="\${DSS_HOME}/lib:\${LD_LIBRARY_PATH:-}"
export PATH="\${DSS_HOME}/bin:\${PATH}"
exec "\${DSS_HOME}/bin/dsscmd" "\$@"
EOF
    chmod 755 /usr/local/bin/dsscmd

    # cms：容器内默认指向 node0 的 CMS（与 login1/ogsql/dsscmd 一致），
    # 可用 -server 指定节点，如 cms stat -server 0 / cms node -list
    cat > /usr/local/bin/cms <<EOF
#!/bin/bash
# cms: 自动设置 CMS_HOME/LD_LIBRARY_PATH 后调用真实 cms 客户端
[ -r /etc/ograc_sim.env ] || { echo "[ERROR] 缺少 /etc/ograc_sim.env，请在容器内执行 ograc_sim.sh install/start" >&2; exit 1; }
# shellcheck disable=SC1091
. /etc/ograc_sim.env
CMS_HOME="\${OGRAC_HOME}/cms"
[ -x "\${CMS_HOME}/service/bin/cms" ] || { echo "[ERROR] 未安装 CMS: \${CMS_HOME}/service/bin/cms" >&2; exit 1; }
export CMS_HOME
export HOME=/home/\${OGUSER:-ograc}
export USER=\${OGUSER:-ograc}
export LOGNAME=\${OGUSER:-ograc}
export DSS_HOME="\${OGRAC_HOME}/dss"
export OGDB_HOME="\${OGRAC_HOME}/ograc/server"
export PATH="\${CMS_HOME}/service/bin:\${DSS_HOME}/bin:\${OGDB_HOME}/bin:\${PATH}"
export LD_LIBRARY_PATH="\${CMS_HOME}/service/lib:\${CMS_HOME}/service/add-ons:\${DSS_HOME}/lib:\${OGDB_HOME}/lib:\${OGDB_HOME}/add-ons:\${LD_LIBRARY_PATH:-}"
exec "\${CMS_HOME}/service/bin/cms" "\$@"
EOF
    chmod 755 /usr/local/bin/cms

    # bashrc：清掉 install 写入的 PATH/LD_LIBRARY_PATH（避免遮蔽 /usr/local/bin/dsscmd），
    # 仅追加提示；勿在此 export DSS_HOME
    local brc="/home/${OGUSER}/.bashrc"
    [ -f "${brc}" ] || cp /etc/skel/.bashrc "${brc}" 2>/dev/null || touch "${brc}"
    sed -i -E '/export (PATH|LD_LIBRARY_PATH)=.*(ogracsim|install\/ograc)/d' "${brc}" 2>/dev/null || true
    sed -i '/^# >>> ograc-sim-helpers >>>$/,/^# <<< ograc-sim-helpers <<<$/d' "${brc}" 2>/dev/null || true
    cat >> "${brc}" <<'EOF'

# >>> ograc-sim-helpers >>>
# login1/login2/ogsql、dsscmd、cms 在 /usr/local/bin（读 /etc/ograc_sim.env）；勿在此 export DSS_HOME
# <<< ograc-sim-helpers <<<
EOF
    # 清理旧的共享 ~/bin 包装，避免指错实例
    rm -f "/home/${OGUSER}/bin/login1" "/home/${OGUSER}/bin/login2" "/home/${OGUSER}/bin/ogsql" 2>/dev/null || true
    chown "${OGUSER}:${OGGROUP}" "${brc}" 2>/dev/null || true
}

# 确保 ograc 用户/组存在（容器重建后需重新创建）
ensure_ograc_user() {
    ensure_deploy_user
    groupadd -g 9017 ogracgroup 2>/dev/null || true
    groupadd -g "${OGUSER_GID}" ${OGGROUP} 2>/dev/null || true
    if ! id -u ${OGUSER} >/dev/null 2>&1; then
        useradd -u "${OGUSER_UID}" -g ${OGGROUP} -G ogracgroup,disk -s /bin/bash -d /home/${OGUSER} ${OGUSER} 2>/dev/null || true
    else
        usermod -s /bin/bash ${OGUSER} 2>/dev/null || true
    fi
    usermod -aG disk ${OGUSER} 2>/dev/null || true
    mkdir -p /home/${OGUSER}
    [ -f /home/${OGUSER}/.bashrc ] || cp /etc/skel/.bashrc /home/${OGUSER}/ 2>/dev/null || true
    # 双节点共用同一用户：清除 install 写入的冲突 PATH/HOME 及 dss/bin PATH，
    # 改由启动时显式 export / /usr/local/bin/dsscmd 包装
    # CMS iofence 会 source ~/.bashrc 再展开 ${DSS_HOME}，bashrc 脏了会踢错节点
    sed -i -E '/DSS_HOME|CMS_HOME|GCC_HOME|OGDB_HOME|OGDB_DATA|ograc1|_ograc\/ograc|export (PATH|LD_LIBRARY_PATH)=.*(ogracsim|install\/ograc)/d' \
        /home/${OGUSER}/.bashrc 2>/dev/null || true
    [ -f /home/${DEPLOY_USER}/.bashrc ] && \
        sed -i -E '/DSS_HOME|CMS_HOME|GCC_HOME|OGDB_HOME|OGDB_DATA|ograc1|_ograc\/ograc|export (PATH|LD_LIBRARY_PATH)=.*(ogracsim|install\/ograc)/d' \
            /home/${DEPLOY_USER}/.bashrc 2>/dev/null || true
    # SYS 密码文件（ograc 用户可读）
    if [ ! -f "${SYS_PW_FILE}" ]; then
        echo -n "${SYS_PW}" > "${SYS_PW_FILE}"
    fi
    chown ${OGUSER}:${OGGROUP} "${SYS_PW_FILE}" 2>/dev/null || true
    chmod 600 "${SYS_PW_FILE}" 2>/dev/null || true
    chown -R ${OGUSER}:${OGGROUP} /home/${OGUSER} 2>/dev/null || true
    # 顶层目录常为 deploy 用户 750，容器重建后 ograc 无法穿越 → Permission denied
    chmod 755 "${OGRAC_SIM_BASE}" "${OGRAC_SIM_BASE}/install" ${OGRAC_HOME} ${OGRAC_HOME}1 2>/dev/null || true
    chmod 755 ${OGRAC_HOME}/log ${OGRAC_HOME}1/log 2>/dev/null || true
    # 安装目录归属
    chown -R ${OGUSER}:${OGGROUP} ${OGRAC_HOME}/ograc ${OGRAC_HOME}/cms ${OGRAC_HOME}/dss 2>/dev/null || true
    chown -R ${OGUSER}:${OGGROUP} ${OGRAC_HOME}1/ograc ${OGRAC_HOME}1/cms ${OGRAC_HOME}1/dss 2>/dev/null || true
    chown -R ${OGUSER}:${OGGROUP} ${OGRAC_HOME}/log ${OGRAC_HOME}1/log 2>/dev/null || true
    chown -R ${OGUSER}:${OGGROUP} ${DATA_ROOT} ${DATA_ROOT}1 2>/dev/null || true
    # cms_daemon.py 需可执行（CMS iofence 失败时会调用）
    chmod +x ${OGRAC_HOME}/action/cms/cms_daemon.py ${OGRAC_HOME}1/action/cms/cms_daemon.py 2>/dev/null || true
    setup_sql_helpers
}

# 构造某节点启动所需的环境变量（避免依赖混乱的 .bashrc）
_node_env() {
    local node_id="$1"
    local home="$(_node_home ${node_id})"
    local data="$(_node_data ${node_id})/local/ograc/tmp/data"
    node_lun_devices "${node_id}"
    cat <<EOF
export HOME=/home/${OGUSER}
export USER=${OGUSER}
export LOGNAME=${OGUSER}
export DSS_HOME=${home}/dss
export CMS_HOME=${home}/cms
export GCC_HOME=${NODE_LUN_DEVS[3]}
export OGDB_HOME=${home}/ograc/server
export OGDB_DATA=${data}
export PATH=${home}/dss/bin:${home}/cms/service/bin:${home}/ograc/server/bin:\$PATH
export LD_LIBRARY_PATH=${home}/ograc/server/lib:${home}/ograc/server/add-ons:${home}/cms/service/lib:${home}/cms/service/add-ons:${home}/dss/lib:${home}/dss/add-ons:\${LD_LIBRARY_PATH:-}
EOF
}

# 以部署用户（${SIM_USER}_ograc）执行编译等
as_deploy() {
    ensure_deploy_user
    runuser -u "${DEPLOY_USER}" -- bash -lc "$*" 2>&1
}

# 双 target 拓扑（每 LUN 两个 I_T nexus）下，install 的 node1 reghl 存在一个
# 竞态窗口：node1 刚注册 key 后立即做 DL 写锁，LIO 对"刚完成注册的 nexus"
# 的写校验偶发 RESERVATION CONFLICT（表现为 pwrite EIO，install 在某个
# LUN 上随机失败）。预先注册两节点的 PR key（node0=0x1、node1=0x2），让
# install 的 reghl 走 EEXIST-ok 路径，DL 写锁直接放行，规避该竞态。
# 该预注册同时与真实阵列语义一致：安装阶段两个 initiator 已有注册，后续
# CMS 建组/建库时两节点的 DSS 各自 reghl 都是幂等操作。
ensure_pr_keys_registered() {
    [ "${#LUN_DEVICES[@]}" -ge 8 ] || return 0
    local i dev
    log "  预注册双节点 PR key（node0=0x1 / node1=0x2）..."
    for i in 0 1 2; do
        dev="${LUN_DEVICES[${i}]}"
        [ -b "${dev}" ] && sg_persist -d "${dev}" --out --register --param-sark=0x1 >/dev/null 2>&1 || true
    done
    for i in 4 5 6; do
        dev="${LUN_DEVICES[${i}]}"
        [ -b "${dev}" ] && sg_persist -d "${dev}" --out --register --param-sark=0x2 >/dev/null 2>&1 || true
    done
    log "  双节点 PR key 预注册完成"
}

# 清除本实例全部 LUN 上的 SCSI PR 状态（reservation + node0/node1 的 key）。
# clean 只清零 LUN 数据不会动 PR 元数据（LIO 挂在 se_device 内存里），残留的
# 注册会让重装时 node1 的 dss reghl 走"EEXIST-ok"路径并触发 DL 写锁 EIO
# （实测 clean→install 偶发 node1 reghl 失败，见 install 日志 [2010]）。这里
# 显式 release + 注销，把 LUN 恢复到未注册状态，与全新 create 后一致。
clear_pr_keys() {
    [ "${#LUN_DEVICES[@]}" -ge 8 ] || return 0
    local i dev
    log "  清除 LUN SCSI PR 注册（node0=0x1 / node1=0x2）..."
    # node0 路径：释放保留 + 注销 key 0x1（release 需先于注销 holder 的 key）
    for i in 0 1 2 3; do
        dev="${LUN_DEVICES[${i}]}"
        [ -b "${dev}" ] || continue
        sg_persist -d "${dev}" --out --release --param-rk=0x1 >/dev/null 2>&1 || true
        sg_persist -d "${dev}" --out --register --param-rk=0x1 --param-sark=0 >/dev/null 2>&1 || true
    done
    # node1 路径：注销 key 0x2
    for i in 4 5 6 7; do
        dev="${LUN_DEVICES[${i}]}"
        [ -b "${dev}" ] || continue
        sg_persist -d "${dev}" --out --register --param-rk=0x2 --param-sark=0 >/dev/null 2>&1 || true
    done
    log "  LUN PR 状态已清除"
}

# 检查 ogracd 进程是否在运行
check_ogracd_running() {
    ps -u "${OGUSER}" -o args= 2>/dev/null | grep -qE "ogracd.*open.*-D ${OGDB_DATA}" || \
    pgrep -u "${OGUSER}" -f "ogracd" >/dev/null 2>&1
}

# 检查进程是否在运行（通用）
check_proc_running() {
    local proc_name="$1"
    pgrep -u "${OGUSER}" -f "${proc_name}" >/dev/null 2>&1
}

# 检查容器环境
# $1=require_connector：1（默认）要求已解压 package；init/make 传 0
check_container() {
    local require_connector="${1:-1}"
    if [ ! -d "${SRC_DIR}" ]; then
        err "源码目录 ${SRC_DIR} 不存在，请在宿主机用 ograc_sim.sh create 启动容器"
        exit 1
    fi
    if [ "${require_connector}" = "1" ]; then
        if [ ! -f "${ACTION_DIR}/appctl.sh" ]; then
            err "connector action 目录不存在: ${ACTION_DIR}"
            err "请先: ./ograc_sim.sh install（会从 package/*.tgz 解压）"
            exit 1
        fi
    fi
    # 每次入口刷新 LUN 设备（create 后设备名可能变化）
    if ! discover_lun_devices; then
        exit 1
    fi
    log "LUN 设备: ${LUN_DEVICES[*]}"
    # 刷新 login1/login2/ogsql、dsscmd（install 可能改写 bashrc）
    setup_sql_helpers 2>/dev/null || true
}

# 生成 config_params_lun.json（双节点配置）
# node0 和 node1 使用独立 ograc_home 和 data_root，避免共享目录冲突
gen_config() {
    local node_id="$1"
    local cms_port dss_port ograc_port ograc_home data_root shm_key
    local cms_ip

    if [ "${node_id}" != "0" ] && ! cluster_has_node1; then
        err "当前实例只部署 node0，不能生成 node${node_id} 配置"
        return 1
    fi

    # DSS 配置仍要求集群格式（逻辑 N 节点）；备集群仅 node0 运行，node1 地址用于占位
    cms_ip="127.0.0.1;127.0.0.1"

    if [ "${node_id}" = "0" ]; then
        cms_port=${NODE0_CMS_PORT}
        dss_port=${NODE0_DSS_PORT}
        ograc_port=${NODE0_OGRAC_PORT}
        ograc_home="${OGRAC_HOME}"
        data_root="${DATA_ROOT}"
        shm_key=${SHM_KEY}
    else
        cms_port=${NODE1_CMS_PORT}
        dss_port=${NODE1_DSS_PORT}
        ograc_port=${NODE1_OGRAC_PORT}
        ograc_home="${OGRAC_HOME}1"
        data_root="${DATA_ROOT}1"
        shm_key=${SHM_KEY1}
    fi

    # 每节点绑定自己的路径：node0 用 LUN_DEVICES[0..3]，node1 用 LUN_DEVICES[4..7]。
    # 两个节点分别通过各自的 I_T nexus 访问同一 backstore，才能各自注册 PR key。
    node_lun_devices "${node_id}"

    # 4 个 VG 分别用 4 个 LUN；SGA 用固定值（关闭 auto_tune）
    cat <<EOF
{
    "deploy_mode": "dss",
    "node_id": "${node_id}",
    "cms_ip": "${cms_ip}",
    "db_type": "1",
    "mes_ssl_switch": false,
    "MAX_ARCH_FILES_SIZE": "300G",
    "redo_num": "$(( REDO_NUM / 2 ))",
    "redo_size": "300M",
    "auto_tune": "0",
    "kernel_parameters": {
        "DATA_BUFFER_SIZE": "8G",
        "TEMP_BUFFER_SIZE": "4G",
        "SHARED_POOL_SIZE": "4G",
        "_INDEX_BUFFER_SIZE": "2G",
        "VARIANT_MEMORY_AREA_SIZE": "2G",
        "LARGE_POOL_SIZE": "1G",
        "CR_POOL_SIZE": "256M",
        "CR_POOL_COUNT": "8",
        "BUF_POOL_NUM": "1",
        "TEMP_POOL_NUM": "4",
        "SESSIONS": "8192",
        "OPTIMIZED_WORKER_THREADS": "512",
        "MAX_WORKER_THREADS": "1024"
    },
    "dss_vg_list": {
        "vg1": "${NODE_LUN_DEVS[0]}",
        "vg2": "${NODE_LUN_DEVS[1]}",
        "vg3": "${NODE_LUN_DEVS[2]}"
    },
    "gcc_home": "${NODE_LUN_DEVS[3]}",
    "_SHM_KEY": ${shm_key},
    "cms_port": "${cms_port}",
    "dss_port": "${dss_port}",
    "ograc_port": "${ograc_port}",
    "interconnect_port": "${NODE0_INTERCONNECT_PORT},${NODE1_INTERCONNECT_PORT}",
    "module_config": {
        "ograc_home": "${ograc_home}",
        "data_root": "${data_root}",
        "user": "ograc"
    }
}
EOF
}

# 校正双节点单容器端口（install 生成的 cluster/dss 配置会把本节点 port 写到两边）

# 设置 cms.ini 键值（已存在则替换，否则追加）；供模拟环境覆盖磁盘只读保护阈值等参数
set_cms_ini_key() {
    local f="$1" k="$2" v="$3"
    [ -f "${f}" ] || return 0
    if grep -q "^${k} *=" "${f}" 2>/dev/null; then
        sed -i "s|^${k} *=.*|${k} = ${v}|" "${f}"
    else
        echo "${k} = ${v}" >> "${f}"
    fi
}

fix_dual_node_config() {
    log "  校正端口配置（role=${SIM_ROLE}）..."
    local home0="${OGRAC_HOME}"
    local home1="${OGRAC_HOME}1"
    local dss_list="0:127.0.0.1:${NODE0_DSS_PORT}"
    local node_homes=("${home0}")
    if cluster_has_node1; then
        dss_list="${dss_list},1:127.0.0.1:${NODE1_DSS_PORT}"
        node_homes+=("${home1}")
    fi

    # CMS cluster.ini：两端必须一致
    for home in "${node_homes[@]}"; do
        local ci="${home}/cms/cfg/cluster.ini"
        [ -f "${ci}" ] || continue
        sed -i \
            -e "s/^CMS_PORT\[0\].*/CMS_PORT[0] = ${NODE0_CMS_PORT}/" \
            "${ci}"
        if cluster_has_node1; then
            sed -i -e "s/^CMS_PORT\[1\].*/CMS_PORT[1] = ${NODE1_CMS_PORT}/" "${ci}"
        fi
    done

    # CMS cms.ini 本节点监听端口
    [ -f "${home0}/cms/cfg/cms.ini" ] && \
        sed -i "s/^_PORT.*/_PORT = ${NODE0_CMS_PORT}/" "${home0}/cms/cfg/cms.ini"
    if cluster_has_node1; then
        [ -f "${home1}/cms/cfg/cms.ini" ] && \
            sed -i "s/^_PORT.*/_PORT = ${NODE1_CMS_PORT}/" "${home1}/cms/cfg/cms.ini"
    fi

    # 模拟环境宿主盘偏紧：磁盘只读保护阈值默认放宽到 95%（CMS_DISK_THRESHOLD 可覆盖）
    local cms_thr="${CMS_DISK_THRESHOLD:-95}"
    for home in "${node_homes[@]}"; do
        set_cms_ini_key "${home}/cms/cfg/cms.ini" "_DISK_USAGE_THRESHOLD" "${cms_thr}"
        set_cms_ini_key "${home}/cms/cfg/cms.ini" "_CMS_SKIP_VOTE_RECONNECT" "${CMS_SKIP_VOTE_RECONNECT:-TRUE}"
    done

    # DSS：两端 NODES_LIST 一致；SHM_KEY 必须不同（同机同 namespace）
    local dss_homes=("${home0}:${NODE0_DSS_PORT}:${SHM_KEY}")
    cluster_has_node1 && dss_homes+=("${home1}:${NODE1_DSS_PORT}:${SHM_KEY1}")
    for home_port_key in "${dss_homes[@]}"; do
        local home="${home_port_key%%:*}"
        local rest="${home_port_key#*:}"
        local port="${rest%%:*}"
        local key="${rest#*:}"
        local di="${home}/dss/cfg/dss_inst.ini"
        [ -f "${di}" ] || continue
        sed -i \
            -e "s|^DSS_NODES_LIST=.*|DSS_NODES_LIST=${dss_list}|" \
            -e "s|^_SHM_KEY=.*|_SHM_KEY=${key}|" \
            "${di}"
    done

    # ograc data/cluster.ini 与 ograc_config.json
    local data_homes=("${home0}:${DATA_ROOT}")
    cluster_has_node1 && data_homes+=("${home1}:${DATA_ROOT}1")
    for home_data in "${data_homes[@]}"; do
        local home="${home_data%%:*}"
        local data="${home_data#*:}/local/ograc/tmp/data"
        local ci="${data}/cfg/cluster.ini"
        [ -f "${ci}" ] && sed -i \
            -e "s/^CMS_PORT\[0\].*/CMS_PORT[0] = ${NODE0_CMS_PORT}/" \
            -e "s/^LSNR_PORT\[0\].*/LSNR_PORT[0] = ${NODE0_OGRAC_PORT}/" \
            "${ci}"
        if cluster_has_node1; then
            [ -f "${ci}" ] && sed -i \
                -e "s/^CMS_PORT\[1\].*/CMS_PORT[1] = ${NODE1_CMS_PORT}/" \
                -e "s/^LSNR_PORT\[1\].*/LSNR_PORT[1] = ${NODE1_OGRAC_PORT}/" \
                "${ci}"
        fi
        local oj="${home}/ograc/cfg/ograc_config.json"
        if [ -f "${oj}" ]; then
            if ! cluster_has_node1; then
                python3 -c "
import json
p='${oj}'
d=json.load(open(p))
d['CMS_PORT[0]']='${NODE0_CMS_PORT}'
d['LSNR_PORT[0]']='${NODE0_OGRAC_PORT}'
json.dump(d, open(p,'w'))
" 2>/dev/null || true
            else
                python3 -c "
import json
p='${oj}'
d=json.load(open(p))
d['CMS_PORT[0]']='${NODE0_CMS_PORT}'
d['CMS_PORT[1]']='${NODE1_CMS_PORT}'
d['LSNR_PORT[0]']='${NODE0_OGRAC_PORT}'
d['LSNR_PORT[1]']='${NODE1_OGRAC_PORT}'
json.dump(d, open(p,'w'))
" 2>/dev/null || true
            fi
        fi
    done
    [ -f "${DATA_ROOT}/local/ograc/tmp/data/cfg/ogracd.ini" ] && \
        sed -i "s/^INSTANCE_ID.*/INSTANCE_ID = 0/" "${DATA_ROOT}/local/ograc/tmp/data/cfg/ogracd.ini"
    if cluster_has_node1; then
        [ -f "${DATA_ROOT}1/local/ograc/tmp/data/cfg/ogracd.ini" ] && \
            sed -i "s/^INSTANCE_ID.*/INSTANCE_ID = 1/" "${DATA_ROOT}1/local/ograc/tmp/data/cfg/ogracd.ini"
    fi
    # 单容器双节点：对外监听 0.0.0.0，端口用 NODE0/NODE1 区分
    local ini_list=("${DATA_ROOT}/local/ograc/tmp/data/cfg/ogracd.ini")
    cluster_has_node1 && ini_list+=("${DATA_ROOT}1/local/ograc/tmp/data/cfg/ogracd.ini")
    for ini in "${ini_list[@]}"; do
        [ -f "${ini}" ] || continue
        set_cms_ini_key "${ini}" "ENABLE_DUAL_CLUSTER" "TRUE"
        sed -i "s|^LSNR_ADDR.*|LSNR_ADDR = ${LSNR_ADDR}|" "${ini}"
    done
    # dtc_task_proc / rcy_proc 线程数：connector 默认写 256/64，压到模拟环境配置
    # （DTC_TASK_NUM / RCY_PROC_NUM 可覆盖；LOG_REPLAY_PROCESSES 内核支持 [1,512]）
    for ini in "${ini_list[@]}"; do
        [ -f "${ini}" ] || continue
        # At 16 tasks each dedicated group needs a nonzero share. Keep this
        # simulation setting out of the common MES task allocation code.
        for ratio in DTC_CKPT_NOTIFY_TASK_RATIO DTC_CLEAN_EDP_TASK_RATIO DTC_TXN_INFO_TASK_RATIO; do
            set_cms_ini_key "${ini}" "${ratio}" "0.125"
        done
        if grep -q '^OGRAC_TASK_NUM' "${ini}"; then
            sed -i "s|^OGRAC_TASK_NUM.*|OGRAC_TASK_NUM = ${DTC_TASK_NUM}|" "${ini}"
        else
            printf 'OGRAC_TASK_NUM = %s\n' "${DTC_TASK_NUM}" >> "${ini}"
        fi
        if grep -q '^LOG_REPLAY_PROCESSES' "${ini}"; then
            sed -i "s|^LOG_REPLAY_PROCESSES.*|LOG_REPLAY_PROCESSES = ${RCY_PROC_NUM}|" "${ini}"
        else
            printf 'LOG_REPLAY_PROCESSES = %s\n' "${RCY_PROC_NUM}" >> "${ini}"
        fi
    done
    [ -f "${DATA_ROOT}/local/ograc/tmp/data/cfg/ogracd.ini" ] && \
        sed -i "s|^LSNR_PORT.*|LSNR_PORT = ${NODE0_OGRAC_PORT}|" "${DATA_ROOT}/local/ograc/tmp/data/cfg/ogracd.ini"
    if cluster_has_node1; then
        [ -f "${DATA_ROOT}1/local/ograc/tmp/data/cfg/ogracd.ini" ] && \
            sed -i "s|^LSNR_PORT.*|LSNR_PORT = ${NODE1_OGRAC_PORT}|" "${DATA_ROOT}1/local/ograc/tmp/data/cfg/ogracd.ini"
    fi

    # 主集群 REPL 监听：备集群 BUILD / 日志推送的目标地址（master-only 拓扑，node0 为初始 master）
    if [ "${SIM_ROLE}" = "primary" ]; then
        local ini0="${DATA_ROOT}/local/ograc/tmp/data/cfg/ogracd.ini"
        if [ -f "${ini0}" ] && ! grep -q '^REPL_PORT' "${ini0}"; then
            printf 'REPL_ADDR = 0.0.0.0\nREPL_PORT = %s\nREPL_TRUST_HOST = 127.0.0.1\n' "${NODE0_REPL_PORT}" >> "${ini0}"
            log "  主集群 node0 已配置 REPL 监听（REPL_PORT=${NODE0_REPL_PORT}）"
        fi
    fi

    log "  CMS_PORT=${NODE0_CMS_PORT}/${NODE1_CMS_PORT} DSS=${dss_list} SHM=${SHM_KEY}/${SHM_KEY1}"
}

# 兼容旧调用点：SGA 已由 config kernel_parameters 固定，不再自适应压低
patch_sim_memory() {
    return 0
}

# 兼容旧调用点
patch_ograc_ctl_sim_memory() {
    return 0
}

# Docker only: skip CMS's ps/proc-based DSS check. An empty transient sample
# otherwise marks healthy DSS OFFLINE and triggers DSS_LOST. This also means
# genuine DSS exits are not reported through this check in the simulator.
disable_sim_dss_process_check() {
    local control_script="$1" patched_script
    patched_script=$(mktemp "${control_script}.sim-check.XXXXXX") || return 1
    if ! awk '
        /^function check_dss\(\)[[:space:]]*$/ {
            found = 1
            replacing = 1
            print "function check_dss()"
            print "{"
            print "    # SIM_DSS_CHECK_DISABLED: Docker skips ps/proc liveness sampling."
            print "    return 0"
            print "}"
            next
        }
        replacing { if ($0 ~ /^}[[:space:]]*$/) replacing = 0; next }
        { print }
        END { if (!found || replacing) exit 1 }
    ' "${control_script}" > "${patched_script}"; then
        rm -f -- "${patched_script}"
        err "无法定位 Docker DSS 检测函数: ${control_script}"
        return 1
    fi
    if ! chmod --reference="${control_script}" "${patched_script}" || \
       ! chown --reference="${control_script}" "${patched_script}" || \
       ! mv -f -- "${patched_script}" "${control_script}"; then
        rm -f -- "${patched_script}"
        return 1
    fi
}

# 还原 dss_contrl.sh 的真实 SCSI PR 语义（reghl 严格失败、kick 真 PREEMPT）。
# 以部署包内 pristine 副本（OGRAC_HOME/action 或 connector action）为准整体覆盖，
# 避免用正则逐个还原时残留旧 patch；再补 .bashrc 守卫修复（与 PR 无关，防 HOME=/root）。
restore_dss_iofence() {
    local f src=""
    for src in "${OGRAC_HOME}/action/dss/dss_contrl.sh" "${ACTION_DIR}/dss/dss_contrl.sh"; do
        [ -f "${src}" ] && break
        src=""
    done
    for f in "${OGRAC_HOME}/dss/dss_contrl.sh" "${OGRAC_HOME}1/dss/dss_contrl.sh"; do
        [ -f "${f}" ] || continue
        if [ -n "${src}" ]; then
            cp -f "${src}" "${f}" 2>/dev/null || true
            # CMS 以 ograc 用户执行该脚本，必须保持 ograc 属主 + 700
            chown "${OGUSER}:${OGGROUP}" "${f}" 2>/dev/null || true
            chmod 700 "${f}" 2>/dev/null || true
        fi
        # Always fix 'source ~/.bashrc' failing when HOME=/root
        sed -i 's|^source ~/.bashrc|[ -r "${HOME}/.bashrc" ] \&\& source "${HOME}/.bashrc" || true  # SIM_BASHRC|' "${f}" 2>/dev/null || true
        disable_sim_dss_process_check "${f}" || return 1
    done
}

# Post-install fix: GCC re-initialization + dss_contrl iofence 模式选择。
# 双 target 拓扑（每 LUN 2 个 I_T nexus，LUN_DEVICES=8）下还原真实 SCSI PR：
# node0/node1 各自注册 key，kick(PREEMPT) 能真正摘除对方注册并转移 reservation；
# 旧 4 设备单 nexus 拓扑两个节点无法区分 key，保留历史 no-op 兼容。
# Idempotent; safe to call repeatedly.
patch_dss_iofence() {
    if [ "${#LUN_DEVICES[@]}" -ge 8 ]; then
        restore_dss_iofence
        return 0
    fi

    # ---- legacy（单 target/单 nexus）兼容路径：keep kick as no-op ----
    for f in "${OGRAC_HOME}/dss/dss_contrl.sh" "${OGRAC_HOME}1/dss/dss_contrl.sh"; do
        [ -f "${f}" ] || continue
        # Always fix 'source ~/.bashrc' failing when HOME=/root
        sed -i 's|^source ~/.bashrc|[ -r "${HOME}/.bashrc" ] \&\& source "${HOME}/.bashrc" || true  # SIM_BASHRC|' "${f}" 2>/dev/null || true
        python3 -c "
import re
from pathlib import Path
p=Path('${f}')
t=p.read_text()
# reghl: degrade 'strict failure means RES_EAGAIN' to best-effort (without
# CAP the register command EPERMs, but _start_dss manages PR explicitly
# through its own unreghl/reghl).
t=re.sub(
    r'dsscmd reghl -D \\\${DSS_HOME} >> /dev/null 2>&1\n    if \[\[ \\\$\\? != 0 \]\]\n    then\n        echo \"RES_EAGAIN\"\n        return 3\n    fi\n    return 0',
    '# SIM_IOF_BEST_EFFORT\n    dsscmd reghl -D \${DSS_HOME} >> /dev/null 2>&1 || true\n    return 0', t)
# kick must be a no-op.  When CMS detects stale resources from the previous
# session (leftover ONLINE after kill -9) it calls dss_contrl.sh -kick to
# unregister node0's SCSI PR; the healthy DSS that _start_dss just started
# depends on that registration, so the kick kills it (silent exit, unstable
# deployment).  In this single-container/single-node simulator the DSS itself
# clears leftover PRs with unreghl/reghl at startup, so no fence release is
# needed and returning success is enough.  Idempotent: both the old strict
# kick and a best-effort kick are replaced wholesale with a no-op.
t=re.sub(
    r'function kick\(\)\n\{.*?\n\}',
    'function kick()\n{\n    # SIM_IOF_BEST_EFFORT: kick is a no-op in the simulator\n    echo \"RES_SUCCESS\"\n    exit 0\n}', t, flags=re.S)
p.write_text(t)
print('patched ${f}')
" 2>/dev/null || true
        disable_sim_dss_process_check "${f}" || return 1
    done
}

# 确保 GCC 中有双节点注册（不 reset；缺失才补）
ensure_gcc_nodes() {
    local cms_bin="${OGRAC_HOME}/cms/service/bin/cms"
    [ -f "${cms_bin}" ] || return 0
    chmod 666 "${LUN_DEVICES[3]}" 2>/dev/null || true
    local env0="$(_node_env 0)"
    local nodes add_out need_reset=0
    nodes=$(as_ograc "${env0}; ${cms_bin} node -list 2>/dev/null" || true)
    if ! echo "${nodes}" | grep -qE '^[[:space:]]*0[[:space:]]'; then
        log "  GCC 缺少 node0，补注册..."
        add_out=$(as_ograc "${env0}; ${cms_bin} node -add 0 node0 127.0.0.1 ${NODE0_CMS_PORT}" 2>&1 || true)
        echo "${add_out}" | sed 's/^/    /'
        echo "${add_out}" | grep -qiE 'disk_lock|lock gcc|add node failed' && need_reset=1
    fi
    if cluster_has_node1 && ! echo "${nodes}" | grep -qE '^[[:space:]]*1[[:space:]]'; then
        log "  GCC 缺少 node1，补注册..."
        add_out=$(as_ograc "${env0}; ${cms_bin} node -add 1 node1 127.0.0.1 ${NODE1_CMS_PORT}" 2>&1 || true)
        echo "${add_out}" | sed 's/^/    /'
        echo "${add_out}" | grep -qiE 'disk_lock|lock gcc|add node failed' && need_reset=1
    fi
    if [ "${need_reset}" = "1" ]; then
        log "  GCC disk_lock / 补注册失败，清盘并重置 GCC..."
        reset_gcc_disk
        return 0
    fi
    as_ograc "${env0}; ${cms_bin} res -add db -type db -attr \"script=${OGRAC_HOME}/cms/service/bin/cluster.sh\"" >/dev/null 2>&1 || true
    as_ograc "${env0}; ${cms_bin} res -add dss -type dss -attr \"script=${OGRAC_HOME}/dss/dss_contrl.sh\"" >/dev/null 2>&1 || true
}

# stop 后再 start：GCC LUN 可能残留锁，需 wipe + gcc -reset（仅 reopen 路径调用）
reset_gcc_disk() {
    local cms_bin="${OGRAC_HOME}/cms/service/bin/cms"
    local gcc_dev="${LUN_DEVICES[3]:-}"
    [ -n "${gcc_dev}" ] && [ -b "${gcc_dev}" ] || return 1
    chmod 666 "${gcc_dev}" 2>/dev/null || true
    as_root "dd if=/dev/zero of=${gcc_dev} bs=1M count=200 status=none; sync" 2>/dev/null || true
    local env0="$(_node_env 0)"
    as_ograc "${env0}; ${cms_bin} gcc -reset -f" 2>&1 | sed 's/^/    /' || true
    as_ograc "${env0}; ${cms_bin} node -add 0 node0 127.0.0.1 ${NODE0_CMS_PORT}" 2>&1 | sed 's/^/    /' || true
    if cluster_has_node1; then
        as_ograc "${env0}; ${cms_bin} node -add 1 node1 127.0.0.1 ${NODE1_CMS_PORT}" 2>&1 | sed 's/^/    /' || true
    fi
    as_ograc "${env0}; ${cms_bin} res -add db -type db -attr \"script=${OGRAC_HOME}/cms/service/bin/cluster.sh\"" >/dev/null 2>&1 || true
    as_ograc "${env0}; ${cms_bin} res -add dss -type dss -attr \"script=${OGRAC_HOME}/dss/dss_contrl.sh\"" >/dev/null 2>&1 || true
    as_ograc "${env0}; ${cms_bin} node -list" 2>&1 | sed 's/^/    /' || true
}

post_install_fixup() {
    log "  安装后修复（GCC / iofence / 小 SGA）..."
    patch_dss_iofence
    patch_ograc_ctl_sim_memory

    # 仅 install 后做一次 gcc-reset（start 禁止 reset，否则会丢 node）
    local cms_bin="${OGRAC_HOME}/cms/service/bin/cms"
    [ -f "${cms_bin}" ] || return 0
    chmod 666 "${LUN_DEVICES[3]}" 2>/dev/null || true
    local env0="$(_node_env 0)"
    as_ograc "${env0}; ${cms_bin} gcc -reset -f" 2>&1 | sed 's/^/    /' || true
    as_ograc "${env0}; ${cms_bin} node -add 0 node0 127.0.0.1 ${NODE0_CMS_PORT}" 2>&1 | sed 's/^/    /' || true
    if cluster_has_node1; then
        as_ograc "${env0}; ${cms_bin} node -add 1 node1 127.0.0.1 ${NODE1_CMS_PORT}" 2>&1 | sed 's/^/    /' || true
    fi
    as_ograc "${env0}; ${cms_bin} res -add db -type db -attr \"script=${OGRAC_HOME}/cms/service/bin/cluster.sh\"" >/dev/null 2>&1 || true
    as_ograc "${env0}; ${cms_bin} res -add dss -type dss -attr \"script=${OGRAC_HOME}/dss/dss_contrl.sh\"" >/dev/null 2>&1 || true
    as_ograc "${env0}; ${cms_bin} node -list" 2>&1 | sed 's/^/    /' || true
    log "  GCC / iofence 修复完成"
}

# 写入 config_params_lun.json
write_config() {
    local node_id="$1"
    local config_path="${ACTION_DIR}/${CONFIG_FILE}"
    gen_config "${node_id}" > "${config_path}"
    as_root "chown ${DEPLOY_USER}:${DEPLOY_USER} ${config_path}"
    log "  配置已写入: ${config_path} (node_id=${node_id})"
}

# 复位 start_status.json
reset_start_status() {
    local node_id="$1"
    local status_dir="${OGRAC_HOME}/ograc/cfg"
    local status_file="${status_dir}/start_status.json"
    local db_status="${2:-default}"
    local json="{\"start_status\": \"default\", \"db_create_status\": \"${db_status}\", \"ever_started\": false}"

    as_root "mkdir -p ${status_dir}; echo '${json}' > ${status_file}; chown ${OGUSER}:${OGUSER} ${status_file}"
    log "  复位 start_status.json (node${node_id}, db_create_status=${db_status})"
}

# 清理共享内存
clean_shm() {
    log "  清理 System V 共享内存"
    as_root "ipcs -m | grep '${OGUSER}' | awk '{print \$2}' | xargs -r ipcrm -m 2>/dev/null" || true
    as_root "ipcs -s | grep '${OGUSER}' | awk '{print \$2}' | xargs -r ipcrm -s 2>/dev/null" || true
}

# Open this instance's LUN access: both the block device and its sg passthrough
# node need mode 666.  DSS SCSI PR (reghl/unreghl) goes through the sg
# interface and EPERMs without permissions; the sg number drifts with scan
# order (differs per instance/restart), so it must be resolved dynamically via
# sysfs -- hardcoding /dev/sgN (the old code assumed sg7-10 while the standby
# instance at slot 1 actually lands on sg10-13) made the standby DSS reghl
# fail with EPERM/EEXIST and the deployment unstable.
chmod_lun_devices() {
    local dev base sg
    for dev in "${LUN_DEVICES[@]}"; do
        [ -n "${dev}" ] || continue
        chmod 666 "${dev}" 2>/dev/null || true
        base="$(basename "${dev}")"
        sg="/dev/$(ls "/sys/block/${base}/device/scsi_generic/" 2>/dev/null | head -1)"
        [ -n "${sg}" ] && [ -e "${sg}" ] && chmod 666 "${sg}" 2>/dev/null || true
    done
    chmod 1777 /tmp 2>/dev/null || true
}

# ============================================================================
# init: 初始化编译环境
# ============================================================================
# 用法: ./ograc_sim.sh init
#
# 安装编译依赖（gcc/g++/cmake/make 等），准备三方库路径。
# 首次使用前必须执行一次。
# ============================================================================

do_init() {
    log "初始化编译环境..."
    ensure_deploy_user
    log "  部署/编译用户: ${DEPLOY_USER} (uid=${DEPLOY_UID})"

    # 安装编译工具
    log "  [1/4] 安装编译依赖（gcc/g++/make/cmake...）"
    as_root "yum install -y gcc gcc-c++ make cmake git automake autoconf libtool \
             openssl-devel bzip2-devel ncurses-devel python3-devel \
             libaio-devel zlib-devel lz4-devel numactl-devel unixODBC-devel \
             flex bison patch iputils 2>&1 | tail -8"

    # 安装 patchelf（openEuler 20.03 无 yum 包，从 GitHub 下载）
    if ! which patchelf >/dev/null 2>&1; then
        log "  安装 patchelf（GitHub release）"
        bash -c 'cd /tmp && curl -sSL https://github.com/NixOS/patchelf/releases/download/0.18.0/patchelf-0.18.0-aarch64.tar.gz -o patchelf.tar.gz && tar xzf patchelf.tar.gz && cp bin/patchelf /usr/local/bin/ && chmod +x /usr/local/bin/patchelf' 2>&1 || true
    fi

    # 验证编译工具
    log "  [2/4] 验证编译工具"
    local gcc_ver=$(gcc --version 2>/dev/null | head -1)
    local cmake_ver=$(cmake --version 2>/dev/null | head -1)
    log "    gcc: ${gcc_ver}"
    log "    cmake: ${cmake_ver}"

    # 检查三方库
    log "  [3/4] 检查三方库"
    if ! ensure_third_party_libs; then
        err "未找到三方库，请在当前源码目录准备好匹配当前系统的 openGauss-third_party_binarylibs_*"
        err "  当前源码目录: ${THIRD_PARTY_HOST}"
        return 1
    fi
    log "    三方库路径: ${THIRD_PARTY_PATH}"
    if [ -f "${GCC_BIN}" ]; then
        log "    三方库 gcc: ${GCC_BIN} ($(${GCC_BIN} --version 2>/dev/null | head -1))"
    fi

    # 修复权限（ograc_connector 仅在 install 解压 package 后才存在，此处可选）
    log "  [4/4] 修复目录权限"
    as_root "mkdir -p ${CONNECTOR_BASE}"
    as_root "chmod 755 ${CONNECTOR_BASE}"
    if [ -d "${CONNECTOR_BASE}/ograc_connector" ]; then
        as_root "chmod 755 ${CONNECTOR_BASE}/ograc_connector ${ACTION_DIR} ${ACTION_DIR}/ograc ${ACTION_DIR}/cms ${ACTION_DIR}/dss 2>/dev/null || true"
    else
        log "    尚无 ograc_connector（将在 install 时从 package/*.tgz 解压）"
    fi
    as_root "chmod 1777 /tmp"
    as_root "chmod 644 ${SYS_PW_FILE} 2>/dev/null || true"
    as_root "mkdir -p ${OGRAC_HOME}/log/deploy ${OGRAC_HOME}/log/ograc ${OGRAC_HOME}/log/cms ${OGRAC_HOME}/log/dss 2>/dev/null || true"
    as_root "chown -R ${OGUSER}:${OGUSER} ${OGRAC_HOME} 2>/dev/null || true"

    log "初始化完成"
    log "  下一步: ./ograc_sim.sh make debug  # Debug 全量编译"
    log "          ./ograc_sim.sh make release # Release 全量编译"
    log "          ./ograc_sim.sh install    # 部署双节点（解压 package + 安装）"
    log "          ./ograc_sim.sh start      # 启动"
}

# ============================================================================
# make: 编译 ogracd
# ============================================================================
# 用法:
#   ./ograc_sim.sh make                    # 使用上次类型；debug 增量，release 全量
#   ./ograc_sim.sh make debug              # 全量 Debug 编译并打包
#   ./ograc_sim.sh make release            # 全量 Release 编译并打包
#   ./ograc_sim.sh make debug rebuild      # 全量 Debug 编译并打包
#   ./ograc_sim.sh make rebuild release    # 全量 Release 编译并打包
# ============================================================================

package_candidates_for_type() {
    local build_type="$1"
    [ -d "${SRC_DIR}/package" ] || return 0
    if [ "${build_type}" = "debug" ]; then
        find "${SRC_DIR}/package" -maxdepth 1 -type f \
            -name 'oGRAC-*-debug-*.tgz' ! -name '*symbols*.tgz' -print0
    else
        find "${SRC_DIR}/package" -maxdepth 1 -type f \
            -name 'oGRAC-*.tgz' ! -name '*-debug-*.tgz' ! -name '*symbols*.tgz' -print0
    fi
}

select_install_package() {
    local requested_type="${1:-}"
    local build_type=""
    local pkg_name
    local all_packages=()
    local packages=()

    if [ -n "${requested_type}" ]; then
        build_type="$(normalize_build_type "${requested_type}" 2>/dev/null || true)"
        if [ -z "${build_type}" ]; then
            err "安装类型必须是 debug 或 release: ${requested_type}"
            return 1
        fi
    else
        build_type="$(read_build_type 2>/dev/null || true)"
    fi

    if [ -n "${build_type}" ]; then
        mapfile -d '' -t packages < <(package_candidates_for_type "${build_type}" | sort -z)
    else
        if [ -d "${SRC_DIR}/package" ]; then
            mapfile -d '' -t all_packages < <(
                    find "${SRC_DIR}/package" -maxdepth 1 -type f -name 'oGRAC-*.tgz' \
                        ! -name '*symbols*.tgz' -print0 | sort -z
                )
        fi
        if [ "${#all_packages[@]}" -eq 1 ]; then
            pkg_name="$(basename "${all_packages[0]}")"
            if [[ "${pkg_name}" == *-debug-* ]]; then
                build_type="debug"
            else
                build_type="release"
            fi
            packages=("${all_packages[0]}")
        elif [ "${#all_packages[@]}" -gt 1 ]; then
            err "package/ 中存在多个 Debug/Release 部署包，无法自动选择"
            printf '    %s\n' "${all_packages[@]}" >&2
            err "请显式指定: install debug 或 install release"
            return 1
        fi
    fi

    if [ "${#packages[@]}" -eq 0 ]; then
        err "未找到 ${build_type:-指定类型} 部署包"
        err "请先执行: make ${build_type:-debug}"
        err "查找路径: ${SRC_DIR}/package/oGRAC-*.tgz（排除 symbols 包）"
        return 1
    fi
    if [ "${#packages[@]}" -gt 1 ]; then
        err "${build_type} 类型部署包不唯一，无法自动选择"
        printf '    %s\n' "${packages[@]}" >&2
        err "请清理同类型旧包后重编，或检查 package/ 内容"
        return 1
    fi

    SELECTED_BUILD_TYPE="${build_type}"
    SELECTED_PACKAGE="${packages[0]}"
}

# ============================================================================
# install: 部署双节点
# ============================================================================
# 用法: ./ograc_sim.sh install
#
# 清理旧实例 → 部署 node0 → 部署 node1
# ============================================================================

do_install() {
    [ $# -le 1 ] || {
        err "用法: install [debug|release]"
        return 1
    }
    local requested_type="${1:-}"
    # 先校验并锁定 package，避免类型写错/包缺失时先清理旧实例和 LUN。
    select_install_package "${requested_type}" || return 1
    local pkg="${SELECTED_PACKAGE}"
    log "选择 ${SELECTED_BUILD_TYPE} 部署包: ${pkg}"
    log "开始部署 ${SIM_ROLE} 实际节点（$(cluster_has_node1 && echo 2 || echo 1) 个）..."

    # 容器重建后先确保用户存在（uninstall/chown 依赖 ograc）
    ensure_ograc_user
    # 先停止和清理（uninstall + stop）
    log "  清理旧安装..."
    for node_id in $(cluster_node_ids); do
        write_config "${node_id}" 2>/dev/null || true
        bash -c "export OGRAC_SYS_PASSWORD_FILE=${SYS_PW_FILE} OGRAC_RUNNING_MODE=ogracd_in_cluster; cd ${ACTION_DIR} && timeout 60 sh appctl.sh uninstall ${CONFIG_FILE}" 2>/dev/null || true
    done
    sleep 3

    # 强制杀残留进程
    bash -c "pkill -KILL -u ${OGUSER} 2>/dev/null || true"
    clean_shm
    bash -c "rm -rf /tmp/ograc_deploy_lock_${OGUSER} 2>/dev/null || true"

    # uninstall 会注销 PR key，必须在旧进程退出后重新注册双节点路径，
    # 再清零/初始化 LUN，避免重装时 node1 只有部分 VG 的访问权限。
    ensure_pr_keys_registered || return $?

    # 强制清理安装目录（uninstall 可能残留）
    bash -c "rm -rf ${OGRAC_HOME}/ograc/* ${OGRAC_HOME}/cms/* ${OGRAC_HOME}/dss/* ${OGRAC_HOME}/og_om/* 2>/dev/null || true"
    bash -c "rm -rf ${OGRAC_HOME}1/ograc/* ${OGRAC_HOME}1/cms/* ${OGRAC_HOME}1/dss/* ${OGRAC_HOME}1/og_om/* ${OGRAC_HOME}1/action 2>/dev/null || true"
    bash -c "rm -rf ${DATA_ROOT}/* ${DATA_ROOT}1/* 2>/dev/null || true"
    bash -c "rm -rf ${OGRAC_HOME}/installed_by_rpm ${OGRAC_HOME}1/installed_by_rpm 2>/dev/null || true"
    # 清理 .bashrc 中的 CMS/oGRAC 环境变量（避免 "already installed" 检测）
    bash -c "sed -i '/CMS_HOME\|DSS_HOME\|GCC_HOME\|ograc.*server.*PATH\|ograc.*server.*LD_LIBRARY/d' /home/${OGUSER}/.bashrc 2>/dev/null || true"

    # 清零 LUN（避免残留数据）
    log "  清零 LUN 设备..."
    for dev in "${LUN_DEVICES[@]}"; do
        bash -c "dd if=/dev/zero of=${dev} bs=1M count=10 conv=notrunc 2>/dev/null" || true
    done

    # 解包 connector（镜像不含预装包，必须从挂载源码 package/ 解压）
    log "  解压 connector 包..."
    as_root "rm -rf ${CONNECTOR_BASE}/ograc_connector"
    log "  使用部署包: ${pkg}"
    as_root "mkdir -p ${CONNECTOR_BASE}"
    as_root "cd ${CONNECTOR_BASE} && tar -xf ${pkg}"
    as_root "chown -R ${DEPLOY_USER}:${DEPLOY_USER} ${CONNECTOR_BASE}/ograc_connector"
    if [ ! -f "${ACTION_DIR}/appctl.sh" ]; then
        err "解压后缺少 ${ACTION_DIR}/appctl.sh，请检查 package 内容"
        return 1
    fi

    # patch cms_ctl.py：支持 OGRAC_RUNNING_MODE 环境变量
    log "  patch cms_ctl.py（支持单节点/集群模式切换）..."
    local cms_ctl="${ACTION_DIR}/cms/cms_ctl.py"
    if grep -q 'os.environ.get("OGRAC_RUNNING_MODE"' "${cms_ctl}" 2>/dev/null; then
        log "    running_mode patch 已存在，跳过"
    else
        bash -c "sed -i 's/self.running_mode = \"ogracd_in_cluster\"/self.running_mode = os.environ.get(\"OGRAC_RUNNING_MODE\", \"ogracd_in_cluster\")/' ${cms_ctl}"
    fi

    # patch cms_ctl.py：让 CMS_PORT[1] 使用 port+1（双节点单容器场景端口分离）
    if grep -q 'CMS_PORT\[1\].*self.port + 1' "${cms_ctl}" 2>/dev/null; then
        log "    CMS_PORT[1] patch 已存在，跳过"
    else
        bash -c "sed -i 's/\"CMS_PORT\[1\]\": self.port,/\"CMS_PORT[1]\": str(int(self.port) + 1),/' ${cms_ctl}"
    fi

    # patch dss_ctl.py：_specify_dss_vg 先 clear 再 set
    local dss_ctl="${ACTION_DIR}/dss/dss_ctl.py"
    if grep -q 'VG_CONFIG.clear()' "${dss_ctl}" 2>/dev/null; then
        log "    dss patch 已存在，跳过"
    else
        as_root "sed -i '/Update VG config from deploy params/a\\        VG_CONFIG.clear()' ${dss_ctl}"
    fi

    # patch cms_deploy.py：跳过 patchelf/setcap（容器内用 setpriv ambient cap，无需 setcap）
    local cms_deploy="${ACTION_DIR}/cms/cms_deploy.py"
    if grep -q 'SIM_SKIP_SETCAP' "${cms_deploy}" 2>/dev/null; then
        log "    setcap skip patch 已存在，跳过"
    else
        # 让 _patch_cms_rpath 直接 return
        sed -i '/def _patch_cms_rpath(self):/a\        return  # SIM_SKIP_SETCAP: use setpriv ambient caps instead' "${cms_deploy}"
        # 注释掉 setcap 调用
        sed -i 's|run_cmd(f'\''setcap CAP_SYS_RAWIO+ep "{self.paths.cms_service_dir}/bin/cms"'\'')|LOGGER.info("SIM_SKIP_SETCAP: skip setcap on cms")  # SIM_SKIP_SETCAP|' "${cms_deploy}"
        log "    已 patch cms_deploy 跳过 setcap/patchelf"
    fi

    # patch ograc_ctl.py：修复 ogencrypt 密码加密（避免 bash 把密码当命令执行）
    local ograc_ctl="${ACTION_DIR}/ograc/ograc_ctl.py"
    if grep -q 'SIM_FIX_OGENCRYPT' "${ograc_ctl}" 2>/dev/null; then
        log "    ogencrypt patch 已存在，跳过"
    else
        python3 - <<'PY'
from pathlib import Path
p = Path("/data/ograc_connector/action/ograc/ograc_ctl.py")
t = p.read_text()
old = '''    cmd = f"source ~/.bashrc && {ogencrypt_bin} -e PBKDF2"
    proc = subprocess.Popen(
        ["bash"], shell=False,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    pw = plain_password.encode()
    sep = os.linesep.encode()
    proc.stdin.write(cmd.encode())
    proc.stdin.write(sep)
    proc.stdin.write(pw)
    proc.stdin.write(sep)
    proc.stdin.write(pw)
    proc.stdin.write(sep)
    try:
        out_b, err_b = proc.communicate(timeout=60)'''
new = '''    # SIM_FIX_OGENCRYPT: feed password only to ogencrypt, not via bash stdin
    env = os.environ.copy()
    lib = os.path.join(install_path, "lib")
    env["LD_LIBRARY_PATH"] = lib + ((":" + env["LD_LIBRARY_PATH"]) if env.get("LD_LIBRARY_PATH") else "")
    proc = subprocess.Popen(
        [ogencrypt_bin, "-e", "PBKDF2"], shell=False,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env,
    )
    pw = plain_password.encode()
    sep = os.linesep.encode()
    try:
        out_b, err_b = proc.communicate(pw + sep + pw + sep, timeout=60)'''
if old not in t:
    raise SystemExit("ogencrypt pattern not found")
p.write_text(t.replace(old, new, 1))
print("patched")
PY
        log "    已 patch ograc_ctl ogencrypt"
    fi

    # patch ograc_deploy.py：编排器(ograc_sim.sh)已 export OGRAC_SYS_PASSWORD_FILE
    # 指向预置密码文件时直接复用，跳过交互式 getpass prompt（"please input ograc
    # password"）；非 tty 且未注入时报清晰错误而非静默失败。
    # ograc_ctl.py 已原生支持读 OGRAC_SYS_PASSWORD_FILE，此处只需让 deploy 入口
    # 不再无脑 prompt，密码就能一路透传到 ogr_ 模块安装。
    local ograc_deploy="${ACTION_DIR}/ograc_deploy.py"
    if grep -q 'SIM_REUSE_SYSPW' "${ograc_deploy}" 2>/dev/null; then
        log "    ograc_deploy syspw-reuse patch 已存在，跳过"
    else
        python3 - <<'PY'
from pathlib import Path
p = Path("/data/ograc_connector/action/ograc_deploy.py")
t = p.read_text()
old = '''        sys_password_file = None
        if "ograc" in INSTALL_ORDER and sys.stdin.isatty():
            sys_password_file = self._prompt_sys_password_and_write_file()
            if sys_password_file:
                os.environ["OGRAC_SYS_PASSWORD_FILE"] = sys_password_file'''
new = '''        sys_password_file = None
        # SIM_REUSE_SYSPW: 编排器(ograc_sim.sh)已 export OGRAC_SYS_PASSWORD_FILE 时复用，免交互 prompt
        _env_pw = os.environ.get("OGRAC_SYS_PASSWORD_FILE")
        if "ograc" in INSTALL_ORDER:
            if _env_pw and os.path.isfile(_env_pw):
                LOG.info("SIM_REUSE_SYSPW: reuse %s, skip interactive prompt", _env_pw)
            elif sys.stdin.isatty():
                sys_password_file = self._prompt_sys_password_and_write_file()
                if sys_password_file:
                    os.environ["OGRAC_SYS_PASSWORD_FILE"] = sys_password_file
            else:
                raise RuntimeError(
                    "OGRAC_SYS_PASSWORD_FILE not set/missing and stdin not a tty; "
                    "run via ograc_sim.sh install or export OGRAC_SYS_PASSWORD_FILE"
                )'''
if old not in t:
    raise SystemExit("ograc_deploy sys_password pattern not found")
p.write_text(t.replace(old, new, 1))
print("patched-syspw-reuse")
PY
        log "    已 patch ograc_deploy 复用 OGRAC_SYS_PASSWORD_FILE（免交互）"
    fi

    # patch pre_install CheckDisk：模拟环境磁盘空间常不足 20G，跳过容量检查
    local pre_install_py="${ACTION_DIR}/pre_install.py"
    if grep -q 'SIM_SKIP_CHECKDISK' "${pre_install_py}" 2>/dev/null; then
        log "    CheckDisk skip patch 已存在，跳过"
    else
        python3 - <<'PY'
from pathlib import Path
import re
p = Path("/data/ograc_connector/action/pre_install.py")
t = p.read_text()
t2, n = re.subn(
    r'(class CheckDisk\(CheckBase\):.*?def get_result\(self, \*args, \*\*kwargs\):\n\s*)return self\.get_disk_available\(\) >= NEEDED_SIZE',
    r'\1return True  # SIM_SKIP_CHECKDISK',
    t, count=1, flags=re.S)
if n != 1:
    raise SystemExit(f'CheckDisk patch failed n={n}')
p.write_text(t2)
print('patched')
PY
        log "    已 patch CheckDisk 跳过磁盘容量检查"
    fi

    # patch pre_install：允许 redo_size 用 M（磁盘紧张时避免 1G×N 撑爆稀疏 LUN 后端）
    if ! grep -q 'SIM_REDO_SIZE_M' "${pre_install_py}" 2>/dev/null; then
        python3 - <<'PY'
from pathlib import Path
p = Path("/data/ograc_connector/action/pre_install.py")
t = p.read_text()
old = '''    def redo_size(value):
        if not value.endswith("G"):
            return False
        try:
            return int(value.strip("G")) > 0
        except (ValueError, TypeError):
            return False'''
new = '''    def redo_size(value):
        # SIM_REDO_SIZE_M: allow Nm / Ng
        try:
            if value.endswith("G"):
                return int(value.strip("G")) > 0
            if value.endswith("M"):
                return int(value.strip("M")) > 0
            return False
        except (ValueError, TypeError):
            return False'''
if old not in t:
    raise SystemExit("redo_size patch failed")
p.write_text(t.replace(old, new, 1))
print("patched-redo")
PY
        log "    已 patch redo_size 允许 M 单位"
    fi

    # 确保 ograc 用户存在...
    log "  确保 ${OGUSER} 用户存在..."
    ensure_ograc_user

    # 安装常用依赖（容器重建后可能缺失）
    for pkg in iputils chrpath libaio numactl; do
        rpm -q ${pkg} >/dev/null 2>&1 || yum install -y ${pkg} >/dev/null 2>&1 || true
    done
    chmod -R a+rX ${CONNECTOR_BASE}/ograc_connector 2>/dev/null || true
    mkdir -p ${DATA_ROOT}/local ${DATA_ROOT}1/local
    chown -R ${OGUSER}:${OGGROUP} ${DATA_ROOT} ${DATA_ROOT}1 2>/dev/null || true
    # 持久化挂载卷权限
    chmod 755 ${DATA_ROOT} ${DATA_ROOT}1 2>/dev/null || true
    find ${DATA_ROOT} ${DATA_ROOT}1 -type d -exec chmod 755 {} \; 2>/dev/null || true


    # 给 LUN 设备 666 权限（ograc 用户需直接读写）
    for dev in "${LUN_DEVICES[@]}"; do
        chmod 666 "${dev}" 2>/dev/null || true
    done
    # /tmp 需要 1777（DSS reghl 需要写临时文件）
    chmod 1777 /tmp 2>/dev/null || true

    # 修复权限
    as_root "chmod 755 ${CONNECTOR_BASE} ${CONNECTOR_BASE}/ograc_connector ${ACTION_DIR} ${ACTION_DIR}/ograc ${ACTION_DIR}/cms ${ACTION_DIR}/dss"
    as_root "mkdir -p ${OGRAC_HOME}/log/deploy ${OGRAC_HOME}/log/ograc ${OGRAC_HOME}/log/cms ${OGRAC_HOME}/log/dss"
    # ograc_home 顶层目录需 755，让部署用户（pre_install 运行者）可穿透访问 log 子目录
    as_root "chmod 755 ${OGRAC_HOME}"
    # log 目录 755，让 ograc 用户（子进程切换后）也能穿透创建子目录
    as_root "chmod -R 755 ${OGRAC_HOME}/log"
    as_root "chown -R ${DEPLOY_USER}:${DEPLOY_USER} ${OGRAC_HOME}/log"
    as_root "chown -R ${OGUSER}:${OGGROUP} ${OGRAC_HOME}/ograc ${OGRAC_HOME}/cms ${OGRAC_HOME}/dss 2>/dev/null || true"

    # 部署 node0（以 root 运行，pre_install 需要 groupadd/useradd 权限）
    log "=== 部署 node0 (inst_id=0) ==="
    write_config "0"
    if ! bash -c "export OGRAC_SYS_PASSWORD_FILE=${SYS_PW_FILE} OGRAC_RUNNING_MODE=ogracd_in_cluster; cd ${ACTION_DIR} && sh appctl.sh pre_install ${CONFIG_FILE}" 2>&1 | tee /tmp/ograc_pre_install0.log | tail -15; then
        err "node0 pre_install 失败，详见 /tmp/ograc_pre_install0.log"
        return 1
    fi
    if grep -qE 'pre_install failed|=== pre_install failed' /tmp/ograc_pre_install0.log 2>/dev/null; then
        err "node0 pre_install 失败，详见 /tmp/ograc_pre_install0.log"
        return 1
    fi
    if ! bash -c "export OGRAC_SYS_PASSWORD_FILE=${SYS_PW_FILE} OGRAC_RUNNING_MODE=ogracd_in_cluster; cd ${ACTION_DIR} && sh appctl.sh install ${CONFIG_FILE}" 2>&1 | tee /tmp/ograc_install0.log | tail -15; then
        err "node0 install 失败，详见 /tmp/ograc_install0.log"
        return 1
    fi
    if grep -qE 'install failed|=== install failed' /tmp/ograc_install0.log 2>/dev/null; then
        err "node0 install 失败，详见 /tmp/ograc_install0.log"
        return 1
    fi
    sync_cluster_script 0 || return 1

    # 部署 node1（同一容器，独立 ograc_home，不同 node_id 和端口）
    if ! cluster_has_node1; then
        log "=== 实际节点数=1，跳过 node1 部署 ==="
        bash -c "mkdir -p ${OGRAC_HOME}1/log/deploy ${OGRAC_HOME}1/log/ograc ${OGRAC_HOME}1/log/cms ${OGRAC_HOME}1/log/dss 2>/dev/null || true"
        bash -c "mkdir -p ${DATA_ROOT}1; chmod 755 ${DATA_ROOT}1 2>/dev/null || true"
        fix_dual_node_config
        post_install_fixup
        ensure_ograc_user
        setup_sql_helpers
        sync_ogsql_client 0
        log "standby 节点0 部署完成"
        log "  下一步: ./ograc_sim.sh standby-start"
        log "          ./ograc_sim.sh standby-build"
        return 0
    fi

    log "=== 部署 node1 (inst_id=1) ==="
    # 为 node1 创建独立目录
    bash -c "mkdir -p ${OGRAC_HOME}1/log/deploy ${OGRAC_HOME}1/log/ograc ${OGRAC_HOME}1/log/cms ${OGRAC_HOME}1/log/dss"
    bash -c "chmod 755 ${OGRAC_HOME}1; chmod -R 755 ${OGRAC_HOME}1/log; chown -R ${DEPLOY_USER}:${DEPLOY_USER} ${OGRAC_HOME}1/log"
    bash -c "mkdir -p ${DATA_ROOT}1; chmod 755 ${DATA_ROOT}1"
    # 根分区紧张时：用硬链接预填 image/repo，避免 node1 再解压一份 (~1.5G)
    if [ -d "${OGRAC_HOME}/image" ] && [ ! -e "${OGRAC_HOME}1/image" ]; then
        log "  硬链接共享 node0 image -> node1（节省磁盘）..."
        cp -al "${OGRAC_HOME}/image" "${OGRAC_HOME}1/image" 2>/dev/null || true
    fi
    if [ -d "${OGRAC_HOME}/repo" ] && [ ! -e "${OGRAC_HOME}1/repo" ]; then
        cp -al "${OGRAC_HOME}/repo" "${OGRAC_HOME}1/repo" 2>/dev/null || true
    fi
    # 清理 .bashrc 中 node0 写入的 CMS/DSS/oGRAC 环境变量
    bash -c "sed -i '/CMS_HOME\|DSS_HOME\|GCC_HOME\|ograc.*server.*PATH\|ograc.*server.*LD_LIBRARY\|ograc1/d' /home/${OGUSER}/.bashrc 2>/dev/null || true"
    write_config "1"
    if ! bash -c "export OGRAC_SYS_PASSWORD_FILE=${SYS_PW_FILE} OGRAC_RUNNING_MODE=ogracd_in_cluster; cd ${ACTION_DIR} && sh appctl.sh pre_install ${CONFIG_FILE}" 2>&1 | tee /tmp/ograc_pre_install1.log | tail -15; then
        err "node1 pre_install 失败，详见 /tmp/ograc_pre_install1.log"
        return 1
    fi
    if grep -qE 'pre_install failed|=== pre_install failed' /tmp/ograc_pre_install1.log 2>/dev/null; then
        err "node1 pre_install 失败，详见 /tmp/ograc_pre_install1.log"
        return 1
    fi
    if ! bash -c "export OGRAC_SYS_PASSWORD_FILE=${SYS_PW_FILE} OGRAC_RUNNING_MODE=ogracd_in_cluster; cd ${ACTION_DIR} && sh appctl.sh install ${CONFIG_FILE}" 2>&1 | tee /tmp/ograc_install1.log | tail -15; then
        err "node1 install 失败，详见 /tmp/ograc_install1.log"
        return 1
    fi
    if grep -qE 'install failed|=== install failed' /tmp/ograc_install1.log 2>/dev/null; then
        err "node1 install 失败，详见 /tmp/ograc_install1.log"
        return 1
    fi
    sync_cluster_script 1 || return 1
    # install 若覆盖解压破坏硬链接，事后再压一遍重复文件
    if [ -d "${OGRAC_HOME}/image" ] && [ -d "${OGRAC_HOME}1/image" ]; then
        (cd "${OGRAC_HOME}/image" && find . -type f -print0) 2>/dev/null | \
          xargs -0 -I{} bash -c 'f="$1"; a="'"${OGRAC_HOME}"'/image/$f"; b="'"${OGRAC_HOME}"'1/image/$f";
            [ -f "$a" ] && [ -f "$b" ] || exit 0
            [ "$(stat -c %i "$a")" = "$(stat -c %i "$b")" ] && exit 0
            cmp -s "$a" "$b" && ln -f "$a" "$b"' _ {} 2>/dev/null || true
    fi

    # install 按本节点 port 生成配置，需校正为两端一致的双端口
    fix_dual_node_config

    # 安装后：GCC 需带 CAP_SYS_RAWIO 重初始化；dss_contrl iofence 放宽
    post_install_fixup

    # install 会改写 .bashrc；重新生成 login1/login2/ogsql
    ensure_ograc_user
    setup_sql_helpers
    sync_ogsql_client 0
    sync_ogsql_client 1

    log "双节点部署完成"
    log "  SQL 登录: su - ${OGUSER} 后执行 login1 / login2（或 ogsql）"
    if [ "${SIM_ROLE}" = "standby" ]; then
        log "  下一步: ./ograc_sim.sh standby-start"
        log "          ./ograc_sim.sh standby-build"
    else
        log "  下一步: ./ograc_sim.sh start"
    fi
}

# ============================================================================
# start: 启动双节点
# ============================================================================
# 用法: ./ograc_sim.sh start
#
# 不走 appctl.sh start（会阻塞等待 CMS voting），改为手动拉起，启动顺序与官网
# two_nodes_guide 一致（node0 先 sh appctl.sh start，node1 再加入集群）：
#   1. node0 全栈先起：DSS → CMS → ogracd（首启建库 / reopen OPEN）
#   2. node0 OPEN 后 node1 再起：DSS → CMS → DSS join（_ensure_dss1_ready）
#      → ogracd open
# ============================================================================

# 获取节点对应的路径
_node_home() {
    [ "$1" = "0" ] && echo "${OGRAC_HOME}" || echo "${OGRAC_HOME}1"
}
_node_data() {
    [ "$1" = "0" ] && echo "${DATA_ROOT}" || echo "${DATA_ROOT}1"
}

# The connector package may carry an older cluster.sh. Keep the per-node
# resource scripts aligned with the checked-in source after each install.
sync_cluster_script() {
    local node_id="$1"
    local source_script="${OGRAC_SRC}/docker/lun-sim/cluster.sh"
    local dest_script="$(_node_home "${node_id}")/cms/service/bin/cluster.sh"
    if [ ! -f "${source_script}" ]; then
        err "找不到 cluster.sh 源文件: ${source_script}"
        return 1
    fi
    if [ ! -d "$(dirname "${dest_script}")" ]; then
        err "node${node_id} CMS 脚本目录不存在: $(dirname "${dest_script}")"
        return 1
    fi
    install -o "${OGUSER}" -g "${OGGROUP}" -m 500 "${source_script}" "${dest_script}" || return 1
    log "  node${node_id} cluster.sh 已同步: ${dest_script}"
}

# Whether a non-zombie dssserver for the given dss_home already exists
_dss_proc_running() {
    local dss_home="$1" p state
    for p in $(pgrep -u "${OGUSER}" -f "dssserver -D ${dss_home}" 2>/dev/null); do
        state=$(awk '{print $3}' "/proc/${p}/stat" 2>/dev/null || echo Z)
        [ "${state}" = "Z" ] && continue
        return 0
    done
    return 1
}

# Whether the given PID is the dssserver we started for this dss_home (its
# cmdline must match, preventing a recycled PID from killing some other
# process).  /proc/PID/cmdline separates arguments with NULs, so convert them
# to spaces before matching.
_dss_proc_is_ours() {
    local dss_home="$1" pid="$2"
    [ -n "${pid}" ] || return 1
    kill -0 "${pid}" 2>/dev/null || return 1
    tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null | grep -q "dssserver -D ${dss_home}" || return 1
    return 0
}

# Wait until DSS is truly reachable over its UDS (lsvg prints a vg_name
# header).  Returns 0 when usable, 1 on timeout / process exit.
# dsscmd lsvg with a hard timeout: the dssserver can be stuck in its
# join/recovery loop (e.g. waiting for the CMS-provided CM lock) and never
# answer over the UDS, which would otherwise hang the caller forever.
_dss_lsvg_ok() {
    local env_setup="$1" dss_home="$2"
    timeout 8 setpriv --reuid=${OGUSER} --regid=${OGGROUP} --init-groups \
        --inh-caps=+sys_rawio,+sys_admin --ambient-caps=+sys_rawio,+sys_admin \
        -- env HOME=/home/${OGUSER} USER=${OGUSER} LOGNAME=${OGUSER} \
        bash -c "${env_setup}; exec ${dss_home}/bin/dsscmd lsvg" 2>/dev/null | grep -qi 'vg_name'
}

_dss_wait_ready() {
    local dss_home="$1" env_setup="$2" timeout="${3:-10}" i
    for i in $(seq 1 "${timeout}"); do
        if ! _dss_proc_running "${dss_home}"; then
            return 1
        fi
        if _dss_lsvg_ok "${env_setup}" "${dss_home}"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# Remove leftover DSS lock/process files and UDS socket (only call when the
# caller has decided to rebuild DSS; never while a healthy DSS is running,
# or its runtime state would be corrupted).
_dss_clean_stale() {
    local dss_home="$1" env_setup="$2"
    as_ograc "${env_setup}; rm -f ${dss_home}/dss.lck ${dss_home}/dss_vg.lck \
        ${dss_home}/process/dss.process ${dss_home}/.dss_unix_d_socket" 2>/dev/null || true
}

# Manually start DSS for a single node.
#
# Key constraint: never touch a healthy DSS.
#   - If a non-zombie dssserver exists, only wait until it is reachable (lsvg)
#     and reuse it; no unreghl/reghl, no kill.
#   - Only when DSS is confirmed dead (or stuck/unreachable) refresh the SCSI
#     PR with unreghl/reghl and rebuild; retry cleanup only kills the PID this
#     function started itself, so a healthy DSS started by a concurrent flow
#     is never killed (unreghl unregisters its PR and it exits silently).
_start_dss() {
    local node_id="$1"
    # defer=1: 只拉起进程并确认存活，不阻塞等 lsvg 就绪（node1 的 join 需要
    # CMS 提供的 CM lock，CMS 未启动时永远无法就绪；由调用方在 CMS 起来后
    # 再调用 _ensure_dss1_ready 补确认）
    local defer_ready="${2:-0}"
    local home="$(_node_home ${node_id})"
    local dss_home="${home}/dss"
    local dss_bin="${dss_home}/bin/dssserver"
    local dss_log="${home}/log/dss/dss.log"
    local env_setup="$(_node_env ${node_id})"

    if [ ! -f "${dss_bin}" ]; then
        err "  node${node_id} DSS 未安装: ${dss_bin}"
        return 1
    fi

    mkdir -p "$(dirname ${dss_log})"
    chown ${OGUSER}:${OGGROUP} "$(dirname ${dss_log})" 2>/dev/null || true
    chmod_lun_devices

    # An existing dssserver: wait until reachable and reuse, never touch PR.
    if _dss_proc_running "${dss_home}"; then
        if _dss_wait_ready "${dss_home}" "${env_setup}" 10; then
            log "  node${node_id} DSS already running"
            return 0
        fi
        log "  node${node_id} DSS process exists but is unreachable (stuck/leftover), rebuilding..."
    fi

    # Rebuild path: first remove lock/process files and UDS socket left by a
    # SIGKILL, otherwise the next start may exit immediately on the dirty
    # state; shared memory is cleaned by clean_shm on the retry path.
    _dss_clean_stale "${dss_home}" "${env_setup}"

    # DSS occasionally exits right after start, usually because of leftover PR
    # (reghl EEXIST), leftover locks, or dirty shared memory after SIGKILL.
    # Retry here: each attempt first refreshes the PR registration with
    # unreghl/reghl, then starts DSS and checks real reachability with dsscmd
    # lsvg (pgrep alone is not enough -- the process can print STARTED and exit
    # immediately); on failure only the process started by this attempt is
    # cleaned up before retrying.
    local attempt dss_pid ok i
    for attempt in 1 2 3 4 5; do
        # Re-check before starting: if a concurrent flow already started DSS,
        # reuse it directly and never unreghl.
        if _dss_proc_running "${dss_home}"; then
            if _dss_wait_ready "${dss_home}" "${env_setup}" 10; then
                log "  node${node_id} DSS already started by a concurrent flow, reusing"
                return 0
            fi
        fi

        # 双 target 拓扑下，本节点第一次 reghl 可能命中一次性 UA
        # （REGISTRATION PREEMPTED，上轮残留）或 node0 刚 reserve 后的注册
        # 竞态，返回 RESERVATION CONFLICT/UA；UA 只触发一次，重试即成功。
        # 必须等到 reghl 真正成功再拉起 dssserver，否则进程带着无效 key 启动，
        # join 时 DL 写锁被 LIO 拒绝（Failed to lock vg），且 CMS 会把它踢掉。
        local reghl_ok=false rtry
        for rtry in 1 2 3 4 5; do
            if as_ograc "${env_setup}; \
                    ${dss_home}/bin/dsscmd unreghl -D ${dss_home} >/dev/null 2>&1; \
                    ${dss_home}/bin/dsscmd reghl -D ${dss_home} >/dev/null 2>&1"; then
                reghl_ok=true
                break
            fi
            log "  node${node_id} DSS reghl 第 ${rtry} 次未成功，2s 后重试..."
            sleep 2
        done
        if [ "${reghl_ok}" != "true" ]; then
            err "  node${node_id} DSS reghl 连续失败（PR key 无法注册），查看 ${home}/log/dss/run/perctrl.rlog"
            return 1
        fi

        dss_pid=$(as_ograc_bg_pid "${env_setup}; exec ${dss_bin} -D ${dss_home} >> ${dss_log} 2>&1")

        ok=0
        for i in $(seq 1 15); do
            sleep 1
            # Track only the PID this function started; if it died or was
            # replaced, fail immediately and retry
            if ! _dss_proc_is_ours "${dss_home}" "${dss_pid}"; then
                break
            fi
            if [ "${defer_ready}" = "1" ] || [ "${defer_ready}" = "defer" ]; then
                ok=1
                break
            fi
            # lsvg prints a vg_name header: reaching the UDS means usable
            # (the header exists even when no VG is present yet)
            if _dss_lsvg_ok "${env_setup}" "${dss_home}"; then
                ok=1
                break
            fi
        done
        if [ "${ok}" = "1" ]; then
            log "  node${node_id} DSS started successfully"
            return 0
        fi

        log "  node${node_id} DSS start attempt ${attempt} not ready, cleaning this process and retrying..."
        # Clean only the process started by this attempt (cmdline checked to
        # avoid killing a recycled PID)
        if _dss_proc_is_ours "${dss_home}" "${dss_pid}"; then
            kill -9 "${dss_pid}" 2>/dev/null || true
        fi
        sleep 2
        clean_shm
        _dss_clean_stale "${dss_home}" "${env_setup}"
    done

    err "  node${node_id} DSS start failed, see ${dss_log}"
    return 1
}

# node1 DSS 的 join 需要 CM lock（由 CMS 提供）：do_start 步骤3 先 defer 拉起
# 进程，此函数在 node1 CMS 就绪后补做 join 确认。双 target 拓扑下 node1 可能因为各种原因
# 无法 join：
#   - 启动期 PR key 被一次性 UA/注册竞态挡住（key 未真正生效）；
#   - node1 CMS 未赶上投票窗口被 node0 首轮投票踢掉（io_fence 真实 PREEMPT
#     摘除 key 0x2）；
#   - node1 CMS 进程退出/失联，DSS 拿不到 CM lock。
# 因此"等现有进程自己好"不可靠（lsvg 单独通过还可能在踢除前误报就绪）。
# 恢复采用全量 node1 重置：重启 node1 CMS（重新入盟）+ 刷新 node1 PR
# （unreghl/reghl 消费 UA 并重注册）+ 重启 node1 DSS（join 由 _start_dss 的
# reghl 重试保证），最多 3 轮。
_ensure_dss1_ready() {
    local home1="$(_node_home 1)"
    local env1="$(_node_env 1)"
    local i round

    for round in 1 2 3; do
        # 快速检查：node1 DSS 已 join（lsvg 可达）
        if _dss_lsvg_ok "${env1}" "${home1}/dss"; then
            log "  node1 DSS 就绪（CMS 加入完成）"
            return 0
        fi

        log "  node1 DSS 第 ${round} 轮未就绪，执行 node1 全量恢复（重启 CMS 重新入盟 + 刷新 PR + 重启 DSS）..."
        # 1) 停掉 node1 全部进程（CMS/DSS/ogracd），彻底清场后重新拉起。
        #    此阶段 node1 ogracd 尚未启动（_ensure_dss1_ready 在 ogracd 之前），
        #    不会误杀数据库进程；node0 完全不受影响（CMS 是 HA 的）。
        if _dss_proc_running "${home1}/dss"; then
            _ograc_signal_node 1 TERM || true
            for i in $(seq 1 15); do
                _dss_proc_running "${home1}/dss" || break
                sleep 1
            done
            if _dss_proc_running "${home1}/dss"; then
                log "  node1 DSS 未在 15s 内退出，发送 KILL"
                _ograc_signal_node 1 KILL || true
                sleep 2
            fi
        fi
        _dss_clean_stale "${home1}/dss" "${env1}"

        # 2) 重启 node1 CMS：以全新进程重新入盟（无论之前是被踢、失联还是
        #    存活但非成员，重启后都会在下一轮投票加入）
        _start_cms 1 || true
        sleep 3

        # 3) 刷新 node1 PR（unreghl/reghl 消费一次性 UA 并重注册 key 0x2）
        as_ograc "${env1}; \
            ${home1}/dss/bin/dsscmd unreghl -D ${home1}/dss >/dev/null 2>&1 || true; \
            ${home1}/dss/bin/dsscmd reghl -D ${home1}/dss >/dev/null 2>&1 || true"

        # 4) 重启 node1 DSS（reghl 由 _start_dss 内部重试保证成功后才拉起进程）
        _start_dss 1 || return 1

        # 5) 等待 join（lsvg 可达）
        for i in $(seq 1 12); do
            if _dss_lsvg_ok "${env1}" "${home1}/dss"; then
                log "  node1 DSS 就绪（恢复后 CMS 加入完成）"
                return 0
            fi
            if ! _dss_proc_running "${home1}/dss"; then
                break
            fi
            sleep 5
        done
    done

    err "  node1 DSS 在 CMS 就绪后仍未完成 join，请查看 ${home1}/log/dss/run/dssinstance.rlog"
    return 1
}

# 手动启动单个节点的 CMS
_start_cms() {
    local node_id="$1"
    local home="$(_node_home ${node_id})"
    local cms_bin="${home}/cms/service/bin/cms"
    local cms_log="${home}/log/cms/CmsStatus.log"
    local env_setup="$(_node_env ${node_id})"

    # 已有存活（非 zombie）进程则跳过
    local alive=false
    for pid in $(pgrep -u "${OGUSER}" -f "cms server -start" 2>/dev/null); do
        local state=$(awk '{print $3}' /proc/${pid}/stat 2>/dev/null || echo Z)
        [ "${state}" = "Z" ] && continue
        local cwd=$(readlink -f /proc/${pid}/cwd 2>/dev/null || true)
        local exe=$(readlink -f /proc/${pid}/exe 2>/dev/null || true)
        if echo "${cwd}${exe}" | grep -q "${home}"; then
            alive=true
            break
        fi
    done
    if [ "${alive}" = "true" ]; then
        log "  node${node_id} CMS 已在运行"
        return 0
    fi

    if [ ! -f "${cms_bin}" ]; then
        err "  node${node_id} CMS 未安装: ${cms_bin}"
        return 1
    fi

    mkdir -p "$(dirname ${cms_log})"
    touch "${cms_log}"
    chown ${OGUSER}:${OGGROUP} "$(dirname ${cms_log})" "${cms_log}" 2>/dev/null || true
    chmod +x "${home}/action/cms/cms_daemon.py" 2>/dev/null || true

    as_ograc_bg "${env_setup}; exec ${cms_bin} server -start >> ${cms_log} 2>&1"
    sleep 3

    # 验证进程存活且端口在听
    local port=$([ "${node_id}" = "0" ] && echo ${NODE0_CMS_PORT} || echo ${NODE1_CMS_PORT})
    if ss -tln 2>/dev/null | grep -q ":${port} " || \
       netstat -tln 2>/dev/null | grep -q ":${port} "; then
        log "  node${node_id} CMS 启动成功 (port=${port})"
    elif pgrep -u "${OGUSER}" -f "${cms_bin} server -start" >/dev/null 2>&1; then
        log "  node${node_id} CMS 进程已起，等待监听..."
        sleep 3
        if ss -tln 2>/dev/null | grep -q ":${port} "; then
            log "  node${node_id} CMS 启动成功 (port=${port})"
        else
            err "  node${node_id} CMS 未监听 ${port}，查看 ${home}/log/cms/run/cms_srv.rlog"
            return 1
        fi
    else
        err "  node${node_id} CMS 启动失败，查看 ${cms_log} / ${home}/log/cms/run/cms_srv.rlog"
        return 1
    fi
}

# 手动启动单个节点的 ogracd
_start_ogracd() {
    local node_id="$1"
    local home="$(_node_home ${node_id})"
    local data="$(_node_data ${node_id})/local/ograc/tmp/data"
    local ogracd_bin="${home}/ograc/server/bin/ogracd"
    local ograc_log="${home}/log/ograc/run/ogracd.rlog"
    local mode="${2:-open}"
    local env_setup="$(_node_env ${node_id})"

    if pgrep -u "${OGUSER}" -f "ogracd.*-D ${data}" >/dev/null 2>&1; then
        log "  node${node_id} ogracd 已在运行"
        return 0
    fi
    if [ ! -f "${ogracd_bin}" ]; then
        err "  node${node_id} ogracd 未安装: ${ogracd_bin}"
        return 1
    fi

    mkdir -p "$(dirname ${ograc_log})" "${data}"
    chown -R ${OGUSER}:${OGGROUP} "$(dirname ${ograc_log})" "${data}" 2>/dev/null || true

    local status_file="${home}/ograc/cfg/start_status.json"
    mkdir -p "$(dirname ${status_file})"
    if [ "${mode}" = "create" ]; then
        echo '{"start_status": "default", "db_create_status": "default", "ever_started": false}' > "${status_file}"
    else
        echo '{"start_status": "default", "db_create_status": "done", "ever_started": true}' > "${status_file}"
    fi
    chown ${OGUSER}:${OGGROUP} "${status_file}"

    if [ "${mode}" = "create" ]; then
        log "  node${node_id} 首次建库（ograc_ctl start）..."
        as_ograc_bg "${env_setup}; \
             export OGRAC_SYS_PASSWORD_FILE=${SYS_PW_FILE}; \
             export OGRAC_RUNNING_MODE=ogracd_in_cluster; \
             cd ${home}/action/ograc && \
             exec python3 ograc_ctl.py start >> ${ograc_log} 2>&1"
    else
        log "  node${node_id} open 已有库..."
        as_ograc_bg "${env_setup}; \
             exec ${ogracd_bin} open -D ${data} >> ${ograc_log} 2>&1"
    fi
    sleep 5
    local port=$([ "${node_id}" = "0" ] && echo ${NODE0_OGRAC_PORT} || echo ${NODE1_OGRAC_PORT})
    if ss -tln 2>/dev/null | grep -q ":${port} "; then
        log "  node${node_id} ogracd 已监听 ${port}"
        return 0
    fi
    if pgrep -u "${OGUSER}" -f "ogracd.*-D ${data}|ograc_ctl.py start|installdb.sh" >/dev/null 2>&1; then
        log "  node${node_id} ogracd 启动中..."
        # open 模式再等一会端口
        if [ "${mode}" = "open" ]; then
            for i in $(seq 1 30); do
                ss -tln 2>/dev/null | grep -q ":${port} " && {
                    log "  node${node_id} ogracd 已监听 ${port}"
                    return 0
                }
                sleep 2
            done
            err "  node${node_id} ogracd 未监听 ${port}，查看 ${ograc_log}"
            tail -20 "${ograc_log}" 2>/dev/null | grep -E 'ERROR|Failed|startup' | sed 's/^/    /'
            return 1
        fi
    else
        err "  node${node_id} ogracd 启动失败，查看 ${ograc_log}"
        tail -30 "${ograc_log}" 2>/dev/null | sed 's/^/    /'
        return 1
    fi
}

do_restart() {
    do_stop silent
    sleep 3
    do_start
}

# ============================================================================
# stop: 停止双节点
# ============================================================================
# 用法: ./ograc_sim.sh stop [silent]
# ============================================================================

# 是否仍有存活（非 zombie）的 oGRAC 进程
ograc_procs_alive() {
    local p state
    for p in $(pgrep -u "${OGUSER}" -f "ogracd|ograc_ctl|installdb|cms server|dssserver" 2>/dev/null || true); do
        state=$(awk '{print $3}' "/proc/${p}/stat" 2>/dev/null || echo Z)
        [ "${state}" = "Z" ] && continue
        return 0
    done
    return 1
}

# 向 oGRAC 进程及其进程组发信号（覆盖 daemon 派生的未匹配子进程）
_ograc_signal() {
    local sig="$1" p pgid
    for p in $(pgrep -u "${OGUSER}" -f "ogracd|ograc_ctl|installdb|cms server|dssserver" 2>/dev/null || true); do
        pgid=$(awk '{print $5}' "/proc/${p}/stat" 2>/dev/null || true)
        if [ -n "${pgid}" ] && [ "${pgid}" -gt 0 ]; then
            kill "-${sig}" -- "-${pgid}" 2>/dev/null || true
        fi
        kill "-${sig}" "${p}" 2>/dev/null || true
    done
}

# 只对指定节点的 oGRAC 进程发信号（按安装目录匹配），避免误伤另一节点
_ograc_signal_node() {
    local node_id="$1" sig="$2"
    local home="$(_node_home ${node_id})"
    local p pgid exe cwd
    for p in $(pgrep -u "${OGUSER}" -f "ogracd|ograc_ctl|installdb|cms server|dssserver" 2>/dev/null || true); do
        exe=$(readlink -f /proc/${p}/exe 2>/dev/null || true)
        cwd=$(readlink -f /proc/${p}/cwd 2>/dev/null || true)
        if echo "${exe}${cwd}" | grep -q "${home}"; then
            pgid=$(awk '{print $5}' "/proc/${p}/stat" 2>/dev/null || true)
            if [ -n "${pgid}" ] && [ "${pgid}" -gt 0 ]; then
                kill "-${sig}" -- "-${pgid}" 2>/dev/null || true
            fi
            kill "-${sig}" "${p}" 2>/dev/null || true
        fi
    done
}

# 等待 oGRAC 进程全部退出（排除 zombie）；成功返回 0，超时返回 1
_ograc_wait_gone() {
    local timeout="${1:-15}" i=0
    while [ "${i}" -lt "${timeout}" ]; do
        ograc_procs_alive || return 0
        sleep 1
        i=$((i + 1))
    done
    ograc_procs_alive && return 1
    return 0
}

do_stop() {
    local silent="${1:-}"
    if [ "${silent}" = "silent" ]; then
        exec 3>&1 >/dev/null 2>&1
    fi

    log "停止双节点..."

    # 直接杀进程（appctl stop 在双节点单容器易挂起）
    log "  停止 ogracd / cms / dssserver"
    # 先 TERM 整个进程组，等待进程真正退出后再 KILL 残留
    _ograc_signal TERM
    if ! _ograc_wait_gone 15; then
        log "  进程未在 15s 内退出，发送 KILL"
        _ograc_signal KILL
        _ograc_wait_gone 5 || true
    fi

    clean_shm
    rm -rf /tmp/ograc_deploy_lock_${OGUSER} 2>/dev/null || true

    log "停止完成"

    if [ "${silent}" = "silent" ]; then
        exec 1>&3 2>&1 3>&- 2>/dev/null || true
    fi
}

# ============================================================================
# deploy: 将最新编译产物部署到实例安装目录（不启停）
# ============================================================================
# 用法: ./ograc_sim.sh deploy
# ============================================================================

# 同步新编译的 ogsql 客户端到节点安装目录。ogsql 不在 connector package 的
# 更新范围内（install 解包的是预构建旧包），纯客户端改动（如 \v 竖排显示）
# 必须由这里显式带出，否则容器内 login1/login2 永远跑旧客户端。
sync_ogsql_client() {
    local node_id="$1"
    local src_bin="${OUTPUT_DIR}/bin/ogsql"
    if [ ! -f "${src_bin}" ]; then
        log "  ogsql 编译产物不存在（${src_bin}），保留 package 自带客户端"
        return 0
    fi
    local home="$(_node_home ${node_id})"
    local bin_dir="${home}/ograc/server/bin"
    [ -d "${bin_dir}" ] || return 0
    # 与 ogracd 一致：先写同目录临时文件再 rename，避免原地截断运行中的文件
    local tmp
    tmp="${bin_dir}/.ogsql.tmp.$$"
    cp -f -p "${src_bin}" "${tmp}"
    chown ${OGUSER}:${OGGROUP} "${tmp}"
    chmod 750 "${tmp}"
    mv -f "${tmp}" "${bin_dir}/ogsql"
    log "  node${node_id} OGSQL 已更新: ${bin_dir}/ogsql"
}

do_deploy() {
    log "部署最新二进制到实例（role=${SIM_ROLE}）..."
    local nodes=(0)
    cluster_has_node1 && nodes+=(1)
    local src_bin="${BUILD_BIN}"
    local src_lib="${OUTPUT_DIR}/lib/libograc.so"
    [ -f "${src_bin}" ] || { err "未找到 ${src_bin}，请先 make"; return 1; }
    [ -f "${src_lib}" ] || { err "未找到 ${src_lib}，请先 make"; return 1; }

    for node_id in "${nodes[@]}"; do
        local home="$(_node_home ${node_id})"
        local bin_dir="${home}/ograc/server/bin"
        local lib_dir="${home}/ograc/server/lib"
        [ -d "${bin_dir}" ] || { err "node${node_id} 未安装: ${bin_dir}"; return 1; }
        # 必须原子替换（cp 到同目录临时文件再 mv rename）：直接 cp -f 会原地截断
        # 正在运行的 ogracd/共享库文件，运行中进程的 file-backed 映射页被截断后，
        # 页面换出重读会触发 SIGBUS 崩溃（备库 open 后 4~8 分钟必现，栈在
        # dtc_rcy_read_node_log_proc→cm_log_param_instance 与 CMS timer_proc）
        local tmp
        tmp="${bin_dir}/.ogracd.tmp.$$"
        cp -f -p "${src_bin}" "${tmp}"
        chown ${OGUSER}:${OGGROUP} "${tmp}"
        chmod 750 "${tmp}"
        mv -f "${tmp}" "${bin_dir}/ogracd"
        sync_ogsql_client "${node_id}"
        # 只同步 ograc/server/lib 下的共享库：cms/dss 二进制是 connector package
        # 自带版本（install 未重编），覆盖 cms/service/lib、dss/lib 会让旧二进制
        # 加载新库造成 ABI 混用（CMS/DSS 曾多次异常重启）；ogracd 的
        # LD_LIBRARY_PATH 中 ograc/server/lib 排在 cms/service/lib 之前，只会命中新库
        local so base
        for so in "${OUTPUT_DIR}"/lib/*.so; do
            [ -f "${so}" ] || continue
            base="$(basename "${so}")"
            [ -f "${lib_dir}/${base}" ] || continue
            tmp="${lib_dir}/.${base}.tmp.$$"
            cp -f -p "${so}" "${tmp}"
            chown ${OGUSER}:${OGGROUP} "${tmp}"
            chmod 750 "${tmp}"
            mv -f "${tmp}" "${lib_dir}/${base}"
        done
        log "  node${node_id} 二进制已更新: ${bin_dir}/ogracd"
    done

    # 同步新构建的 cms 二进制 + 匹配共享库（bin+lib 同源同构，整体替换 connector
    # package 自带旧 cms，避免旧 cms 与新版 libogprotocol/libogcommon ABI 混用；
    # 备集群/主集群都必须一致部署，否则旧 cms 启动即 "cms load param failed"）
    local cms_src_bin="${OUTPUT_DIR}/bin/cms"
    if [ -f "${cms_src_bin}" ]; then
        for node_id in "${nodes[@]}"; do
            local home="$(_node_home ${node_id})"
            local cms_bin_dir="${home}/cms/service/bin"
            local cms_lib_dir="${home}/cms/service/lib"
            [ -d "${cms_bin_dir}" ] || continue
            tmp="${cms_bin_dir}/.cms.tmp.$$"
            cp -f -p "${cms_src_bin}" "${tmp}"
            chown ${OGUSER}:${OGGROUP} "${tmp}"
            chmod 750 "${tmp}"
            mv -f "${tmp}" "${cms_bin_dir}/cms"
            for so in libogprotocol.so libogcommon.so; do
                [ -f "${OUTPUT_DIR}/lib/${so}" ] || continue
                [ -f "${cms_lib_dir}/${so}" ] || continue
                tmp="${cms_lib_dir}/.${so}.tmp.$$"
                cp -f -p "${OUTPUT_DIR}/lib/${so}" "${tmp}"
                chown ${OGUSER}:${OGGROUP} "${tmp}"
                chmod 750 "${tmp}"
                mv -f "${tmp}" "${cms_lib_dir}/${so}"
            done
            log "  node${node_id} CMS 已更新: ${cms_bin_dir}/cms"
        done
    fi
    log "部署完成（ogracd/cms 重启后生效；ogsql 即时生效）"
}

# 解析主集群实例（standby build 数据源）
resolve_primary_instance() {
    PRIMARY_INSTANCE_ID="${PRIMARY_INSTANCE_ID:-}"
    if [ -z "${PRIMARY_INSTANCE_ID}" ]; then
        local id
        for id in $(list_instance_ids); do
            local role
            role=$(grep -E '^SIM_ROLE=' "${SIM_ROOT}/${id}/instance.env" 2>/dev/null | cut -d= -f2)
            [ "${role}" = "primary" ] || continue
            if [ -z "${PRIMARY_INSTANCE_ID}" ]; then
                PRIMARY_INSTANCE_ID="${id}"
            fi
        done
    fi
    [ -n "${PRIMARY_INSTANCE_ID}" ] || die "未找到 primary 实例（创建时用 SIM_ROLE=primary）"
    PRIMARY_SIM_BASE="${SIM_ROOT}/${PRIMARY_INSTANCE_ID}"
    [ -f "${PRIMARY_SIM_BASE}/instance.env" ] || die "主集群实例不存在: ${PRIMARY_INSTANCE_ID}"
    PRIMARY_NODE0_REPL_PORT=$(grep -E '^NODE0_REPL_PORT=' "${PRIMARY_SIM_BASE}/instance.env" | cut -d= -f2)
    PRIMARY_NODE1_REPL_PORT=$(grep -E '^NODE1_REPL_PORT=' "${PRIMARY_SIM_BASE}/instance.env" | cut -d= -f2)
    PRIMARY_OGRACD_INI="${PRIMARY_SIM_BASE}/dbdata/local/ograc/tmp/data/cfg/ogracd.ini"
    PRIMARY_OGRACD_INI1="${PRIMARY_SIM_BASE}/dbdata1/local/ograc/tmp/data/cfg/ogracd.ini"
    log "主集群实例: ${PRIMARY_INSTANCE_ID}（master REPL: 127.0.0.1:${PRIMARY_NODE0_REPL_PORT}）"
}

# Compatibility wrapper for callers that configure primary redo routes.
# The routing implementation below configures ARCHIVE_DEST_2/3 and persists
# the state in the primary ini.  In the normal two-node topology each source
# is connected to its corresponding standby node (P0 -> S0, P1 -> S1).
primary_set_arch_dest() {
    primary_set_arch_dest_matrix "$@"
    return $?
}

# Enable primary→standby redo after BUILD/OPEN. Prefer 1:1 (P0→S0, P1→S1)
# when S1 REPL is listening; otherwise keep both streams on S0 (2:1). Routing
# P1 to a dead S1 port freezes the drain-certificate frontier and blocks OPEN
# / continuous apply (observed as permanent "file frontier wait").
primary_enable_standby_arch_dest() {
    resolve_primary_instance
    if cluster_has_node1 && ss -tln 2>/dev/null | grep -q ":${NODE1_REPL_PORT} "; then
        primary_set_arch_dest "ENABLE" "ENABLE" || true
    else
        if cluster_has_node1; then
            log "  S1 REPL :${NODE1_REPL_PORT} 未监听，保持 2:1（P0/P1 -> S0:${NODE0_REPL_PORT}）"
        fi
        primary_set_arch_dest "ENABLE" "ENABLE" "${NODE0_REPL_PORT}" || true
    fi
}

# Compatibility wrapper for all callers that configure primary redo routes.
# Configure the primary-to-standby redo destinations below.
#
# The simulator primary has two source nodes.  A one-node standby receives
# both streams on S0 (2:1).  A two-node standby uses the requested 1:1
# mapping:
#
#   P0 -> S0
#   P1 -> S1
#
# ARCHIVE_DEST_2 is the preferred target.  In a two-node standby cluster,
# ARCHIVE_DEST_3 is configured as an ALTERNATE endpoint and probed after link
# failure; it does not start a second sender.  During BUILD, the optional third
# argument routes both source streams to S0 and defers the alternate until the
# regular 1:1 routes are restored.
# The wrapper above keeps the existing call interface for all callers.
clean_standby_vg() {
    log "清理备集群 DSS VG 残留 build 文件..."
    local env0="$(_node_env 0)"
    local dss_bin="${OGRAC_HOME}/dss/bin/dsscmd"
    local vg line name
    for vg in vg1 vg2; do
        local files
        files=$(as_ograc "${env0}; ${dss_bin} ls -p +${vg}" 2>&1 || true)
        while IFS= read -r line; do
            # 只删普通文件（type '-'），保留 .recycle 等目录
            case "${line}" in
                '-'*)
                    # 行格式: - <date> <time> <size> <written_size> <name> <fid> <node_id>
                    name=$(echo "${line}" | awk '{print $6}')
                    [ -z "${name}" ] && continue
                    as_ograc "${env0}; ${dss_bin} rm -p +${vg}/${name}" >/dev/null 2>&1 || true
                    log "  删除 +${vg}/${name}"
                    ;;
            esac
        done <<< "${files}"
    done
}

# 启动备集群节点上的 ogracd：已 build 的实例 open，首次启动保持 nomount。
do_standby_build() {
    log "备集群 BUILD STANDBY DATABASE..."
    [ "${SIM_ROLE}" = "standby" ] || { err "当前实例 role=${SIM_ROLE}，不是 standby"; return 1; }

    local data="$(_node_data 0)/local/ograc/tmp/data"
    local env0="$(_node_env 0)"
    local ograc_log="$(_node_home 0)/log/ograc/run/ogracd.rlog"

    # 确认主集群 master 可达
    resolve_primary_instance
    if ! ss -tln 2>/dev/null | grep -q ":${PRIMARY_NODE0_REPL_PORT} "; then
        err "主集群 master REPL 端口 ${PRIMARY_NODE0_REPL_PORT} 未监听，请先启动主集群"
        return 1
    fi

    # BUILD 不再隐式启动备集群。首次启动是独立阶段，可提前发现 DSS/CMS、
    # 配置和权限问题，也避免 BUILD 在修改主库传输状态后才发现本地启动失败。
    if ! pgrep -u "${OGUSER}" -f "ogracd.*-D ${data}" >/dev/null 2>&1; then
        err "备集群 node0 ogracd 未运行；请先执行 standby-start，再执行 standby-build"
        return 1
    fi
    if ! ss -tln 2>/dev/null | grep -q ":${NODE0_OGRAC_PORT} "; then
        err "备集群 node0 ogracd 未监听 ${NODE0_OGRAC_PORT}；请检查 standby-start 日志"
        return 1
    fi

    # 备库已构建并打开时（如重复执行 verify-build），直接复用实例，避免
    # 对打开状态的实例重复执行 BUILD / 清理 VG
    local role_q
    role_q=$(as_ograc "${env0}; printf '%s\n' \"SELECT DATABASE_ROLE, STATUS, OPEN_STATUS FROM DV_DATABASE;\" | timeout 10 ${OGRAC_HOME}/ograc/server/bin/ogsql / as sysdba -q -D ${data}" 2>&1 || true)
    if echo "${role_q}" | grep -q "PHYSICAL_STANDBY"; then
        if ! echo "${role_q}" | awk '
            $1 == "PHYSICAL_STANDBY" && $2 == "OPEN" && $3 == "READ" && $4 == "ONLY" { found=1 }
            END { exit !found }'; then
            err "备库角色已设置，但尚未 OPEN/READ ONLY；保留 BUILD 失败现场，不标记构建完成"
            echo "${role_q}" | sed 's/^/    /'
            return 1
        fi
        log "  备库已处于 PHYSICAL_STANDBY，跳过 BUILD（直接验证）"
        touch "${data}/.standby_build_complete"
        chown ${OGUSER}:${OGGROUP} "${data}/.standby_build_complete" 2>/dev/null || true
        if cluster_has_node1; then
            start_standby_ogracd 1 open || \
                log "  [WARN] node1 ogracd open 失败，暂用 S0 承接两路 redo"
        fi
        primary_enable_standby_arch_dest
        do_verify_standby || return 1
        return 0
    fi
    if cluster_has_node1; then
        if pgrep -u "${OGUSER}" -f "ogracd.*-D $(_node_data 1)/local/ograc/tmp/data" >/dev/null 2>&1; then
            err "新备库 BUILD 前检测到 node1 ogracd 已运行，可能触发跨节点恢复等待"
            err "请先执行 stop，再执行 standby-start 进入 BUILD 准备态"
            return 1
        fi
        if ! _dss_proc_running "$(_node_home 1)/dss" || \
           ! ss -tln 2>/dev/null | grep -q ":${NODE1_CMS_PORT} "; then
            err "双节点备集群 node1 DSS/CMS 未准备完成；请先执行 standby-start"
            return 1
        fi
    fi
    # 已 build 过（+vg1 有 ctrl）但角色查询失败（如 ogracd 处于 nomount / 连接异常），
    # 说明实例状态异常，不应盲目对已有库重复 BUILD（会在 build 收尾崩溃）
    if echo "${role_q}" | grep -qiE "error|invalid|ORA-|no rows|not found|uds connection|OG-[0-9]"; then
        local dss_bin="${OGRAC_HOME}/dss/bin/dsscmd"
        if as_ograc "${env0}; ${dss_bin} ls -p +vg1" 2>&1 | grep -qE 'ctrl[123](\b|/)'; then
            err "备库已有数据（+vg1 含 ctrl）但角色查询异常，可能处于 nomount/中间态："
            echo "${role_q}" | sed 's/^/    /'
            err "检测到上次 BUILD 的中间态；不要直接 open 或重复 BUILD，请保留日志并重建备集群"
            return 1
        fi
    fi

    # restore 阶段先将主集群两路 redo 传输 DEFER，避免活跃 lsnd 干扰文件
    # 还原。baseline ctrl 写入后再把两路临时投递到 standby node0。
    primary_set_arch_dest "DEFER" "DEFER" || true

    # 清掉上次失败的断点续传文件：主库 KEEP_ALIVE 超时后断点已失效，
    # 残留 track file 会触发 "timeout for break-point building" 死循环
    local track_file="${data}/bak_process_file"
    rm -f "${data}/.standby_build_complete"
    if [ -f "${track_file}" ]; then
        log "  清理残留 build track file: ${track_file}"
        rm -f "${track_file}"
    fi

    # 清掉上次失败 build 在备集群 DSS VG 留下的半成品文件（dss 不允许重复 create）
    clean_standby_vg

    # 集群 build 的 DATA/LOG 走 stream（并行）通道，需要 parallelism>1；
    # 串行(RAW)通道的 datafile/logfile 尺寸在备库侧不可用（上游遗留问题）
    local build_sql="BUILD STANDBY DATABASE PARALLELISM 4;"
    log "  执行: ${build_sql}"
    # 记录执行 BUILD 前的日志字节偏移：成功/失败判定只认本次 build 新增的日志行，
    # 避免把历史 build 成功行误判为本次成功（build 失败重试场景）
    local log_base=0
    [ -f "${ograc_log}" ] && log_base=$(stat -c %s "${ograc_log}")
    # BUILD 必须在后台执行：集群备库 OPEN 的回放受跨节点 drain frontier 门控，
    # 若 BUILD 快照缺少某个源节点的 redo 尾巴（本地无该节点的归档/在线 redo），
    # 只能靠实时流补齐；而前台阻塞式执行会让下方"提前 ENABLE 传输"的等待循环
    # 永远进不去（ogsql 等到 OPEN，OPEN 等到流，流被 DEFER 挡住），形成死锁
    # （实测新集群 build 卡 20 分钟，手动 ENABLE 后立即 OPEN）。restore 阶段
    # （build baseline ctrl fields 写入）完成后 ENABLE 不会干扰 restore。
    local build_out="${data}/build_standby.out"
    local build_pid
    build_pid=$(as_ograc_bg_pid "${env0}; printf '%s\n' '${build_sql}' | ${OGRAC_HOME}/ograc/server/bin/ogsql / as sysdba -q -D ${data} > ${build_out} 2>&1")
    log "  BUILD 已在后台执行（pid=${build_pid}，输出 ${build_out}）"

    # BUILD 为长任务（全量拉取 + mount/open），最多等 30 分钟
    log "  等待 build 完成（最长 30 分钟）..."
    local i
    local transport_enabled_early=false
    local recovery_stall_signature=""
    local recovery_stall_polls=0
    local recovery_stall_count=0
    for i in $(seq 1 180); do
        if tail -c +$((log_base + 1)) "${ograc_log}" 2>/dev/null | grep -q "database build successfully"; then
            log "  build 成功"
            tail -5 "${build_out}" 2>/dev/null | sed 's/^/    /'
            touch "${data}/.standby_build_complete"
            chown ${OGUSER}:${OGGROUP} "${data}/.standby_build_complete" 2>/dev/null || true
            # 构建完成，恢复主集群 redo 实时传输（lsnd 重新连接备库开始推送）
            # node0 BUILD 成功后才启动 node1，并恢复 node1 的实时传输。
            if cluster_has_node1; then
                # S1 open can fail (e.g. DSS iofence RES_EAGAIN); do not abort
                # the successful BUILD — fall back to 2:1 routing below.
                start_standby_ogracd 1 open || \
                    log "  [WARN] node1 ogracd open 失败，暂用 S0 承接两路 redo"
            fi
            primary_enable_standby_arch_dest
            break
        fi
        # restore 阶段完成后（baseline ctrl 已写入）立即恢复传输：集群备库的
        # db_open 回放受跨节点 drain frontier 门控，若 BUILD 快照让某个源节点
        # 落后于另一个（本地无该节点的归档/在线 redo 尾巴），备库只能靠实时流
        # 补上才能 OPEN，而脚本原来要等 "database build successfully"（OPEN 后）
        # 才 ENABLE，形成死锁（实测新集群 build 卡 10 分钟，手动 ENABLE 后立即 OPEN）。
        # 此时 restore 已结束，活跃 lsnd 不会再干扰 restore，提前 ENABLE 是安全的。
        if [ "${transport_enabled_early}" = "false" ] && \
           tail -c +$((log_base + 1)) "${ograc_log}" 2>/dev/null | grep -q "build baseline ctrl fields"; then
            log "  restore 阶段完成，提前恢复主集群 redo 传输（解锁备库 catch-up/OPEN）..."
            # 双节点 BUILD 期间 node1 ogracd 尚未启动，但 DTC 恢复仍需要
            # primary node1 的 source stream。临时把两路 redo 都投递到
            # standby node0；BUILD 成功并启动 node1 后再切回 node1 端口。
            # S1 is still DSS/CMS-only during BUILD, so both source streams
            # temporarily use S0.  The completed BUILD path switches to the
            # source-to-standby routing above.
            primary_set_arch_dest "ENABLE" "ENABLE" "${NODE0_REPL_PORT}" || true
            transport_enabled_early=true
        fi
        # A malformed/empty current redo file can make DTC recovery return
        # success without advancing its offset.  Detect the resulting hot
        # loop early; leave the processes and data intact for diagnosis.
        local current_recovery_signature=""
        local current_recovery_count=0
        current_recovery_signature=$(tail -c +$((log_base + 1)) "${ograc_log}" 2>/dev/null |
            grep -E 'no need to repair file offset for .*batch rstid/asn \[[^]]+\], file head rstid/asn \[[^]]+\]' |
            tail -1 | sed -E 's/.*no need to repair file offset for //')
        current_recovery_count=$(tail -c +$((log_base + 1)) "${ograc_log}" 2>/dev/null |
            grep -cE 'no need to repair file offset for .*batch rstid/asn \[[^]]+\], file head rstid/asn \[[^]]+\]' || true)
        if [ -n "${current_recovery_signature}" ] && [ "${current_recovery_count}" -gt "${recovery_stall_count}" ]; then
            if [ "${current_recovery_signature}" = "${recovery_stall_signature}" ]; then
                recovery_stall_polls=$((recovery_stall_polls + 1))
            else
                recovery_stall_signature="${current_recovery_signature}"
                recovery_stall_polls=1
            fi
            if [ "${recovery_stall_polls}" -ge 12 ]; then
                err "  BUILD 检测到 DTC 恢复超过 120 秒未推进：${current_recovery_signature}"
                err "  已停止等待，但不会自动停止 ogracd/BUILD 进程；请保留日志现场"
                tail -40 "${ograc_log}" 2>/dev/null | sed 's/^/    /'
                return 1
            fi
        else
            recovery_stall_polls=0
        fi
        recovery_stall_count="${current_recovery_count}"
        if tail -c +$((log_base + 1)) "${ograc_log}" 2>/dev/null | grep -qE "failed to backup database|build failed|\[BUILD\] build failed"; then
            err "  build 失败，查看 ${ograc_log}"
            tail -40 "${ograc_log}" 2>/dev/null | sed 's/^/    /'
            return 1
        fi
        # 后台 BUILD 会话提前退出且没有成功标记：属于失败（成功标记先于会话退出写入 rlog）
        if ! kill -0 "${build_pid}" 2>/dev/null; then
            err "  BUILD 会话提前退出（pid=${build_pid}），输出:"
            tail -30 "${build_out}" 2>/dev/null | sed 's/^/    /'
            err "  备库日志:"
            tail -20 "${ograc_log}" 2>/dev/null | sed 's/^/    /'
            return 1
        fi
        if ! pgrep -u "${OGUSER}" -f "ogracd.*-D ${data}" >/dev/null 2>&1; then
            err "  ogracd 进程退出"
            tail -40 "${ograc_log}" 2>/dev/null | sed 's/^/    /'
            return 1
        fi
        [ $((i % 15)) -eq 0 ] && log "  ...build 进行中（$((i*10))s），最新日志: $(tail -c +$((log_base + 1)) "${ograc_log}" 2>/dev/null | grep -E 'BUILD|build' | tail -1 | cut -c1-120)"
        sleep 10
    done

    if ! tail -c +$((log_base + 1)) "${ograc_log}" 2>/dev/null | grep -q "database build successfully"; then
        err "  build 超时，查看 ${ograc_log}"
        tail -40 "${ograc_log}" 2>/dev/null | sed 's/^/    /'
        return 1
    fi

    sleep 3
    do_verify_standby || return 1
    log "备集群 BUILD 验证通过"
}

# Check the requested 1:1 redo receiver topology after BUILD.  DV_STANDBYS
# reports NODE_ID as the source primary node id (not the local standby id):
# standby node0 must have only source 0, and node1 only source 1.  A freshly
# built, caught-up standby can remain CONNECTED (LRCV_PREPARE) while idle;
# the first post-build redo batch moves it to CATCHING_UP/STREAMING.
rfs_route_matches_source() {
    local output="$1" expected_source="$2"
    echo "${output}" | awk -v expected="${expected_source}" '
        $1 == "RFS" && ($2 == "CONNECTED" || $2 == "CATCHING_UP" || $2 == "STREAMING") {
            active++
            if ($NF == expected) found++; else unexpected=1
        }
        END { exit !(found == 1 && active == 1 && !unexpected) }'
}

verify_one_to_one_rfs_routes() {
    cluster_has_node1 || return 0

    local attempt node_id data env_setup q topology_ready
    for attempt in $(seq 1 15); do
        topology_ready=true
        for node_id in 0 1; do
            data="$(_node_data ${node_id})/local/ograc/tmp/data"
            env_setup="$(_node_env ${node_id})"
            q=$(as_ograc "${env_setup}; printf '%s\\n' \"SELECT PROCESS, STATUS, NODE_ID FROM DV_STANDBYS;\" | ${OGRAC_HOME}/ograc/server/bin/ogsql / as sysdba -q -D ${data}" 2>&1 || true)
            if echo "${q}" | grep -qiE 'error|OG-[0-9]|ORA-|no rows|not found'; then
                topology_ready=false
                continue
            fi
            if ! rfs_route_matches_source "${q}" "${node_id}"; then
                topology_ready=false
            fi
        done
        if [ "${topology_ready}" = "true" ]; then
            for node_id in 0 1; do
                data="$(_node_data ${node_id})/local/ograc/tmp/data"
                env_setup="$(_node_env ${node_id})"
                q=$(as_ograc "${env_setup}; printf '%s\\n' \"SELECT PROCESS, STATUS, NODE_ID FROM DV_STANDBYS;\" | ${OGRAC_HOME}/ograc/server/bin/ogsql / as sysdba -q -D ${data}" 2>&1 || true)
                echo "${q}" | sed "s/^/    node${node_id}: /"
            done
            log "  1:1 RFS 路由已建立：P0 -> S0，P1 -> S1（空闲新流可显示 CONNECTED）"
            return 0
        fi
        [ "${attempt}" -lt 15 ] && sleep 2
    done

    topology_ready=true
    for node_id in 0 1; do
        data="$(_node_data ${node_id})/local/ograc/tmp/data"
        env_setup="$(_node_env ${node_id})"
        q=$(as_ograc "${env_setup}; printf '%s\\n' \"SELECT PROCESS, STATUS, NODE_ID FROM DV_STANDBYS;\" | ${OGRAC_HOME}/ograc/server/bin/ogsql / as sysdba -q -D ${data}" 2>&1 || true)
        if ! rfs_route_matches_source "${q}" "${node_id}"; then
            topology_ready=false
            echo "${q}" | sed "s/^/    node${node_id}: /"
            err "  node${node_id} 未发现期望来源 ${node_id} 的 RFS 连接"
        fi
    done
    [ "${topology_ready}" = "true" ] && return 0
    return 1
}

# 验证备集群收尾字段：node_count / db_role / build_completed / log_mode
do_verify_standby() {
    local data="$(_node_data 0)/local/ograc/tmp/data"
    local env0="$(_node_env 0)"
    local q
    q=$(as_ograc "${env0}; printf '%s\n' \"SELECT NAME, STATUS, OPEN_STATUS, DATABASE_ROLE, LOG_MODE FROM DV_DATABASE;\" | ${OGRAC_HOME}/ograc/server/bin/ogsql / as sysdba -q -D ${data}" 2>&1 || true)
    echo "${q}" | sed 's/^/    /'
    # node_count / build_completed 不在 DV_DATABASE 中，从 build 日志确认（clustered/node_count/db_role/build_completed/log_mode）
    log "  build 日志关键字段:"
    grep -E "build baseline ctrl fields|build restore start" "$(_node_home 0)/log/ograc/run/ogracd.rlog" 2>/dev/null | tail -3 | sed 's/^/    /'
    if echo "${q}" | grep -qiE "error|invalid|ORA-|no rows|not found"; then
        err "  DV_DATABASE 查询失败"
        return 1
    fi
    if ! echo "${q}" | grep -q "PHYSICAL_STANDBY"; then
        err "  DATABASE_ROLE 不是 PHYSICAL_STANDBY"
        return 1
    fi
    if ! echo "${q}" | grep -q "ARCHIVELOG"; then
        err "  LOG_MODE 不是 ARCHIVELOG"
        return 1
    fi
    if ! echo "${q}" | awk '
        $2 == "OPEN" && $3 == "READ" && $4 == "ONLY" { found=1 }
        END { exit !found }'; then
        err "  备库尚未 OPEN/READ ONLY，不能判定 BUILD 成功"
        return 1
    fi
    if ! grep -q "build baseline ctrl fields, clustered:1, node_count:2, db_role:1, build_completed:1, log_mode:1" \
        "$(_node_home 0)/log/ograc/run/ogracd.rlog" 2>/dev/null; then
        err "  build 日志未确认 node_count=2 / build_completed=1"
        return 1
    fi
    verify_one_to_one_rfs_routes || return 1
    return 0
}

# 全链路验证：主集群 up + 备集群 BUILD
do_verify_build() {
    log "=== 多集群 BUILD 验证开始 ==="
    resolve_primary_instance
    if ! ss -tln 2>/dev/null | grep -q ":${PRIMARY_NODE0_REPL_PORT} "; then
        err "主集群 master REPL（127.0.0.1:${PRIMARY_NODE0_REPL_PORT}）未监听"
        err "请先启动主集群: sudo bash $0 -i ${PRIMARY_INSTANCE_ID} start"
        return 1
    fi
    do_standby_start || return 1
    do_standby_build || return 1
    log "=== 多集群 BUILD 验证通过 ==="
}

# ============================================================================
# clean: 清理
# ============================================================================
# 用法: ./ograc_sim.sh clean
# ============================================================================

do_clean() {
    do_stop silent

    log "深度清理..."

    # 清零 LUN
    log "  清零 LUN 设备..."
    for dev in "${LUN_DEVICES[@]}"; do
        # 清零 LUN 头部（少写，避免 sparse 镜像膨胀）
        as_root "dd if=/dev/zero of=${dev} bs=1M count=10 conv=notrunc 2>/dev/null" || true
    done
    # 清除 SCSI PR 注册（清零不清理 LIO 内存里的 PR 元数据，残留会导致重装
    # node1 dss reghl 失败，见 clear_pr_keys 注释）
    clear_pr_keys || return $?

    # 清理安装目录
    log "  清理安装目录..."
    as_root "rm -rf ${OGRAC_HOME}/ograc/server/* ${OGRAC_HOME}/cms/service/* ${OGRAC_HOME}/dss/* 2>/dev/null || true"
    as_root "rm -rf ${DATA_ROOT}/* 2>/dev/null || true"
    reset_start_status "0" "default"
    cluster_has_node1 && reset_start_status "1" "default"

    clean_shm
    as_root "rm -rf /tmp/ograc_deploy_lock_${OGUSER} 2>/dev/null || true"

    log "清理完成"
}

# ============================================================================
# status: 查看状态
# ============================================================================

do_status() {
    echo "===== oGRAC 容器开发环境状态 ====="
    echo ""
    echo "[集群拓扑]"
    echo "  role: ${SIM_ROLE}"
    echo "  actual nodes: $(cluster_has_node1 && echo 2 || echo 1)"
    echo ""

    echo "[编译环境]"
    if which gcc >/dev/null 2>&1; then
        echo "  gcc:   $(gcc --version 2>/dev/null | head -1)"
        echo "  cmake: $(cmake --version 2>/dev/null | head -1)"
    else
        echo "  未初始化（执行: ./ograc_sim.sh init）"
    fi
    if [ -f "${BUILD_BIN}" ]; then
        echo "  编译产物: ${BUILD_BIN} ($(ls -lh ${BUILD_BIN} | awk '{print $5}'))"
    else
        echo "  编译产物: 不存在"
    fi
    echo ""

    echo "[LUN 设备]"
    lsblk -o NAME,SIZE,VENDOR,MODEL 2>/dev/null | grep -i 'LIO\|FILEIO' || echo "  无"
    echo ""

    echo "[进程状态]（排除 zombie）"
    ps -u "${OGUSER}" -o pid,etime,stat,args= 2>/dev/null | awk 'NR==1 || ($3 !~ /Z/)' | grep -E 'PID|ogracd|cms server|dssserver' | head -20 || echo "    无"
    echo ""

    echo "[zombie 进程]"
    local zc
    zc=$(ps -eo stat,comm | awk '$1 ~ /Z/ {c++} END {print c+0}')
    if [ "${zc}" -gt 0 ]; then
        echo "  ${zc} 个（PID1 为 reaping init 时会被自动回收；旧容器可 ct-start 重建清除）"
        ps -eo pid,ppid,stat,etime,comm | awk '$3 ~ /Z/ {print "  " $0}' | head -10
    else
        echo "  无"
    fi
    echo ""

    echo "[端口监听]"
    local port_pat="${NODE0_CMS_PORT}|${NODE0_DSS_PORT}|${NODE0_OGRAC_PORT}|${NODE0_INTERCONNECT_PORT}|${NODE0_REPL_PORT}"
    if cluster_has_node1; then
        port_pat="${port_pat}|${NODE1_CMS_PORT}|${NODE1_DSS_PORT}|${NODE1_OGRAC_PORT}|${NODE1_INTERCONNECT_PORT}|${NODE1_REPL_PORT}"
    fi
    ss -tlnp 2>/dev/null | grep -E "${port_pat}" || echo "  无"
    echo ""

    echo "[安装状态]"
    if [ -f "${INSTALL_BIN}" ]; then
        echo "  ogracd: 已安装 ($(ls -lh ${INSTALL_BIN} 2>/dev/null | awk '{print $5, $6, $7, $8}'))"
    else
        echo "  ogracd: 未安装"
    fi
    if [ -f "${CMS_BIN}" ]; then
        echo "  cms:    已安装"
    else
        echo "  cms:    未安装"
    fi
    if [ -f "${DSS_HOME}/bin/dssserver" ]; then
        echo "  dss:    已安装"
    else
        echo "  dss:    未安装"
    fi
    echo ""

    echo "[start_status]"
    local node_ids=(0)
    cluster_has_node1 && node_ids+=(1)
    for nid in "${node_ids[@]}"; do
        local sf="$(_node_home ${nid})/ograc/cfg/start_status.json"
        echo -n "  node${nid}: "
        if [ -f "${sf}" ]; then cat "${sf}"; else echo "不存在"; fi
    done
}

# ============================================================================
# sql: 在指定节点执行 SQL（默认 node0）
# ============================================================================
# 用法: ./ograc_sim.sh sql [node_id] [sql...]
#       ./ograc_sim.sh sql 0 "SELECT 1"
# ============================================================================

do_sql() {
    local node_id="${1:-0}"
    shift || true
    local sql="${*:-SELECT STATUS, OPEN_STATUS FROM DV_DATABASE;}"
    local home="$(_node_home ${node_id})"
    local data="$(_node_data ${node_id})/local/ograc/tmp/data"
    local env_setup="$(_node_env ${node_id})"

    if ! ss -tln 2>/dev/null | grep -q ":$([ "${node_id}" = "0" ] && echo ${NODE0_OGRAC_PORT} || echo ${NODE1_OGRAC_PORT}) "; then
        err "node${node_id} ogracd 未监听，请先 ./ograc_sim.sh start"
        return 1
    fi

    log "node${node_id} 执行 SQL: ${sql}"
    local out
    out=$(as_ograc "${env_setup}; \
        printf '%s\\n' \"${sql}\" | ogsql / as sysdba -q -D ${data}" 2>&1) || true
    echo "${out}"
    if echo "${out}" | grep -qiE 'OG-[0-9]+|PLC-[0-9]+|does not exist|Execute failed|Instance Startup Failed'; then
        return 1
    fi
    return 0
}

# ============================================================================
# login1 / login2: 交互式 ogsql（节点1=node0，节点2=node1）
# ============================================================================

do_login() {
    local node_id="${1:-0}"
    ensure_ograc_user
    setup_sql_helpers
    local env_setup="$(_node_env ${node_id})"
    local data="$(_node_data ${node_id})/local/ograc/tmp/data"
    local home="$(_node_home ${node_id})"
    if [ ! -x "${home}/ograc/server/bin/ogsql" ]; then
        die "ogsql 不存在，请先 install: ${home}/ograc/server/bin/ogsql"
    fi
    log "交互登录节点$((node_id + 1)) (node${node_id})，退出请输入 exit"
    # 需要 TTY；从宿主机转发时 docker_exec_login 已加 -it
    setpriv --reuid=${OGUSER} --regid=${OGGROUP} --init-groups \
        --inh-caps=+sys_rawio,+sys_admin --ambient-caps=+sys_rawio,+sys_admin \
        -- env HOME=/home/${OGUSER} USER=${OGUSER} LOGNAME=${OGUSER} \
        bash -c "${env_setup}; exec ogsql / as sysdba -D ${data}"
}

# ============================================================================
# verify: 双节点连通性 + INSERT 验证
# ============================================================================
# 用法: ./ograc_sim.sh verify
# ============================================================================

do_verify() {
    log "验证双节点 + INSERT..."
    local ts
    ts=$(date +%s)
    local id0=$((ts % 100000000))
    local id1=$((id0 + 1))

    # 检查端口
    for port_name in \
        "CMS0:${NODE0_CMS_PORT}" "CMS1:${NODE1_CMS_PORT}" \
        "DSS0:${NODE0_DSS_PORT}" "DSS1:${NODE1_DSS_PORT}" \
        "OGRAC0:${NODE0_OGRAC_PORT}" "OGRAC1:${NODE1_OGRAC_PORT}"; do
        local name="${port_name%%:*}"
        local port="${port_name#*:}"
        if ss -tln 2>/dev/null | grep -q ":${port} "; then
            log "  ${name} :${port} OK"
        else
            err "  ${name} :${port} 未监听"
            return 1
        fi
    done

    # CMS READY
    local env0="$(_node_env 0)"
    local cms_stat
    cms_stat=$(as_ograc "${env0}; cms stat -server 2>/dev/null" || true)
    echo "${cms_stat}" | sed 's/^/    /'
    echo "${cms_stat}" | grep -q "TRUE" || { err "CMS 未 READY"; return 1; }

    # 等字典/MES 稳定（刚 start 完立刻 DDL 可能在 node1 看不到表）
    log "  等待集群稳定..."
    local ready=false
    local data0="$(_node_data 0)/local/ograc/tmp/data"
    local data1="$(_node_data 1)/local/ograc/tmp/data"
    for i in $(seq 1 30); do
        local s0 s1
        s0=$(as_ograc "$(_node_env 0); printf 'SELECT OPEN_STATUS FROM DV_DATABASE;\n' | ogsql / as sysdba -q -D ${data0}" 2>/dev/null | tr -d '\r' || true)
        s1=$(as_ograc "$(_node_env 1); printf 'SELECT OPEN_STATUS FROM DV_DATABASE;\n' | ogsql / as sysdba -q -D ${data1}" 2>/dev/null | tr -d '\r' || true)
        if echo "${s0}" | grep -q "READ WRITE" && echo "${s1}" | grep -q "READ WRITE"; then
            ready=true
            break
        fi
        sleep 2
    done
    [ "${ready}" = "true" ] || { err "双节点未 OPEN/READ WRITE"; return 1; }

    # 建表 + 双端 INSERT（勿吞掉 CREATE 输出/错误）
    do_sql 0 "CREATE TABLE IF NOT EXISTS t_sim_verify(id INT PRIMARY KEY, name VARCHAR(64), ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP);" || return 1
    sleep 1
    do_sql 0 "INSERT INTO t_sim_verify(id, name) VALUES(${id0}, 'verify_node0_${ts}'); COMMIT;" || return 1
    do_sql 1 "INSERT INTO t_sim_verify(id, name) VALUES(${id1}, 'verify_node1_${ts}'); COMMIT;" || return 1

    log "=== node0 查询 ==="
    do_sql 0 "SELECT id, name FROM t_sim_verify WHERE id IN (${id0},${id1}) ORDER BY id;" || return 1
    log "=== node1 查询 ==="
    do_sql 1 "SELECT id, name FROM t_sim_verify WHERE id IN (${id0},${id1}) ORDER BY id;" || return 1

    # 交叉可见性：两侧都应能查到两行
    local q0 q1
    q0=$(as_ograc "$(_node_env 0); printf 'SELECT id FROM t_sim_verify WHERE id IN (${id0},${id1});\n' | ogsql / as sysdba -q -D $(_node_data 0)/local/ograc/tmp/data" 2>&1 || true)
    q1=$(as_ograc "$(_node_env 1); printf 'SELECT id FROM t_sim_verify WHERE id IN (${id0},${id1});\n' | ogsql / as sysdba -q -D $(_node_data 1)/local/ograc/tmp/data" 2>&1 || true)
    echo "${q0}" | grep -q "${id0}" && echo "${q0}" | grep -q "${id1}" || {
        err "node0 未同时看到两侧 INSERT"; return 1; }
    echo "${q1}" | grep -q "${id0}" && echo "${q1}" | grep -q "${id1}" || {
        err "node1 未同时看到两侧 INSERT"; return 1; }

    log "verify 通过：双节点均可 INSERT/SELECT"
}

# ============================================================================
# TPCC: prepare/load/run/status/stop
# ============================================================================

do_log() {
    local lines="${2:-50}"
    log "ogracd 日志（最后 ${lines} 行）:"
    as_root "tail -n ${lines} ${OGLOG} 2>/dev/null" || echo "  日志文件不存在"
}

# ============================================================================
# info: 显示路径信息
# ============================================================================

do_info() {
    echo "===== oGRAC 容器开发环境路径信息 ====="
    echo ""
    echo "[编译]"
    echo "  源码目录:     ${SRC_DIR}"
    echo "  编译目录:     ${BUILD_DIR}"
    echo "  编译产物:     ${BUILD_BIN}"
    echo "  当前类型:     $(read_build_type 2>/dev/null || echo 未记录)"
    echo "  三方库:       ${THIRD_PARTY_PATH}"
    echo "  编译命令:     ./ograc_sim.sh make debug|release"
    echo ""
    echo "[安装]"
    echo "  role:          ${SIM_ROLE}"
    echo "  实际节点数:    $(cluster_has_node1 && echo 2 || echo 1)"
    echo "  ograc_home:   ${OGRAC_HOME}"
    echo "  ogracd:       ${INSTALL_BIN}"
    echo "  cms:          ${CMS_BIN}"
    echo "  dss:          ${DSS_HOME}/bin/dssserver"
    echo ""
    echo "[运行时]"
    echo "  数据目录:     ${OGDB_DATA}"
    echo "  配置文件:     ${OGRA_CD_INI}"
    echo "  运行日志:     ${OGLOG}"
    echo "  部署日志:     ${DEPLOY_LOG}"
    echo "  sys 密码:     ${SYS_PW_FILE}"
    echo ""
    echo "[connector]"
    echo "  action 目录:  ${ACTION_DIR}"
    echo "  配置文件:      ${ACTION_DIR}/${CONFIG_FILE}"
    echo ""
    echo "[LUN 设备]"
    node_lun_devices 0
    echo "  node0 (vg1/vg2/vg3/gcc): ${NODE_LUN_DEVS[*]}"
    node_lun_devices 1
    echo "  node1 (vg1/vg2/vg3/gcc): ${NODE_LUN_DEVS[*]}"
    echo ""
    echo "[端口分配]"
    echo "  node0: cms=${NODE0_CMS_PORT} dss=${NODE0_DSS_PORT} ograc=${NODE0_OGRAC_PORT} interconnect=${NODE0_INTERCONNECT_PORT}"
    echo "  node1: cms=${NODE1_CMS_PORT} dss=${NODE1_DSS_PORT} ograc=${NODE1_OGRAC_PORT} interconnect=${NODE1_INTERCONNECT_PORT}"
    echo ""
    echo "[常用操作]"
    echo "  初始化:   ./ograc_sim.sh init"
    echo "  编译:     ./ograc_sim.sh make debug|release"
    echo "  部署:     ./ograc_sim.sh install [debug|release]"
    echo "  启动:     ./ograc_sim.sh start"
    echo "  停止:     ./ograc_sim.sh stop"
    echo "  状态:     ./ograc_sim.sh status"
    echo "  清理:     ./ograc_sim.sh clean"
    echo "  日志:     ./ograc_sim.sh log 50"
    echo "  SQL登录:  su - ${OGUSER} → login1 / login2（ogsql=login1）"
    echo "  DSS命令:  dsscmd（自动设置 DSS_HOME）"
    echo "  CMS命令:  cms stat -server 0 / cms node -list（自动设置 CMS_HOME）"
    echo "  TPCC:     ./ograc_sim.sh tpcc-init|tpcc-load|tpcc-run|tpcc-status|tpcc-stop"
}

show_help() {
    cat << EOF
oGRAC 模拟环境一体化脚本（多实例）

用法:
  sudo bash $0 [-i INSTANCE_ID] <command> [args]

实例 ID: {user}_{mmddHHMM}，目录 /home/\$USER/ogracsim/<ID>/
选实例: -i ID | 环境变量 INSTANCE_ID | 默认 .current

【宿主机 · 环境】
  create              新建实例（LUN + 镜像 + 容器），不覆盖已有
  rebuild             强制重建镜像并重启当前实例容器
  enter               进入当前实例容器
  ct-list             列出全部实例
  ct-start            启动当前实例容器
  ct-stop             停止当前实例容器
  ct-clean [-i ID]    清理指定/当前实例
  ct-clean --all      清理本用户全部实例
  ct-status           查看当前实例宿主机状态

【集群 · 容器内或宿主机转发】
  init / make / install / start / stop / restart / clean / status
  sql / verify / log / info / deploy
  tpcc-init/load/run/status/stop/clean
  login1 / login2     交互 ogsql（节点1 / 节点2）
  dsscmd               DSS 命令（自动设置 DSS_HOME）

【备集群 · SIM_ROLE=standby（实际节点数可选 1/2，独立 CMS）】
  create standby [1|2]  新建备集群实例，默认实际部署 1 个节点
  create standby --nodes 2  新建实际双节点备集群
  standby-start       首次进入 BUILD 准备态；已构建时启动全部实际节点
  standby-build       准备态下执行 BUILD STANDBY DATABASE（必须先 standby-start）
                      双节点 BUILD 完成后自动启用 P0 -> S0、P1 -> S1 的 1:1 流复制
  verify-build        全链路验证（主集群 up + 备集群 BUILD 收尾字段）

【编译类型】
  make                    使用上次类型（默认 debug；debug 增量，release 全量）
  make debug              全量 Debug 编译并生成 Debug package
  make release            全量 Release 编译并生成 Release package
  make [debug|release] rebuild
                          指定类型全量编译并生成对应 package
  install [debug|release] 按类型安装 package；不指定时使用上次编译类型

示例:
  sudo bash docker/lun-sim/ograc_sim.sh create
  sudo bash docker/lun-sim/ograc_sim.sh ct-list
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 install
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 install release
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 start
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 verify
  sudo bash docker/lun-sim/ograc_sim.sh create standby       # 单节点备集群
  sudo bash docker/lun-sim/ograc_sim.sh create standby 2     # 双节点备集群
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 install
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 standby-start
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 standby-build
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 verify-build
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 tpcc-init /path/to/tpcc
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 tpcc-load
  sudo bash docker/lun-sim/ograc_sim.sh -i zhangzq_08051005 tpcc-run
  # 容器内 su - ograc 后: login1 / login2 / ogsql
EOF
}

# 解析全局 -i / --instance / --all
parse_global_args() {
    local out=()
    while [ $# -gt 0 ]; do
        case "$1" in
            -i|--instance)
                [ $# -ge 2 ] || die "-i 需要 INSTANCE_ID"
                CLI_INSTANCE_ID="$2"
                shift 2
                ;;
            --all)
                CLEAN_ALL=1
                shift
                ;;
            *)
                out+=("$1")
                shift
                ;;
        esac
    done
    if [ ${#out[@]} -gt 0 ]; then
        PREV_ARGS=("${out[@]}")
    else
        PREV_ARGS=()
    fi
}

main() {
    [ $# -lt 1 ] && { show_help; exit 0; }
    parse_global_args "$@"
    set -- "${PREV_ARGS[@]+"${PREV_ARGS[@]}"}"
    [ $# -lt 1 ] && { show_help; exit 0; }

    local cmd="$1"
    shift || true

    case "${cmd}" in
        --locked-run)
            # Re-enter this script under the lock held by run_instance_locked
            # to run a mutating function.  Hidden from users; the environment
            # (INSTANCE_ID/SIM_ROLE/...) is injected by the outer docker exec,
            # so here we only complete instance path resolution and LUN
            # device discovery.
            resolve_instance
            check_container 1
            "$@" || exit $?
            ;;
        -h|--help|help)
            show_help
            return 0
            ;;
        create)
            require_host_root create
            do_create_instance "$@"
            ;;
        rebuild)
            require_host_root rebuild
            resolve_instance
            FORCE_REBUILD=1
            stop_container
            build_image
            start_container
            ;;
        enter)
            require_host_root enter
            resolve_instance
            enter_container
            ;;
        ct-list|list)
            require_host_root ct-list
            ct_list
            ;;
        ct-start|container-start)
            require_host_root ct-start
            resolve_instance
            start_container
            ;;
        ct-stop|container-stop)
            require_host_root ct-stop
            resolve_instance
            stop_container
            ;;
        ct-clean|env-clean)
            require_host_root ct-clean
            if [ "${CLEAN_ALL}" = "1" ]; then
                local id
                for id in $(list_instance_ids); do
                    CLI_INSTANCE_ID="${id}"
                    resolve_instance
                    clean_instance_luns
                done
                # legacy 扁平
                if [ -d "${SIM_ROOT}/install" ] || [ -d "${SIM_ROOT}/lundisks" ]; then
                    log "清理 legacy 扁平目录内容"
                    rm -rf "${SIM_ROOT}/install" "${SIM_ROOT}/lundisks" \
                           "${SIM_ROOT}/dbdata" "${SIM_ROOT}/dbdata1" 2>/dev/null || true
                fi
                while read -r c; do
                    [ -n "$c" ] || continue
                    docker rm -f "$c" 2>/dev/null || true
                done < <(docker ps -a --format '{{.Names}}' | grep -E '^ograc-sim-' || true)
                # 清扫历史残留 backstore（无实例对应，纯占磁盘）
                purge_stale_backstores
                log "全部实例已清理"
            else
                resolve_instance
                clean_instance_luns
            fi
            ;;
        ct-status|env-status)
            require_host_root ct-status
            resolve_instance
            show_status
            ;;
        init|make|install|start|stop|restart|clean|status|sql|verify|log|info|login1|login2|deploy|standby-start|standby-build|verify-build|tpcc-init|tpcc-load|tpcc-run|tpcc-status|tpcc-stop|tpcc-clean)
            if in_ograc_sim; then
                # 容器内确保路径已设
                if [ -z "${OGRAC_SIM_BASE:-}" ] || [ ! -d "${OGRAC_SIM_BASE}" ]; then
                    die "容器内 OGRAC_SIM_BASE 无效"
                fi
                case "${cmd}" in
                    init)
                        check_container 0
                        do_init || exit $?
                        ;;
                    make)
                        check_container 0
                        do_make "$@" || exit $?
                        ;;
                    install)
                        # install 自身会解压按类型选定的 package，此时尚无 connector
                        check_container 0
                        do_install "$@" || exit $?
                        ;;
                    login1)
                        check_container 1
                        do_login 0 || exit $?
                        ;;
                    login2)
                        check_container 1
                        do_login 1 || exit $?
                        ;;
                    tpcc-init)
                        check_container 0
                        do_tpcc_init "$@" || exit $?
                        ;;
                    start|stop|restart|clean|status|sql|verify|log|info|deploy|standby-start|standby-build|verify-build|tpcc-load|tpcc-run|tpcc-status|tpcc-stop|tpcc-clean)
                        check_container 1
                        case "${cmd}" in
                            start)    run_instance_locked do_start || exit $? ;;
                            stop)     run_instance_locked do_stop "${1:-}" || exit $? ;;
                            restart)  run_instance_locked do_restart || exit $? ;;
                            clean)    run_instance_locked do_clean || exit $? ;;
                            status)   do_status || exit $? ;;
                            sql)      do_sql "$@" || exit $? ;;
                            verify)   do_verify || exit $? ;;
                            log)      do_log "${1:-0}" "${2:-50}" || exit $? ;;
                            info)     do_info || exit $? ;;
                            deploy)   run_instance_locked do_deploy || exit $? ;;
                            standby-start)  run_instance_locked do_standby_start || exit $? ;;
                            standby-build)  run_instance_locked do_standby_build || exit $? ;;
                            verify-build)   run_instance_locked do_verify_build || exit $? ;;
                            tpcc-load)       do_tpcc_load "$@" || exit $? ;;
                            tpcc-run)        do_tpcc_run "$@" || exit $? ;;
                            tpcc-status)     do_tpcc_status || exit $? ;;
                            tpcc-stop)       do_tpcc_stop || exit $? ;;
                            tpcc-clean)      do_tpcc_clean || exit $? ;;
                        esac
                        ;;
                esac
            else
                case "${cmd}" in
                    tpcc-init)
                        docker_exec_tpcc_init "$@" || exit $?
                        ;;
                    login1|login2)
                        docker_exec_login "${cmd}" "$@" || exit $?
                        ;;
                    *)
                        docker_exec_cluster "${cmd}" "$@" || exit $?
                        ;;
                esac
            fi
            ;;
        *)
            err "未知命令: ${cmd}"
            show_help
            exit 1
            ;;
    esac
}

main "$@"

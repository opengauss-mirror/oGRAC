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

# oGRAC Node VIP control script for CMS resource type=vip (vip0/vip1/...)
# CMS resource control script (DSS/DB-style). Register with:
#   cms res -add vipN -type vip -attr "script=.../vipN_contrl.sh,...,RESTART_TIMES=3"
# Empty script= still falls back to built-in C bind in cms_vip.c.
# Usage: vip_contrl.sh -start|-stop|-stop_force|-check node_id
# RES_KEY (vip0/vip1/...) should be set by wrapper or environment.
# CMS judges success only when stdout contains RES_SUCCESS.
#
# Singleton: on -start, stop this RES_KEY on all peer nodes first
# so a VIP address never stays bound on two hosts after relocate/manual start.
#
# Active switch (cms res -stop/-start on HOME): sync this node's LSNR_ADDR.
#   -start on HOME: ALTER SYSTEM ADD LSNR_ADDR <vip> (VIP must already be on NIC)
#   -stop  on HOME: ALTER SYSTEM DELETE LSNR_ADDR <vip> before addr del
# Drift/failover onto a non-HOME node does NOT add this VIP into that node's LSNR.

source ~/.bashrc 2>/dev/null || true

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
CMS_SERVICE_DIR=$(dirname "${SCRIPT_DIR}")
CMS_HOME_DIR=${CMS_HOME:-$(dirname "${CMS_SERVICE_DIR}")}
# Install layout: $CMS_HOME/service/bin/cms (not $CMS_HOME/bin/cms).
if [ -x "${SCRIPT_DIR}/cms" ]; then
    CMS_BIN="${SCRIPT_DIR}/cms"
elif [ -x "${CMS_HOME_DIR}/service/bin/cms" ]; then
    CMS_BIN="${CMS_HOME_DIR}/service/bin/cms"
else
    CMS_BIN="${CMS_HOME_DIR}/bin/cms"
fi

# Always use cluster-wide vip.conf; resolve VIP from VIP_MAP by RES_KEY.
VIP_CONF="${CMS_HOME_DIR}/cfg/vip.conf"

# CmsStatus.log inherits CMS stderr; prefix wall-clock time for ops readability.
log_msg() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >&2
}

fail() {
    log_msg "$1"
    echo "RES_FAILED"
    exit 1
}

load_conf() {
    if [ ! -f "${VIP_CONF}" ]; then
        fail "VIP conf not found: ${VIP_CONF}"
    fi
    # Wrapper exports RES_KEY=vipN; shared vip.conf may also define RES_KEY=.
    # Keep caller key so node1's vip1 is not rewritten to vip0 from conf.
    local saved_res_key="${RES_KEY:-}"
    # shellcheck disable=SC1090
    source "${VIP_CONF}"
    if [ -n "${saved_res_key}" ]; then
        RES_KEY="${saved_res_key}"
    fi
    if [ -n "${RES_KEY}" ] && [ -n "${VIP_MAP}" ]; then
        # Override VIP from VIP_MAP when RES_KEY=vipN
        local idx="${RES_KEY#vip}"
        if [[ "${idx}" =~ ^[0-9]+$ ]]; then
            local entry
            entry=$(echo "${VIP_MAP}" | tr ',' '\n' | grep "^${idx}:" | head -n1)
            if [ -n "${entry}" ]; then
                VIP="${entry#*:}"
                HOME_NODE="${idx}"
            fi
        fi
    fi
    if [ -z "${VIP}" ] || [ -z "${NIC}" ] || [ -z "${NETMASK}" ]; then
        fail "VIP/NIC/NETMASK incomplete in ${VIP_CONF}"
    fi
}

ip_cmd() {
    if command -v ip >/dev/null 2>&1; then
        if [ "$(id -u)" -eq 0 ]; then
            ip "$@"
        else
            sudo -n ip "$@"
        fi
    else
        log_msg "ip command not found"
        return 1
    fi
}

arping_cmd() {
    if command -v arping >/dev/null 2>&1; then
        if [ "$(id -u)" -eq 0 ]; then
            arping "$@"
        else
            sudo -n arping "$@" 2>/dev/null || true
        fi
    fi
}

vip_present() {
    # Prefer scoped query (same as cms_vip.c) to avoid noisy iface listings.
    ip_cmd -4 -o addr show dev "${NIC}" to "${VIP}/32" 2>/dev/null | grep -q " ${VIP}/"
}

# Kernel/netlink can lag a tick after addr add; also covers brief races with peer-stop.
wait_vip_present() {
    local i
    for i in 1 2 3 4 5; do
        if vip_present; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

# Serialize local -start/-stop for the same RES_KEY so a cluster-wide stop cannot
# delete the address while -start is still binding / doing LSNR ADD.
acquire_res_lock() {
    local lock_dir lock_file
    lock_dir="${CMS_HOME_DIR}/tmp"
    mkdir -p "${lock_dir}" 2>/dev/null || lock_dir="/tmp"
    lock_file="${lock_dir}/ograc_${RES_KEY:-vip}.lock"
    exec 9>"${lock_file}" || fail "cannot open lock ${lock_file}"
    if ! flock -w 60 9; then
        fail "failed to acquire lock ${lock_file}"
    fi
}

# Cluster node ids for peer stop (VIP_MAP keys, else cms node -list).
list_cluster_nodes() {
    local ids="" n
    if [ -n "${VIP_MAP}" ]; then
        ids=$(echo "${VIP_MAP}" | tr ',' '\n' | while IFS= read -r line; do
            line=$(echo "${line}" | tr -d ' ')
            [ -z "${line}" ] && continue
            echo "${line%%:*}"
        done)
    fi
    if [ -z "${ids}" ] && [ -x "${CMS_BIN}" ]; then
        ids=$("${CMS_BIN}" node -list 2>/dev/null | awk '{
            for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/) { print $i; break }
        }')
    fi
    # uniq
    echo "${ids}" | tr ' ' '\n' | awk 'NF && !seen[$0]++'
}

local_node_id() {
    if [ -n "${NODE_ID_ARG}" ] && [[ "${NODE_ID_ARG}" =~ ^[0-9]+$ ]]; then
        echo "${NODE_ID_ARG}"
    else
        echo "${NODE_ID}"
    fi
}

# Stop RES_KEY on peer nodes (best-effort). Used by start (exclusive) and stop (sweep residual).
stop_peers() {
    local self_node peer keep_self="$1"
    if [ -z "${RES_KEY}" ] || [ ! -x "${CMS_BIN}" ]; then
        return 0
    fi
    if [ "${VIP_SKIP_PEER_STOP}" = "1" ]; then
        return 0
    fi
    self_node="$(local_node_id)"
    log_msg "VIP peer-stop ${RES_KEY} (local=${self_node}, keep_self=${keep_self})"
    for peer in $(list_cluster_nodes); do
        if [ "${keep_self}" = "1" ] && [ -n "${self_node}" ] && [ "${peer}" = "${self_node}" ]; then
            continue
        fi
        # Bound cms CLI so uninstall/clean cannot hang on a dead peer.
        timeout 15 env VIP_SKIP_PEER_STOP=1 "${CMS_BIN}" res -stop "${RES_KEY}" -node "${peer}" \
            >/dev/null 2>&1 || true
    done
}

# Clear peers before bind so only this node holds the VIP.
ensure_exclusive() {
    stop_peers 1
}

# True when this machine is the HOME of the VIP being controlled (vipN -> HOME_NODE=N).
is_home_node() {
    local self
    self="$(local_node_id)"
    [ -n "${HOME_NODE}" ] && [ -n "${self}" ] && [ "${self}" = "${HOME_NODE}" ]
}

resolve_ogdb_data() {
    local ograc_home install_root cand
    if [ -n "${OGDB_DATA}" ] && [ -f "${OGDB_DATA}/cfg/ogracd.ini" ]; then
        echo "${OGDB_DATA}"
        return 0
    fi
    ograc_home="$(dirname "${CMS_HOME_DIR}")"
    install_root="$(dirname "${ograc_home}")"
    for cand in \
        "${install_root}/dbdata/local/ograc/tmp/data" \
        "${ograc_home}/data" \
        "${HOME}/ograc/data"; do
        if [ -f "${cand}/cfg/ogracd.ini" ]; then
            echo "${cand}"
            return 0
        fi
    done
    return 1
}

resolve_ogsql() {
    local ograc_home
    if [ -n "${OGDB_HOME}" ] && [ -x "${OGDB_HOME}/bin/ogsql" ]; then
        echo "${OGDB_HOME}/bin/ogsql"
        return 0
    fi
    ograc_home="$(dirname "${CMS_HOME_DIR}")"
    if [ -x "${ograc_home}/ograc/server/bin/ogsql" ]; then
        echo "${ograc_home}/ograc/server/bin/ogsql"
        return 0
    fi
    if command -v ogsql >/dev/null 2>&1; then
        command -v ogsql
        return 0
    fi
    return 1
}

ini_lsnr_list() {
    local ini="$1"
    [ -f "${ini}" ] || return 1
    # Strip quotes/spaces from LSNR_ADDR = a,b,c
    sed -n 's/^[[:space:]]*LSNR_ADDR[[:space:]]*=[[:space:]]*//p' "${ini}" | head -n1 | tr -d " \"'"
}

ini_add_lsnr_ip() {
    local ini="$1" ip="$2" cur val
    [ -f "${ini}" ] || return 1
    cur="$(ini_lsnr_list "${ini}")"
    if [ -n "${cur}" ] && echo ",${cur}," | grep -q ",${ip},"; then
        return 0
    fi
    if [ -z "${cur}" ]; then
        val="${ip}"
    else
        val="${cur},${ip}"
    fi
    sed -i "s|^[[:space:]]*LSNR_ADDR[[:space:]]*=.*|LSNR_ADDR = ${val}|" "${ini}"
}

ini_del_lsnr_ip() {
    local ini="$1" ip="$2" cur val
    [ -f "${ini}" ] || return 1
    cur="$(ini_lsnr_list "${ini}")"
    [ -n "${cur}" ] || return 0
    if ! echo ",${cur}," | grep -q ",${ip},"; then
        return 0
    fi
    val=$(echo "${cur}" | tr ',' '\n' | awk -v ip="${ip}" 'NF && $0 != ip' | paste -sd, -)
    [ -n "${val}" ] || return 1
    sed -i "s|^[[:space:]]*LSNR_ADDR[[:space:]]*=.*|LSNR_ADDR = ${val}|" "${ini}"
}

# Best-effort ALTER SYSTEM ADD|DELETE LSNR_ADDR. Falls back to editing ogracd.ini.
# Never fails the VIP resource action itself.
run_alter_lsnr() {
    local action="$1"
    local data ogsql sql out rc=0
    data="$(resolve_ogdb_data)" || {
        log_msg "VIP LSNR ${action}: OGDB_DATA not found, skip"
        return 1
    }
    ogsql="$(resolve_ogsql)" || {
        log_msg "VIP LSNR ${action}: ogsql not found, skip"
        return 1
    }
    sql="ALTER SYSTEM ${action} LSNR_ADDR '${VIP}';"
    out=$("${ogsql}" / as sysdba -q -D "${data}" -c "${sql}" 2>&1) || rc=$?
    if [ "${rc}" -eq 0 ]; then
        log_msg "VIP LSNR ${action} ${VIP} ok"
        return 0
    fi
    # Idempotent: ADD when already listed / DELETE when already gone.
    case "${action}" in
        ADD)
            if echo "${out}" | grep -qiE 'already exists|object exists'; then
                log_msg "VIP LSNR ADD ${VIP}: already present"
                return 0
            fi
            ;;
        DELETE)
            if echo "${out}" | grep -qiE 'object not exists|does not exist'; then
                log_msg "VIP LSNR DELETE ${VIP}: already absent"
                return 0
            fi
            ;;
    esac
    log_msg "VIP LSNR ${action} ${VIP} failed: ${out}"
    return 1
}

# HOME start: ensure local LSNR listens on this VIP (runtime + ini).
home_lsnr_on_start() {
    local data ini
    is_home_node || return 0
    if run_alter_lsnr ADD; then
        return 0
    fi
    data="$(resolve_ogdb_data)" || return 0
    ini="${data}/cfg/ogracd.ini"
    if ini_add_lsnr_ip "${ini}" "${VIP}"; then
        log_msg "VIP LSNR ADD fallback: persisted ${VIP} into ${ini}"
    fi
}

# HOME stop: drop this VIP from local LSNR before unbinding the address.
home_lsnr_on_stop() {
    local data ini
    is_home_node || return 0
    if run_alter_lsnr DELETE; then
        return 0
    fi
    data="$(resolve_ogdb_data)" || return 0
    ini="${data}/cfg/ogracd.ini"
    if ini_del_lsnr_ip "${ini}" "${VIP}"; then
        log_msg "VIP LSNR DELETE fallback: removed ${VIP} from ${ini}"
    fi
}

# RUN_NODE of RES_KEY from cms stat (empty if unknown).
cms_run_node_of_res() {
    local name="$1"
    [ -x "${CMS_BIN}" ] || return 0
    # ROLE column may be empty -> HOME/RUN shift; take field just before LAST_CHECK date.
    "${CMS_BIN}" stat 2>/dev/null | awk -v name="${name}" '
        tolower($2) == tolower(name) {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/) {
                    if (i >= 2) print $(i - 1)
                    exit
                }
            }
        }
    '
}

do_check() {
    load_conf
    # Local address only — same contract as cms_vip_do_check(). Soft-SUCCESS on
    # non-home / held-elsewhere without a local IP left peer STAT=ONLINE and made
    # `cms res -start -node <peer>` short-circuit while the VIP stayed unbound.
    if vip_present; then
        echo "RES_SUCCESS"
        exit 0
    fi
    fail "VIP ${VIP} not present on ${NIC}"
}

do_start() {
    local add_rc=0
    load_conf
    acquire_res_lock
    ensure_exclusive
    if vip_present; then
        arping_cmd -w 1 -A -I "${NIC}" "${VIP}" >/dev/null 2>&1 || true
        # Active start on HOME: ensure LSNR_ADDR has this VIP.
        home_lsnr_on_start
        echo "RES_SUCCESS"
        exit 0
    fi
    # exit 0 = added; exit 2 = already exists. Still verify present (with one re-add)
    # so we never report SUCCESS while a raced stop has already deleted the address.
    ip_cmd addr add "${VIP}/${NETMASK}" dev "${NIC}" || add_rc=$?
    if [ "${add_rc}" -ne 0 ] && [ "${add_rc}" -ne 2 ]; then
        if wait_vip_present; then
            log_msg "VIP ${VIP} already on ${NIC} after addr add rc=${add_rc}"
        else
            fail "failed to add ${VIP}/${NETMASK} on ${NIC} (rc=${add_rc})"
        fi
    elif [ "${add_rc}" -eq 2 ]; then
        log_msg "VIP ${VIP} already on ${NIC} (addr add rc=2)"
    fi
    if ! wait_vip_present; then
        log_msg "VIP ${VIP} not visible after addr add rc=${add_rc}, retry once"
        add_rc=0
        ip_cmd addr add "${VIP}/${NETMASK}" dev "${NIC}" || add_rc=$?
        if ! wait_vip_present; then
            fail "VIP ${VIP} not visible on ${NIC} after addr add"
        fi
    fi
    arping_cmd -w 1 -A -I "${NIC}" "${VIP}" >/dev/null 2>&1 || true
    home_lsnr_on_start
    # Final guard: LSNR/SQL can take seconds; a raced local stop must not leave us
    # reporting SUCCESS with the address already gone.
    if ! vip_present; then
        log_msg "VIP ${VIP} missing after LSNR, re-add before success"
        add_rc=0
        ip_cmd addr add "${VIP}/${NETMASK}" dev "${NIC}" || add_rc=$?
        if ! wait_vip_present; then
            fail "VIP ${VIP} not present on ${NIC} at end of start (rc=${add_rc})"
        fi
        arping_cmd -w 1 -A -I "${NIC}" "${VIP}" >/dev/null 2>&1 || true
    fi
    echo "RES_SUCCESS"
    exit 0
}

do_stop() {
    load_conf
    acquire_res_lock
    # Active stop on HOME: remove VIP from LSNR before addr del (non-HOME: no-op).
    home_lsnr_on_stop
    # Only unbind locally. Peer sweep belongs in -start (ensure_exclusive);
    # stop_peers here tore down the real holder when CMS/scripts stopped a non-holder.
    if vip_present; then
        if ! ip_cmd addr del "${VIP}/${NETMASK}" dev "${NIC}"; then
            fail "failed to del ${VIP}/${NETMASK} on ${NIC}"
        fi
    fi
    echo "RES_SUCCESS"
    exit 0
}

usage() {
    echo "Usage: $0 -start|-stop|-stop_force|-check node_id"
}

PARM=$1
NODE_ID_ARG=$2

case "${PARM}" in
    -start)
        do_start
        ;;
    -stop|-stop_force)
        do_stop
        ;;
    -check)
        do_check
        ;;
    *)
        usage
        fail "unknown action: ${PARM}"
        ;;
esac

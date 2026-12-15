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

# oGRAC SCAN VIP control script for CMS resource type=scanvip (scanvip0/1/2)
# DEPRECATED: CMS now implements SCANVIP start/stop/check in C (cms_vip.c).
# CMS resource control script (DSS/DB-style). Register with:
#   cms res -add scanvipN -type scanvip -attr "script=.../scanvipN_contrl.sh,...,RESTART_TIMES=3"
# Empty script= still falls back to built-in C bind in cms_vip.c.
# Usage: scanvip_contrl.sh -start|-stop|-stop_force|-check node_id
# RES_KEY (scanvip0/...) set by wrapper. Success iff stdout contains RES_SUCCESS.
#
# Singleton: on -start, stop this RES_KEY on peer CMS nodes first.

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

# Always use cluster-wide scan.conf; resolve VIP from SCAN_VIP_MAP by RES_KEY.
SCAN_CONF="${CMS_HOME_DIR}/cfg/scan.conf"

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
    if [ ! -f "${SCAN_CONF}" ]; then
        fail "SCAN conf not found: ${SCAN_CONF}"
    fi
    # Wrapper/CMS exports RES_KEY=scanvipN; scan.conf also has RES_KEY= (often scanvip0).
    # Preserve caller key so sourcing the shared conf cannot collapse all SCAN VIPs to .14.
    local saved_res_key="${RES_KEY:-}"
    # shellcheck disable=SC1090
    source "${SCAN_CONF}"
    if [ -n "${saved_res_key}" ]; then
        RES_KEY="${saved_res_key}"
    fi
    if [ -n "${RES_KEY}" ] && [ -n "${SCAN_VIP_MAP}" ]; then
        local idx="${RES_KEY#scanvip}"
        if [[ "${idx}" =~ ^[0-9]+$ ]]; then
            local entry
            entry=$(echo "${SCAN_VIP_MAP}" | tr ',' '\n' | grep "^${idx}:" | head -n1)
            if [ -n "${entry}" ]; then
                VIP="${entry#*:}"
            fi
        fi
    fi
    VIP="${VIP:-${SCAN_VIP}}"
    if [ -z "${VIP}" ] || [ -z "${NIC}" ] || [ -z "${NETMASK}" ]; then
        fail "VIP/NIC/NETMASK incomplete in ${SCAN_CONF}"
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

# Serialize local -start/-stop for the same RES_KEY (see vip_contrl.sh).
acquire_res_lock() {
    local lock_dir lock_file
    lock_dir="${CMS_HOME_DIR}/tmp"
    mkdir -p "${lock_dir}" 2>/dev/null || lock_dir="/tmp"
    lock_file="${lock_dir}/ograc_${RES_KEY:-scanvip}.lock"
    exec 9>"${lock_file}" || fail "cannot open lock ${lock_file}"
    if ! flock -w 60 9; then
        fail "failed to acquire lock ${lock_file}"
    fi
}

# Peer CMS node ids: prefer vip.conf VIP_MAP, else cms node -list, else NODE_ID in scan.conf.
list_cluster_nodes() {
    local ids="" map_line
    if [ -f "${CMS_HOME_DIR}/cfg/vip.conf" ]; then
        map_line=$(grep -E '^VIP_MAP=' "${CMS_HOME_DIR}/cfg/vip.conf" 2>/dev/null | head -n1 | cut -d= -f2-)
        if [ -n "${map_line}" ]; then
            ids=$(echo "${map_line}" | tr ',' '\n' | while IFS= read -r line; do
                line=$(echo "${line}" | tr -d ' ')
                [ -z "${line}" ] && continue
                echo "${line%%:*}"
            done)
        fi
    fi
    if [ -z "${ids}" ] && [ -x "${CMS_BIN}" ]; then
        ids=$("${CMS_BIN}" node -list 2>/dev/null | awk '{
            for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/) { print $i; break }
        }')
    fi
    if [ -z "${ids}" ] && [ -n "${NODE_ID}" ]; then
        ids="${NODE_ID}"
    fi
    echo "${ids}" | tr ' ' '\n' | awk 'NF && !seen[$0]++'
}

local_node_id() {
    if [ -n "${NODE_ID_ARG}" ] && [[ "${NODE_ID_ARG}" =~ ^[0-9]+$ ]]; then
        echo "${NODE_ID_ARG}"
    else
        echo "${NODE_ID}"
    fi
}

stop_peers() {
    local self_node peer keep_self="$1"
    if [ -z "${RES_KEY}" ] || [ ! -x "${CMS_BIN}" ]; then
        return 0
    fi
    if [ "${VIP_SKIP_PEER_STOP}" = "1" ]; then
        return 0
    fi
    self_node="$(local_node_id)"
    log_msg "SCAN VIP peer-stop ${RES_KEY} (local=${self_node}, keep_self=${keep_self})"
    for peer in $(list_cluster_nodes); do
        if [ "${keep_self}" = "1" ] && [ -n "${self_node}" ] && [ "${peer}" = "${self_node}" ]; then
            continue
        fi
        timeout 15 env VIP_SKIP_PEER_STOP=1 "${CMS_BIN}" res -stop "${RES_KEY}" -node "${peer}" \
            >/dev/null 2>&1 || true
    done
}

ensure_exclusive() {
    stop_peers 1
}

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
    fail "SCAN VIP ${VIP} not present on ${NIC}"
}

do_start() {
    local add_rc=0
    load_conf
    acquire_res_lock
    ensure_exclusive
    if vip_present; then
        arping_cmd -w 1 -A -I "${NIC}" "${VIP}" >/dev/null 2>&1 || true
        echo "RES_SUCCESS"
        exit 0
    fi
    ip_cmd addr add "${VIP}/${NETMASK}" dev "${NIC}" || add_rc=$?
    if [ "${add_rc}" -ne 0 ] && [ "${add_rc}" -ne 2 ]; then
        if wait_vip_present; then
            log_msg "SCAN VIP ${VIP} already on ${NIC} after addr add rc=${add_rc}"
        else
            fail "failed to add ${VIP}/${NETMASK} on ${NIC} (rc=${add_rc})"
        fi
    elif [ "${add_rc}" -eq 2 ]; then
        log_msg "SCAN VIP ${VIP} already on ${NIC} (addr add rc=2)"
    fi
    if ! wait_vip_present; then
        log_msg "SCAN VIP ${VIP} not visible after addr add rc=${add_rc}, retry once"
        add_rc=0
        ip_cmd addr add "${VIP}/${NETMASK}" dev "${NIC}" || add_rc=$?
        if ! wait_vip_present; then
            fail "SCAN VIP ${VIP} not visible on ${NIC} after addr add"
        fi
    fi
    arping_cmd -w 1 -A -I "${NIC}" "${VIP}" >/dev/null 2>&1 || true
    if ! vip_present; then
        log_msg "SCAN VIP ${VIP} missing before success, re-add"
        add_rc=0
        ip_cmd addr add "${VIP}/${NETMASK}" dev "${NIC}" || add_rc=$?
        if ! wait_vip_present; then
            fail "SCAN VIP ${VIP} not present on ${NIC} at end of start (rc=${add_rc})"
        fi
        arping_cmd -w 1 -A -I "${NIC}" "${VIP}" >/dev/null 2>&1 || true
    fi
    echo "RES_SUCCESS"
    exit 0
}

do_stop() {
    load_conf
    acquire_res_lock
    # Only unbind locally. Do not cms-stop peers here: a stop on a non-holder
    # (e.g. node1 cleanup) used to tear down the real holder on node0 via stop_peers.
    # Exclusive placement is enforced on -start (ensure_exclusive).
    if vip_present; then
        if ! ip_cmd addr del "${VIP}/${NETMASK}" dev "${NIC}"; then
            fail "failed to del ${VIP}/${NETMASK} on ${NIC}"
        fi
    fi
    echo "RES_SUCCESS"
    exit 0
}

PARM=$1
NODE_ID_ARG=$2

case "${PARM}" in
    -start) do_start ;;
    -stop|-stop_force) do_stop ;;
    -check) do_check ;;
    *)
        log_msg "Usage: $0 -start|-stop|-stop_force|-check node_id"
        fail "unknown action: ${PARM}"
        ;;
esac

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

# Start/stop oGRAC VIP failover daemon (master/reformer decides relocate).
# Usage: vip_failoverd.sh {start|stop|status|restart}

set -euo pipefail

CMS_HOME="${CMS_HOME:-}"
if [[ -z "${CMS_HOME}" ]]; then
  echo "CMS_HOME not set" >&2
  exit 1
fi

BIN_DIR="$(cd "$(dirname "$0")" && pwd)"
PY="${BIN_DIR}/vip_failover.py"
PID_FILE="${CMS_HOME}/cfg/vip_failoverd.pid"
LOG_FILE="${CMS_HOME}/log/vip_failoverd.log"
# Fixed in code (was conf FAILOVER_INTERVAL_SEC); do not tune via env/conf.
INTERVAL=1

mkdir -p "$(dirname "${LOG_FILE}")" "$(dirname "${PID_FILE}")"

_is_running() {
  if [[ -f "${PID_FILE}" ]]; then
    local pid
    pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

_start() {
  if [[ ! -f "${PY}" ]]; then
    echo "vip_failover.py not found: ${PY}" >&2
    exit 1
  fi
  if _is_running; then
    echo "vip_failoverd already running pid=$(cat "${PID_FILE}")"
    return 0
  fi
  # -u / PYTHONUNBUFFERED: otherwise print() stays fully buffered under nohup
  # and the log looks empty while the daemon still force-clears VIPs.
  nohup env PYTHONUNBUFFERED=1 python3 -u "${PY}" --cms-home "${CMS_HOME}" --loop "${INTERVAL}" \
    >>"${LOG_FILE}" 2>&1 &
  echo $! >"${PID_FILE}"
  echo "vip_failoverd started pid=$(cat "${PID_FILE}") log=${LOG_FILE}"
}

_stop() {
  if ! _is_running; then
    rm -f "${PID_FILE}"
    echo "vip_failoverd not running"
    return 0
  fi
  local pid
  pid="$(cat "${PID_FILE}")"
  kill "${pid}" 2>/dev/null || true
  sleep 1
  kill -9 "${pid}" 2>/dev/null || true
  rm -f "${PID_FILE}"
  echo "vip_failoverd stopped"
}

_status() {
  if _is_running; then
    echo "vip_failoverd running pid=$(cat "${PID_FILE}")"
    return 0
  fi
  echo "vip_failoverd not running"
  return 1
}

case "${1:-}" in
  start) _start ;;
  stop) _stop ;;
  restart) _stop; _start ;;
  status) _status ;;
  *)
    echo "Usage: $0 {start|stop|status|restart}" >&2
    exit 1
    ;;
esac

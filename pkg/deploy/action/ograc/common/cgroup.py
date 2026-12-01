#!/usr/bin/env python3
# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# oGRAC is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
# EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
# MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.

"""oGRAC cgroup management."""

import os
import re

from config import cfg
from log_config import get_logger
from utils import exec_popen

LOG = get_logger()

CGROUP_ROOT = "/sys/fs/cgroup"


def _is_cgroup_v2(path: str = None) -> bool:
    """Detect cgroup v2 by the unified-hierarchy control files.

    Always check the root hierarchy unless a specific path is given.
    A freshly created leaf directory has cgroup.procs on both v1 and v2,
    so checking the leaf alone leads to false positives.
    """
    check_path = path or CGROUP_ROOT
    return os.path.isfile(os.path.join(check_path, "cgroup.controllers"))


def _procs_file(path: str) -> str:
    """Process attach file: tasks (cgroup v1) or cgroup.procs (cgroup v2)."""
    return os.path.join(path, "cgroup.procs" if _is_cgroup_v2(path) else "tasks")


def _enable_v2_memory_controller(path: str) -> bool:
    """Best-effort enable of +memory along the ancestor chain so that
    memory.max appears in path; returns whether memory.max is available."""
    if not path.startswith(CGROUP_ROOT + "/"):
        return False
    parts = os.path.relpath(path, CGROUP_ROOT).split(os.sep)
    chain = [CGROUP_ROOT]
    cur = CGROUP_ROOT
    for part in parts[:-1]:
        cur = os.path.join(cur, part)
        chain.append(cur)
    for cgroup_dir in chain:
        try:
            with open(os.path.join(cgroup_dir, "cgroup.subtree_control"),
                      "w", encoding="utf-8") as f:
                f.write("+memory")
        except OSError as e:
            LOG.warning(f"enable +memory on {cgroup_dir} failed: {e}")
    return os.path.isfile(os.path.join(path, "memory.max"))


def ensure_cgroup_dir():
    path = cfg.paths.instance.cgroup_memory_path
    if os.path.isdir(path):
        try:
            os.rmdir(path)
        except OSError:
            pass
    os.makedirs(path, exist_ok=True)
    if _is_cgroup_v2():
        _enable_v2_memory_controller(path)
    LOG.info(f"cgroup dir ensured: {path} (v{'2' if _is_cgroup_v2() else '1'})")
    return path


def remove_cgroup_dir():
    path = cfg.paths.instance.cgroup_memory_path
    if os.path.isdir(path):
        try:
            os.rmdir(path)
        except OSError as e:
            LOG.warning(f"remove cgroup dir failed (maybe not empty): {e}")
    LOG.info("ogracd cgroup config is removed.")


def _resolve_uid(user: str) -> str:
    """Convert username to UID string; return as-is if already numeric or lookup fails."""
    if user.isdigit():
        return user
    try:
        import pwd as _pwd
        return str(_pwd.getpwnam(user).pw_uid)
    except (KeyError, ImportError):
        return ""


def list_ogracd_pids(data_path: str, user: str = ""):
    """Find ogracd PIDs matching the given data directory."""
    escaped = re.escape(data_path)
    cmd = "ps -eo pid=,uid=,args= | grep '[o]gracd'"
    if user:
        uid = _resolve_uid(user)
        if uid:
            cmd += f" | awk '$2=={uid} {{print}}'"
    cmd += f" | grep -E -- '-D[[:space:]]+{escaped}([[:space:]]|$)' | awk '{{print $1}}'"
    rc, out, err = exec_popen(cmd, timeout=30)
    if rc not in (0, 1):
        LOG.error("Failed to list ogracd pid for %s: %s", data_path, err)
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


def attach_ogracd_pid(pid):
    """Write ogracd PIDs into the cgroup process file (tasks on v1, cgroup.procs on v2)."""
    path = cfg.paths.instance.cgroup_memory_path
    procs = _procs_file(path)
    pid_list = pid if isinstance(pid, (list, tuple)) else str(pid).split()
    success = True
    for single_pid in pid_list:
        try:
            with open(procs, "w", encoding="utf-8") as f:
                f.write(str(single_pid))
            LOG.info(f"ogracd pid : {single_pid} success")
        except OSError as e:
            LOG.warning(f"ogracd pid : {single_pid} failed: {e}")
            success = False
    return success


def set_memory_limit_mb(limit_mb: int):
    """Set cgroup memory limit (memory.limit_in_bytes on v1, memory.max on v2).

    Best-effort: any failure is logged and skipped instead of failing
    the whole action.
    """
    if limit_mb <= 0:
        return
    path = cfg.paths.instance.cgroup_memory_path
    bytes_val = int(limit_mb) * 1024 * 1024
    try:
        if _is_cgroup_v2():
            if not os.path.isfile(os.path.join(path, "memory.max")):
                _enable_v2_memory_controller(path)
            limit_file = os.path.join(path, "memory.max")
        else:
            limit_file = os.path.join(path, "memory.limit_in_bytes")
        with open(limit_file, "w", encoding="utf-8") as f:
            f.write(str(bytes_val))
        LOG.info(f"Set cgroup memory limit: {limit_mb}MB ({bytes_val} bytes)")
    except OSError as e:
        LOG.warning(f"set cgroup memory limit skipped: {e}")


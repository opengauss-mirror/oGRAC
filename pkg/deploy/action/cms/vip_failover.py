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
# -------------------------------------------------------------------------

"""
oGRAC Node VIP failover daemon (fail-fast placement).

Decision criterion: public_path_ok for each vipN's holder.
  - holder lost (CMS offline / not in member set) -> unhealthy
  - else: nic up + VIP on nic (local); remote holder: ping VIP address

Actions:
  - unhealthy -> start on survivor (home if healthy else min online), stop elsewhere
  - FAILBACK (always on, Node VIP): home recovered from outage and run!=home -> move back to home
  - TARGET_STAT=OFFLINE (manual cms res -stop): never auto-start; keep OFFLINE

Usage:
  python3 vip_failover.py                 # once
  python3 vip_failover.py --loop 1        # daemon (interval usually hardcoded)
  python3 vip_failover.py --loop 1 --force-decision   # skip master check

Only the CMS master (REFORMER; fallback smallest online id) issues migrate.

Node VIP timing is fixed in code (not conf-tunable):
  FAILOVER_INTERVAL_SEC / UNHEALTHY_THRESHOLD / REPAIR_INPLACE_THRESHOLD /
  FAILBACK_DELAY_SEC / FAILBACK_MAX_RETRY
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from typing import Dict, List, Optional, Set, Tuple

# Fixed Node VIP failover timing (no longer read from vip.conf / scan.conf).
_FAILOVER_INTERVAL_SEC = 1
# Full relocate (node/NIC down, remote unreachable): need consecutive fails to avoid flap.
_UNHEALTHY_THRESHOLD = 3
# In-place repair (VIP addr deleted but NIC/holder still healthy): low false-positive risk.
_REPAIR_INPLACE_THRESHOLD = 1
_FAILBACK_DELAY_SEC = 30
_FAILBACK_MAX_RETRY = 5


def _run(cmd: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-lc", f"source ~/.bashrc 2>/dev/null; {cmd}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
        timeout=timeout,
    )


def _run_argv(argv: List[str], timeout: int = 10) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
        timeout=timeout,
    )


def _truthy(val: str, default: bool = False) -> bool:
    if val is None or val == "":
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def _load_vip_conf(path: str) -> dict:
    data = {}
    with open(path, encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            data[k.strip()] = v.strip()
    return data


def _parse_map(raw: str) -> Dict[int, str]:
    mapping: Dict[int, str] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item or ":" not in item:
            continue
        idx, val = item.split(":", 1)
        try:
            mapping[int(idx)] = val.strip()
        except ValueError:
            continue
    return mapping


def _parse_int(val: str, default: int) -> int:
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return default


# ---------- CMS views ----------

def _online_nodes() -> Set[int]:
    """Nodes that currently host at least one ONLINE resource.

    Do NOT treat `cms stat -node` membership alone as liveness: during node0-only
    install, node1 is already listed but CMS/dss are not up yet. Using membership
    made SCAN rebalance target node1, stop locally (TARGET=OFFLINE), fail remote
    start, and leave scanvip stuck forever (TARGET=OFFLINE skips auto-start).
    """
    online: Set[int] = set()
    ret = _run("cms stat 2>/dev/null")
    for line in (ret.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        if parts[0].isdigit() and parts[2].upper() == "ONLINE":
            online.add(int(parts[0]))
    if online:
        return online
    # Last resort: cms stat -node lines that explicitly say ONLINE (legacy).
    ret = _run("cms stat -node 2>/dev/null")
    for line in (ret.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        low = line.lower()
        if "offline" in low or "down" in low:
            continue
        if "online" in low:
            online.add(int(parts[0]))
    return online


def _parse_vip_placement() -> Dict[str, Dict[str, Optional[int]]]:
    """
    From `cms stat`, parse vip*/scanvip* rows.
    Returns {
      'vip0': {'node': show_node, 'home': home, 'run': run, 'target': 'ONLINE'|'OFFLINE'|None},
      ...
    }
    Works with HOME_NODE/RUN_NODE/TARGET_STAT columns or legacy multi-row ONLINE.
    """
    ret = _run("cms stat 2>/dev/null")
    lines = (ret.stdout or "").splitlines()
    if not lines:
        return {}
    header = lines[0].upper().split()
    # TARGET_STAT is before optional ROLE, so whitespace split index is stable.
    idx_target = header.index("TARGET_STAT") if "TARGET_STAT" in header else -1
    out: Dict[str, Dict[str, Optional[int]]] = {}
    online_by_res: Dict[str, List[int]] = {}

    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 3:
            continue
        if not parts[0].isdigit():
            continue
        node_id = int(parts[0])
        name = parts[1].lower()
        if not (name.startswith("vip") or name.startswith("scanvip")):
            continue
        stat = parts[2].upper()
        home = None
        run = None
        target = None
        if idx_target >= 0 and idx_target < len(parts):
            target = parts[idx_target].upper()
        # ROLE may be empty -> HOME/RUN shift; take the two fields just before LAST_CHECK date.
        try:
            m = re.search(
                r"\b(?:scan)?vip\d*\b.*?(\d+|-)\s+(\d+|-)\s+\d{4}-\d{2}-\d{2}",
                line,
                re.I,
            )
            if m:
                hs, rs = m.group(1), m.group(2)
                home = None if hs == "-" else int(hs)
                run = None if rs == "-" else int(rs)
        except (ValueError, IndexError):
            pass
        rec = out.setdefault(
            name,
            {"node": None, "home": home, "run": run, "target": target, "stat": stat},
        )
        if home is not None:
            rec["home"] = home
        if run is not None:
            rec["run"] = run
        if target is not None:
            rec["target"] = target
        if stat:
            rec["stat"] = stat
        if stat == "ONLINE":
            online_by_res.setdefault(name, []).append(node_id)
            rec["node"] = node_id

    for name, nodes in online_by_res.items():
        if out[name].get("run") is None and len(nodes) == 1:
            out[name]["run"] = nodes[0]
    return out


def _target_offline(place: dict) -> bool:
    """True when admin set TARGET_STAT=OFFLINE (cms res -stop); do not auto-start."""
    t = place.get("target")
    return isinstance(t, str) and t.upper() == "OFFLINE"


def _fully_offline(place: dict) -> bool:
    """TARGET and STAT both OFFLINE — safe to strip residual IP (not mid-start)."""
    if not _target_offline(place):
        return False
    s = place.get("stat")
    return isinstance(s, str) and s.upper() == "OFFLINE"


def _res_exists(name: str) -> bool:
    ret = _run("cms res -list 2>/dev/null")
    for line in (ret.stdout or "").splitlines():
        cols = line.split()
        if cols and cols[0].lower() == name.lower():
            return True
    return False


def _local_is_decision_node(local_id: int, online: Set[int]) -> bool:
    """CMS master only: prefer REFORMER; fallback smallest online id."""
    ret = _run("cms stat 2>/dev/null")
    reformer_ids: Set[int] = set()
    for line in (ret.stdout or "").splitlines():
        if "REFORMER" not in line.upper():
            continue
        parts = line.split()
        if parts and parts[0].isdigit():
            reformer_ids.add(int(parts[0]))
    if reformer_ids:
        return local_id in reformer_ids
    if not online:
        return True
    return local_id == min(online)


# ---------- local network probes ----------

def _nic_ok(nic: str) -> bool:
    if not nic:
        return False
    oper = f"/sys/class/net/{nic}/operstate"
    carrier = f"/sys/class/net/{nic}/carrier"
    try:
        with open(oper, encoding="utf-8") as fp:
            state = fp.read().strip().lower()
        if state not in ("up",):
            return False
    except OSError:
        return False
    try:
        with open(carrier, encoding="utf-8") as fp:
            car = fp.read().strip()
        if car == "0":
            return False
    except OSError:
        pass
    return True


def _ip_bin() -> str:
    for p in ("/usr/sbin/ip", "/sbin/ip", "ip"):
        if p == "ip" or os.path.isfile(p):
            return p
    return "/usr/sbin/ip"


def _vip_on_nic(vip: str, nic: str) -> bool:
    # addr show is readable without root
    ret = _run_argv([_ip_bin(), "-o", "addr", "show", "dev", nic], timeout=5)
    if ret.returncode != 0:
        ret = _run(f"sudo -n {_ip_bin()} -o addr show dev {nic}", timeout=5)
    if ret.returncode != 0:
        return False
    return f" {vip}/" in (ret.stdout or "")


def _ping(target: str, nic: str = "", timeout_sec: int = 1) -> bool:
    if not target:
        return False
    cmd = ["ping", "-c", "1", "-W", str(timeout_sec)]
    if nic:
        cmd.extend(["-I", nic])
    cmd.append(target)
    try:
        ret = _run_argv(cmd, timeout=timeout_sec + 2)
        return ret.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _remote_vip_reachable(vip: str, nic: str = "") -> bool:
    """Can we reach the VIP address from here (public path)."""
    return _ping(vip, nic=nic)


# ---------- placement ----------

class FailoverState:
    def __init__(self):
        self.unhealthy_streak: Dict[str, int] = {}
        # FAILBACK: only when preferred home recovers from outage.
        self.home_was_down: Dict[str, bool] = {}
        self.home_recovered_at: Dict[str, float] = {}
        self.failback_attempts: Dict[str, int] = {}
        self.last_scan_move_at: Dict[str, float] = {}
        self.metrics: Dict[str, int] = {
            "failover": 0,
            "failback": 0,
            "scan_failover": 0,
            "scan_rebalance": 0,
            "probe_fail": 0,
            "vip_missing": 0,
            "vip_missing_rebind": 0,
            "nic_down": 0,
            "force_clear": 0,
            "dual_hold_clear": 0,
        }
        self.last_reason: Dict[str, str] = {}

    def note(self, res: str, unhealthy: bool, threshold: int) -> bool:
        if unhealthy:
            self.unhealthy_streak[res] = self.unhealthy_streak.get(res, 0) + 1
        else:
            self.unhealthy_streak[res] = 0
        return self.unhealthy_streak.get(res, 0) >= threshold

    def bump(self, key: str, res: str = "", reason: str = "") -> None:
        self.metrics[key] = self.metrics.get(key, 0) + 1
        if res and reason:
            self.last_reason[res] = reason

    def export(self, cms_home: str) -> None:
        import json

        path = os.path.join(cms_home, "log", "vip_metrics.json")
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            payload = {
                "ts": int(time.time()),
                "metrics": dict(self.metrics),
                "last_reason": dict(self.last_reason),
            }
            with open(path, "w", encoding="utf-8") as fp:
                json.dump(payload, fp, indent=2, sort_keys=True)
                fp.write("\n")
        except OSError as exc:
            print(f"metrics export failed: {exc}")


def _pick_survivor(
    home: int,
    online: Set[int],
    public_ok: Dict[int, bool],
) -> Optional[int]:
    """home if online+public_ok; else smallest online with public_ok; else smallest online."""
    if home in online and public_ok.get(home, True):
        return home
    healthy = sorted(n for n in online if public_ok.get(n, True))
    if healthy:
        return healthy[0]
    if online:
        # all L3 failed — do not relocate (avoid bouncing)
        return None
    return None


def _cms_start(res: str, node: int) -> bool:
    """Start res on node. Skip if TARGET=OFFLINE (manual stop must stay down)."""
    place = _parse_vip_placement().get(res, {})
    if _target_offline(place):
        print(f"ACTION: skip start {res} on {node} (TARGET=OFFLINE)")
        return False
    print(f"ACTION: cms res -start {res} -node {node}")
    _run(f"cms res -start {res} -node {node}", timeout=120)
    return True


def _cms_stop(res: str, node: int) -> None:
    print(f"ACTION: cms res -stop {res} -node {node}")
    _run(f"cms res -stop {res} -node {node}", timeout=120)


def _force_del_local_vip(nic: str, vip: str, netmask: str) -> None:
    """P1: do not touch NIC directly — CMS C (ensure_exclusive / stop) owns bind/unbind.

    Direct ip addr del raced with cms res -start (TARGET still OFFLINE mid-start).
    Opt-in legacy path: CMS_VIP_FORCE_IP=1.
    """
    if not nic or not vip:
        return
    if os.environ.get("CMS_VIP_FORCE_IP", "").strip().lower() not in ("1", "true", "yes", "on"):
        print(f"skip force del {vip} on {nic} (CMS owns IP; set CMS_VIP_FORCE_IP=1 to force)")
        return
    prefix = netmask if netmask else "24"
    ipb = _ip_bin()
    ret = _run(f"sudo -n {ipb} addr del {vip}/{prefix} dev {nic}", timeout=10)
    if ret.returncode != 0:
        print(
            f"force del {vip}/{prefix} dev {nic} failed rc={ret.returncode} "
            f"stderr={(ret.stderr or '').strip()}"
        )
        return
    if _vip_on_nic(vip, nic):
        print(f"force del {vip} still present after sudo ip addr del")
    else:
        print(f"force del {vip}/{prefix} dev {nic} ok")


def _force_add_local_vip(nic: str, vip: str, netmask: str) -> bool:
    """P1: no direct rebind; CMS restart/arbitrate owns repair unless CMS_VIP_FORCE_IP=1."""
    if not nic or not vip:
        return False
    if _vip_on_nic(vip, nic):
        return True
    if os.environ.get("CMS_VIP_FORCE_IP", "").strip().lower() not in ("1", "true", "yes", "on"):
        print(f"skip force add {vip} on {nic} (CMS owns IP; set CMS_VIP_FORCE_IP=1 to force)")
        return False
    prefix = netmask if netmask else "24"
    ipb = _ip_bin()
    ret = _run(f"sudo -n {ipb} addr add {vip}/{prefix} dev {nic}", timeout=10)
    # rc 0 = added; rc 2 = already exists (RTNETLINK File exists)
    if ret.returncode not in (0, 2) and not _vip_on_nic(vip, nic):
        print(
            f"force add {vip}/{prefix} dev {nic} failed rc={ret.returncode} "
            f"stderr={(ret.stderr or '').strip()}"
        )
        return False
    ok = _vip_on_nic(vip, nic)
    print(f"force add {vip}/{prefix} dev {nic} {'ok' if ok else 'missing'}")
    return ok


def relocate_once(cms_home: str, state: FailoverState, force_decision: bool = False) -> None:
    conf_path = os.path.join(cms_home, "cfg", "vip.conf")
    if not os.path.isfile(conf_path):
        print(f"skip: {conf_path} not found")
        return
    conf = _load_vip_conf(conf_path)
    if not _truthy(conf.get("ENABLE_VIP", "false")):
        print("skip: ENABLE_VIP is false")
        return

    vip_map = _parse_map(conf.get("VIP_MAP", ""))
    if not vip_map:
        print("skip: empty VIP_MAP")
        return

    local_id = _parse_int(conf.get("NODE_ID", "0"), 0)
    nic = conf.get("NIC", "")
    netmask = conf.get("NETMASK", "24")
    # Node VIP: always fail back to home after home recovers (timing fixed in code).
    threshold = _UNHEALTHY_THRESHOLD
    failback_delay = _FAILBACK_DELAY_SEC
    failback_max = _FAILBACK_MAX_RETRY

    online = _online_nodes()
    print(f"online nodes: {sorted(online)} local={local_id}")
    placement = _parse_vip_placement()

    # Not in member set -> clear local VIPs, but never wipe VIPs that CMS still
    # assigns to this node (HOME/RUN/TARGET=ONLINE). Install-time used to treat
    # "db not ONLINE" as "node expelled" and deleted vipN right after start.
    if online and local_id not in online:
        keep = False
        if not placement:
            # Membership parse miss + no placement: do not wipe (safe default).
            print(
                f"local node {local_id} missing from online set but placement "
                f"unknown -> skip force clear"
            )
            keep = True
        for home, _vip in vip_map.items():
            res = f"vip{home}"
            place = placement.get(res, {})
            run = place.get("run")
            home_n = place.get("home")
            if home_n is None:
                home_n = home
            target = (place.get("target") or "").upper()
            if run == local_id or home_n == local_id or target == "ONLINE":
                keep = True
                print(
                    f"skip force-clear: {res} still owned/targeted locally "
                    f"(home={home_n} run={run} target={target})"
                )
                break
        if keep:
            print(
                f"local node {local_id} missing from online set but has local VIP "
                f"ownership -> skip force clear"
            )
        else:
            print(f"local node {local_id} not in online set -> force clear local VIPs")
            for _home, vip in vip_map.items():
                _force_del_local_vip(nic, vip, netmask)
            return

    # Every node: clear residual IP if CMS says this VIP runs elsewhere, or TARGET=OFFLINE.
    for home, vip_addr in sorted(vip_map.items()):
        res = f"vip{home}"
        place = placement.get(res, {})
        run = place.get("run")
        if _fully_offline(place):
            if _vip_on_nic(vip_addr, nic):
                print(f"{res}: STAT/TARGET=OFFLINE residual on local={local_id} -> clear")
                _force_del_local_vip(nic, vip_addr, netmask)
            continue
        if run is None:
            continue
        if run != local_id and _vip_on_nic(vip_addr, nic):
            print(f"{res}: residual on local={local_id} but RUN_NODE={run} -> clear (dual-hold)")
            _force_del_local_vip(nic, vip_addr, netmask)
            state.bump("dual_hold_clear", res, f"residual vs RUN={run}")
    scan_path = os.path.join(cms_home, "cfg", "scan.conf")
    if os.path.isfile(scan_path):
        scan_conf = _load_vip_conf(scan_path)
        scan_map = _parse_map(scan_conf.get("SCAN_VIP_MAP", ""))
        scan_nic = scan_conf.get("NIC", "") or nic
        scan_mask = scan_conf.get("NETMASK", "") or netmask
        for idx, vip_addr in sorted(scan_map.items()):
            res = f"scanvip{idx}"
            place = placement.get(res, {})
            run = place.get("run")
            if _fully_offline(place):
                if _vip_on_nic(vip_addr, scan_nic):
                    print(f"{res}: STAT/TARGET=OFFLINE residual on local={local_id} -> clear")
                    _force_del_local_vip(scan_nic, vip_addr, scan_mask)
                continue
            if run is not None and run != local_id and _vip_on_nic(vip_addr, scan_nic):
                print(f"{res}: residual on local={local_id} but RUN_NODE={run} -> clear (dual-hold)")
                _force_del_local_vip(scan_nic, vip_addr, scan_mask)
                state.bump("dual_hold_clear", res, f"residual vs RUN={run}")

    # Fast local self-heal (every node): TARGET=ONLINE holder lost VIP on NIC but NIC is up.
    # Re-bind immediately so traffic recovers in ~1 loop without waiting for cms start / relocate.
    for home, vip_addr in sorted(vip_map.items()):
        res = f"vip{home}"
        place = placement.get(res, {})
        if _target_offline(place) or _fully_offline(place):
            continue
        run = place.get("run")
        if run is None:
            run = home if home in online else None
        if run != local_id:
            continue
        if not nic or not _nic_ok(nic):
            continue
        if _vip_on_nic(vip_addr, nic):
            continue
        print(f"{res}: local holder missing VIP on nic -> fast rebind")
        if _force_add_local_vip(nic, vip_addr, netmask):
            state.bump("vip_missing_rebind", res, "fast local rebind")

    if not force_decision and not _local_is_decision_node(local_id, online):
        print("skip: not decision node (CMS master/reformer)")
        return
    # Per-node public_ok estimate for survivors (NIC up locally; remotes use membership)
    node_public_ok: Dict[int, bool] = {}
    for nid in online:
        if nid == local_id:
            node_public_ok[nid] = _nic_ok(nic) if nic else True
        else:
            node_public_ok[nid] = True

    for home, vip_addr in sorted(vip_map.items()):
        res = f"vip{home}"
        if not _res_exists(res):
            print(f"{res}: not registered, skip")
            continue

        place = placement.get(res, {})
        run_node = place.get("run")
        if run_node is None:
            # infer: prefer home if online else None
            run_node = home if home in online else None

        holder = run_node if run_node is not None else home
        print(f"{res}: home={home} run/holder={holder} vip={vip_addr} target={place.get('target') or '-'}")

        # Manual stop (TARGET=OFFLINE): stay OFFLINE until admin cms res -start.
        if _target_offline(place):
            state.unhealthy_streak[res] = 0
            print(f"{res}: TARGET=OFFLINE -> skip auto start/failover/failback")
            continue

        # Home not in cluster AND VIP never targeted ONLINE: install / not-yet-started.
        # Do not drift onto survivors (no relocation before home has joined & started).
        # If TARGET=ONLINE and home later crashes, normal FAILOVER still applies below.
        tgt = place.get("target")
        tgt_u = tgt.upper() if isinstance(tgt, str) else ""
        if home not in online and tgt_u not in ("ONLINE",):
            state.unhealthy_streak[res] = 0
            print(
                f"{res}: home={home} not online and TARGET={tgt_u or '-'} "
                f"-> skip auto start/failover (await home join/start)"
            )
            continue

        # Evaluate public_path_ok for holder (NIC / VIP presence; no TCP service probe)
        unhealthy = False
        reason = ""
        if holder not in online:
            unhealthy = True
            reason = "holder offline"
        elif holder == local_id:
            if not _nic_ok(nic):
                unhealthy = True
                reason = "nic down"
            elif not _vip_on_nic(vip_addr, nic):
                unhealthy = True
                reason = "vip missing on nic"
        else:
            # remote holder: ping VIP address
            if not _remote_vip_reachable(vip_addr, nic):
                unhealthy = True
                reason = "remote vip unreachable"

        # In-place addr repair is cheap/safe; full relocate keeps higher streak.
        need = (
            _REPAIR_INPLACE_THRESHOLD
            if reason == "vip missing on nic" and holder == local_id
            else threshold
        )
        trigger = state.note(res, unhealthy, need)
        print(
            f"{res}: unhealthy={unhealthy} streak={state.unhealthy_streak.get(res, 0)}/"
            f"{need} reason={reason or 'ok'}"
        )

        if unhealthy and trigger:
            # If ALL online nodes look public-bad, refuse relocate
            if not any(node_public_ok.get(n, False) for n in online):
                print(f"{res}: all nodes public unhealthy -> skip relocate")
                continue
            victim = _pick_survivor(home, online, node_public_ok)
            if victim is None:
                print(f"{res}: no survivor -> skip")
                continue
            # IP stripped on live holder: always repair in place (do not least-load steal).
            if holder in online and reason == "vip missing on nic":
                if holder == local_id and not _vip_on_nic(vip_addr, nic):
                    _force_add_local_vip(nic, vip_addr, netmask)
                print(f"{res}: repair VIP on holder {holder}")
                _cms_start(res, holder)
                state.unhealthy_streak[res] = 0
                state.bump("vip_missing", res, reason)
                continue
            print(f"{res}: FAILOVER holder={holder} -> {victim} ({reason})")
            # Stop peers first (clear residual IP), then start target.
            for other in sorted(online):
                if other != victim:
                    _cms_stop(res, other)
            _cms_start(res, victim)
            state.unhealthy_streak[res] = 0
            if reason == "vip missing on nic":
                state.bump("vip_missing", res, reason)
            elif reason == "nic down":
                state.bump("nic_down", res, reason)
            state.bump("failover", res, reason)
            continue

        if home not in online:
            state.home_was_down[res] = True
            state.home_recovered_at.pop(res, None)
        elif state.home_was_down.get(res, False) and res not in state.home_recovered_at:
            state.home_recovered_at[res] = time.time()
            print(f"{res}: home {home} recovered at {int(state.home_recovered_at[res])}")

        if not unhealthy and home in online and run_node is not None and run_node != home:
            # Recovery-only failback: do not yank VIP while home never left the cluster
            # (e.g. cms vip/res -start placed it elsewhere).
            if not state.home_was_down.get(res, False):
                print(
                    f"{res}: home {home} stayed online -> skip FAILBACK "
                    f"(placement on {run_node} sticky until home outage)"
                )
                continue
            recovered_at = state.home_recovered_at.get(res, 0.0)
            waited = time.time() - recovered_at if recovered_at else 0.0
            if failback_delay > 0 and waited < failback_delay:
                print(
                    f"{res}: FAILBACK delay {int(waited)}s/{failback_delay}s "
                    f"(home recovered, waiting)"
                )
                continue
            attempts = state.failback_attempts.get(res, 0)
            if failback_max > 0 and attempts >= failback_max:
                print(f"{res}: FAILBACK max retry {failback_max} reached -> skip")
                continue
            # home public ok?
            home_ok = node_public_ok.get(home, home in online)
            if home == local_id:
                home_ok = _nic_ok(nic) if nic else True
            if home_ok:
                print(f"{res}: FAILBACK {run_node} -> home {home} (home recovered) "
                      f"attempt={attempts + 1}/{failback_max or 'inf'}")
                for other in sorted(online):
                    if other != home:
                        _cms_stop(res, other)
                _cms_start(res, home)
                state.unhealthy_streak[res] = 0
                state.failback_attempts[res] = attempts + 1
                # Keep home_was_down until placement confirms RUN back on home;
                # if stick fails, next cycles consume FAILBACK_MAX_RETRY.
                place_after = _parse_vip_placement().get(res, {})
                run_after = place_after.get("run")
                if run_after == home:
                    state.home_was_down[res] = False
                    state.home_recovered_at.pop(res, None)
                    state.failback_attempts.pop(res, None)
                state.bump("failback", res, "home recovered")

    # SCAN VIP: no home / no failback; always auto rebalance to least-loaded survivor
    _relocate_scanvips(
        cms_home, state, local_id, online, nic, netmask, threshold, placement,
    )
    state.export(cms_home)


def _scan_counts(
    placement: Dict[str, Dict[str, Optional[int]]],
    online: Set[int],
    exclude: Optional[str] = None,
) -> Dict[int, int]:
    """Count live SCAN VIPs per node. Exclude failing res and OFFLINE targets.

    Stale CMS run accounting for a manually deleted NIC address must not inflate
    the old holder's load — otherwise 2x1 layouts always start on the peer.
    """
    counts: Dict[int, int] = {n: 0 for n in online}
    for name, place in placement.items():
        if not name.startswith("scanvip"):
            continue
        if exclude and name == exclude:
            continue
        if _target_offline(place):
            continue
        stat = (place.get("stat") or "").upper()
        if stat and stat != "ONLINE":
            continue
        run = place.get("run")
        if run is not None and run in counts:
            counts[run] += 1
    return counts


def _pick_scan_survivor(
    online: Set[int],
    public_ok: Dict[int, bool],
    counts: Dict[int, int],
) -> Optional[int]:
    candidates = sorted(
        (n for n in online if public_ok.get(n, True)),
        key=lambda n: (counts.get(n, 0), n),
    )
    if candidates:
        return candidates[0]
    return None


# Fixed least-load SCAN rebalance cooldown (not configurable).
_SCAN_REBALANCE_COOLDOWN_SEC = 60


def _relocate_scanvips(
    cms_home: str,
    state: FailoverState,
    local_id: int,
    online: Set[int],
    nic: str,
    netmask: str,
    threshold: int,
    placement: Dict[str, Dict[str, Optional[int]]],
) -> None:
    scan_path = os.path.join(cms_home, "cfg", "scan.conf")
    if not os.path.isfile(scan_path):
        return
    scan_conf = _load_vip_conf(scan_path)
    if not _truthy(scan_conf.get("ENABLE_SCAN", "false")):
        return
    scan_map = _parse_map(scan_conf.get("SCAN_VIP_MAP", ""))
    if not scan_map:
        return
    scan_nic = scan_conf.get("NIC", "") or nic
    scan_mask = scan_conf.get("NETMASK", "") or netmask
    cooldown = _SCAN_REBALANCE_COOLDOWN_SEC

    node_public_ok: Dict[int, bool] = {}
    for nid in online:
        if nid == local_id:
            node_public_ok[nid] = _nic_ok(scan_nic) if scan_nic else True
        else:
            node_public_ok[nid] = True

    if online and local_id not in online:
        for _idx, vip in scan_map.items():
            _force_del_local_vip(scan_nic, vip, scan_mask)
        state.bump("force_clear")
        return

    counts = _scan_counts(placement, online)
    for idx, vip_addr in sorted(scan_map.items()):
        res = f"scanvip{idx}"
        if not _res_exists(res):
            continue
        place = placement.get(res, {})
        run_node = place.get("run")
        holder = run_node if run_node is not None else None
        print(f"{res}: run/holder={holder} vip={vip_addr} target={place.get('target') or '-'}")

        if _target_offline(place):
            state.unhealthy_streak[res] = 0
            print(f"{res}: TARGET=OFFLINE -> skip auto start/failover")
            continue

        def _cooled(res_name: str) -> bool:
            last = state.last_scan_move_at.get(res_name, 0.0)
            return cooldown > 0 and (time.time() - last) < cooldown

        unhealthy = False
        reason = ""
        if holder is None or holder not in online:
            unhealthy = True
            reason = "holder offline"
        elif holder == local_id:
            if not _nic_ok(scan_nic):
                unhealthy = True
                reason = "nic down"
            elif not _vip_on_nic(vip_addr, scan_nic):
                unhealthy = True
                reason = "vip missing on nic"
        else:
            if not _remote_vip_reachable(vip_addr, scan_nic):
                unhealthy = True
                reason = "remote vip unreachable"

        trigger = state.note(res, unhealthy, threshold)
        print(
            f"{res}: unhealthy={unhealthy} streak={state.unhealthy_streak.get(res, 0)}/"
            f"{threshold} reason={reason or 'ok'}"
        )

        # Always-on least-load rebalance when healthy.
        if not unhealthy and holder is not None and holder in online:
            counts = _scan_counts(placement, online)
            best = _pick_scan_survivor(online, node_public_ok, counts)
            if best is not None and best != holder and counts.get(holder, 0) > counts.get(best, 0) + 1:
                if _cooled(res):
                    print(f"{res}: REBALANCE suppressed (cooldown {cooldown}s)")
                else:
                    print(f"{res}: REBALANCE {holder}(load={counts.get(holder, 0)}) -> "
                          f"{best}(load={counts.get(best, 0)})")
                    # Start on best first: cms float-IP start runs ensure_exclusive
                    # (stops peers). Avoid cms res -stop beforehand — that sets
                    # TARGET=OFFLINE and leaves scanvip stuck if remote start fails.
                    _cms_start(res, best)
                    place_after = _parse_vip_placement().get(res, {})
                    run_after = place_after.get("run")
                    stat_after = (place_after.get("stat") or "").upper()
                    tgt_after = (place_after.get("target") or "").upper()
                    if run_after != best or stat_after != "ONLINE" or tgt_after == "OFFLINE":
                        print(
                            f"{res}: REBALANCE to {best} failed "
                            f"(run={run_after} stat={stat_after} target={tgt_after}); "
                            f"rollback to {holder}"
                        )
                        _cms_start(res, holder)
                    state.last_scan_move_at[res] = time.time()
                    state.bump("scan_rebalance", res, f"least-load->{best}")
                    counts = _scan_counts(_parse_vip_placement(), online)
                continue

        if not (unhealthy and trigger):
            continue
        if not any(node_public_ok.get(n, False) for n in online):
            print(f"{res}: all nodes public unhealthy -> skip")
            continue
        # IP stripped on live holder: repair in place; do not migrate by stale load.
        if holder in online and reason == "vip missing on nic":
            print(f"{res}: repair on holder {holder} (exclude self from load)")
            if holder == local_id and not _vip_on_nic(vip_addr, scan_nic):
                _force_add_local_vip(scan_nic, vip_addr, scan_mask)
            _cms_start(res, holder)
            state.unhealthy_streak[res] = 0
            continue
        counts = _scan_counts(_parse_vip_placement(), online, exclude=res)
        victim = _pick_scan_survivor(online, node_public_ok, counts)
        if victim is None:
            continue
        print(f"{res}: FAILOVER holder={holder} -> {victim} ({reason}) counts={counts}")
        # Start on victim first (ensure_exclusive stops peers). Avoid pre-stop
        # TARGET=OFFLINE trap when victim start fails.
        if not _cms_start(res, victim):
            continue
        place_after = _parse_vip_placement().get(res, {})
        run_after = place_after.get("run")
        stat_after = (place_after.get("stat") or "").upper()
        if (run_after != victim or stat_after != "ONLINE") and holder in online:
            print(f"{res}: FAILOVER to {victim} failed; rollback to {holder}")
            _cms_start(res, holder)
        state.unhealthy_streak[res] = 0
        state.last_scan_move_at[res] = time.time()
        state.bump("scan_failover", res, reason)


def main() -> int:
    parser = argparse.ArgumentParser(description="oGRAC VIP failover (public_path_ok)")
    parser.add_argument("--loop", type=int, default=0, help="interval seconds; 0=once")
    parser.add_argument("--cms-home", default=os.environ.get("CMS_HOME", ""))
    parser.add_argument(
        "--force-decision",
        action="store_true",
        help="run decision even if not reformer/master",
    )
    args = parser.parse_args()
    cms_home = args.cms_home or os.environ.get("CMS_HOME", "")
    if not cms_home:
        print("CMS_HOME not set", file=sys.stderr)
        return 1

    state = FailoverState()
    # Daemon interval is fixed in code; vip_failoverd.sh passes --loop with that value.
    # --loop 0 (default): run once. --loop N>0: sleep N seconds between cycles.
    if args.loop > 0:
        sleep_s = args.loop
        print(f"vip_failover daemon interval={sleep_s}s cms_home={cms_home}")
        while True:
            try:
                relocate_once(cms_home, state, force_decision=args.force_decision)
            except Exception as exc:  # noqa: BLE001 — keep daemon alive
                print(f"error: {exc}", file=sys.stderr)
            time.sleep(sleep_s)
    relocate_once(cms_home, state, force_decision=args.force_decision)
    return 0


if __name__ == "__main__":
    sys.exit(main())

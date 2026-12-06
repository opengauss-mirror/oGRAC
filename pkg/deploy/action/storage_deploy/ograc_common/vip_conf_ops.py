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

"""P0/P1 VIP/SCAN cluster ops: conf consistency, DNS, listener decls, deps, NIC/bond.

Used by vip_conf_tool.py / cms vip|scan -check|-sync|-dns|-listener|-deps.
"""

import ipaddress
import os
import re
import shutil
import socket
import subprocess
from typing import Dict, List, Optional, Tuple


class VipOpsError(ValueError):
    pass


def _load_kv(path: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
    if not os.path.isfile(path):
        return data
    with open(path, encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            data[k.strip()] = v.strip()
    return data


def _write_kv(path: str, data: Dict[str, str], prefer_keys: Optional[List[str]] = None) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    keys = list(prefer_keys or [])
    for k in data:
        if k not in keys:
            keys.append(k)
    lines = [f"{k}={data[k]}\n" for k in keys if k in data]
    with open(path, "w", encoding="utf-8") as fp:
        fp.writelines(lines)
    os.chmod(path, 0o640)


def _parse_map(raw: str) -> Dict[int, str]:
    out: Dict[int, str] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item or ":" not in item:
            continue
        idx, val = item.split(":", 1)
        try:
            out[int(idx)] = val.strip()
        except ValueError:
            continue
    return out


def _map_str(mapping: Dict[int, str]) -> str:
    return ",".join(f"{i}:{mapping[i]}" for i in sorted(mapping))


def _run(cmd: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-lc", cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
        timeout=timeout,
    )


def parse_cluster_node_ips(cms_home: str) -> List[str]:
    path = os.path.join(cms_home, "cfg", "cluster.ini")
    ips: Dict[int, str] = {}
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as fp:
        for line in fp:
            line = line.strip()
            m = re.match(r"NODE_IP\[(\d+)\]\s*=\s*(\S+)", line)
            if m:
                ips[int(m.group(1))] = m.group(2)
    if not ips:
        return []
    return [ips.get(i, "") for i in range(max(ips) + 1)]


def local_node_id(cms_home: str) -> int:
    for name in ("vip.conf", "scan.conf"):
        conf = _load_kv(os.path.join(cms_home, "cfg", name))
        if conf.get("NODE_ID", "").isdigit():
            return int(conf["NODE_ID"])
    return 0


# ---------- P0: conf consistency ----------

def check_conf_consistency(cms_home: str) -> Tuple[int, List[str]]:
    """Return (rc, messages). rc=0 ok, 1 drift/error.

    Canonical model: only vip.conf + scan.conf. Legacy vipN/scanvipN are warnings.
    """
    msgs: List[str] = []
    rc = 0
    cfg = os.path.join(cms_home, "cfg")
    vip = _load_kv(os.path.join(cfg, "vip.conf"))
    scan = _load_kv(os.path.join(cfg, "scan.conf"))
    vip_map = _parse_map(vip.get("VIP_MAP", ""))
    scan_map = _parse_map(scan.get("SCAN_VIP_MAP", "") or scan.get("SCAN_VIPS", ""))

    if os.path.isfile(os.path.join(cfg, "vip.conf")) and not vip_map:
        msgs.append("ERROR: vip.conf missing VIP_MAP")
        rc = 1
    if not vip.get("NIC") and vip_map:
        msgs.append("ERROR: vip.conf missing NIC")
        rc = 1
    if not vip.get("NETMASK") and vip_map:
        msgs.append("ERROR: vip.conf missing NETMASK")
        rc = 1
    if os.path.isfile(os.path.join(cfg, "scan.conf")) and scan and not scan_map:
        msgs.append("ERROR: scan.conf missing SCAN_VIP_MAP")
        rc = 1

    for name in sorted(os.listdir(cfg)) if os.path.isdir(cfg) else []:
        if re.match(r"^(vip|scanvip)\d+\.conf$", name):
            msgs.append(f"WARN: legacy per-resource conf present: {name} (safe to remove)")

    if rc == 0:
        msgs.append(
            f"OK: canonical conf "
            f"(vip={_map_str(vip_map) or '-'} scan={_map_str(scan_map) or '-'})"
        )
    return rc, msgs


# Conf knobs removed from product; strip on heal so sync does not re-propagate them.
_OBSOLETE_VIP_SCAN_KEYS = (
    "PROBE_IP",
    "ENABLE_L3_PROBE",
    "GATEWAY",
    "HEALTH_PORT",
    "FAILOVER_DECISION",
    "FAILOVER_INTERVAL_SEC",
    "UNHEALTHY_THRESHOLD",
    "FAILBACK_DELAY_SEC",
    "FAILBACK_MAX_RETRY",
    "LSNR_MODE",
    "SCAN_PIN_MAP",
    "SCAN_EXCLUDE_NODES",
    "SCAN_REBALANCE",
    "SCAN_REBALANCE_COOLDOWN_SEC",
    "SCAN_REG_ALLOW",
    "SCAN_WORKER_N",
    "SCAN_REG_INTERVAL_MS",
    "SCAN_EP_TTL_MS",  # prefer SCAN_EP_TTL_SEC; ms alias no longer written
)


def _strip_obsolete_keys(conf: Dict[str, str]) -> List[str]:
    removed: List[str] = []
    for k in list(conf.keys()):
        if k in _OBSOLETE_VIP_SCAN_KEYS or k.startswith("SERVICE_CLB_"):
            conf.pop(k, None)
            removed.append(k)
    return removed


def heal_local_conf(cms_home: str) -> Tuple[int, List[str]]:
    """Normalize vip.conf/scan.conf and remove legacy vipN/scanvipN files."""
    msgs: List[str] = []
    cfg = os.path.join(cms_home, "cfg")
    vip = _load_kv(os.path.join(cfg, "vip.conf"))
    scan = _load_kv(os.path.join(cfg, "scan.conf"))
    vip_map = _parse_map(vip.get("VIP_MAP", ""))
    scan_map = _parse_map(scan.get("SCAN_VIP_MAP", "") or scan.get("SCAN_VIPS", ""))
    if not vip_map and not scan_map:
        return 1, ["ERROR: no VIP_MAP/SCAN_VIP_MAP to heal from"]

    if vip_map and vip:
        vip["VIP_MAP"] = _map_str(vip_map)
        vip["ENABLE_VIP"] = "true"
        stripped = _strip_obsolete_keys(vip)
        # Keep VIP= as local home entry when NODE_ID known.
        nid = vip.get("NODE_ID", "")
        if nid.isdigit() and int(nid) in vip_map:
            vip["VIP"] = vip_map[int(nid)]
            vip["HOME_NODE"] = nid
            vip["RES_KEY"] = f"vip{nid}"
        _write_kv(os.path.join(cfg, "vip.conf"), vip)
        msgs.append(f"healed vip.conf VIP_MAP={vip['VIP_MAP']}")
        if stripped:
            msgs.append(f"stripped obsolete vip.conf keys: {','.join(stripped)}")

    if scan_map and scan:
        scan["SCAN_VIP_MAP"] = _map_str(scan_map)
        if 0 in scan_map:
            scan["VIP"] = scan_map[0]
            scan["SCAN_VIP"] = scan_map[0]
            scan["SCAN_INDEX"] = "0"
            scan["RES_KEY"] = "scanvip0"
        scan["ENABLE_SCAN"] = "true"
        stripped = _strip_obsolete_keys(scan)
        _write_kv(os.path.join(cfg, "scan.conf"), scan)
        msgs.append(f"healed scan.conf SCAN_VIP_MAP={scan['SCAN_VIP_MAP']}")
        if stripped:
            msgs.append(f"stripped obsolete scan.conf keys: {','.join(stripped)}")

    for name in list(os.listdir(cfg)) if os.path.isdir(cfg) else []:
        if re.match(r"^(vip|scanvip)\d+\.conf$", name):
            path = os.path.join(cfg, name)
            try:
                os.remove(path)
                msgs.append(f"removed legacy {name}")
            except OSError as exc:
                msgs.append(f"WARN: cannot remove {name}: {exc}")

    return 0, msgs


def _conf_files(cms_home: str) -> List[str]:
    cfg = os.path.join(cms_home, "cfg")
    files = []
    for name in ("vip.conf", "scan.conf", "listener.conf"):
        path = os.path.join(cfg, name)
        if os.path.isfile(path):
            files.append(path)
    return files


def export_canon_tarball(cms_home: str, tar_path: str) -> Tuple[int, List[str]]:
    """Export canonical confs for deploy-host / root push to peers."""
    files = _conf_files(cms_home)
    if not files:
        return 1, ["ERROR: no conf files to export"]
    cfg = os.path.join(cms_home, "cfg")
    names = [os.path.basename(f) for f in files]
    ret = _run(f"tar -cf {tar_path} -C {cfg} {' '.join(names)}", timeout=30)
    if ret.returncode != 0:
        return 1, [f"ERROR: tar failed: {(ret.stderr or ret.stdout or '').strip()}"]
    return 0, [f"OK: exported {len(names)} files -> {tar_path}"]


def import_canon_tarball(cms_home: str, tar_path: str, keep_local_node_id: bool = True) -> Tuple[int, List[str]]:
    """Import canonical confs; preserve local NODE_ID."""
    msgs: List[str] = []
    if not os.path.isfile(tar_path):
        return 1, [f"ERROR: missing {tar_path}"]
    cfg = os.path.join(cms_home, "cfg")
    local = local_node_id(cms_home)
    ret = _run(f"tar -xf {tar_path} -C {cfg}", timeout=30)
    if ret.returncode != 0:
        return 1, [f"ERROR: untar failed: {(ret.stderr or ret.stdout or '').strip()}"]
    if keep_local_node_id:
        for f in _conf_files(cms_home):
            conf = _load_kv(f)
            if "NODE_ID" in conf:
                conf["NODE_ID"] = str(local)
                _write_kv(f, conf)
        # listener.conf REMOTE_LISTENER follows SCAN map; Node VIP landing is VIP_MAP
        write_listener_conf(cms_home)
        msgs.append(f"preserved NODE_ID={local} and refreshed listener.conf")
    heal_rc, heal_msgs = heal_local_conf(cms_home)
    msgs.extend(heal_msgs)
    msgs.append(f"OK: imported canon from {tar_path}")
    return heal_rc, msgs


def sync_conf_to_peers(cms_home: str, ssh_user: str = "") -> Tuple[int, List[str]]:
    """Push canonical vip.conf/scan.conf (+ per-res) to peer NODE_IPs via scp.

    Also writes cfg/vip_canon.tar for root/deploy-host distribution when
    ograc passwordless SSH is unavailable.
    """
    msgs: List[str] = []
    heal_rc, heal_msgs = heal_local_conf(cms_home)
    msgs.extend(heal_msgs)
    if heal_rc != 0:
        return heal_rc, msgs
    write_listener_conf(cms_home)

    tar_path = os.path.join(cms_home, "cfg", "vip_canon.tar")
    erc, emsgs = export_canon_tarball(cms_home, tar_path)
    msgs.extend(emsgs)

    peers = parse_cluster_node_ips(cms_home)
    local_id = local_node_id(cms_home)
    if not peers:
        msgs.append("WARN: no NODE_IP in cluster.ini; local heal + vip_canon.tar only")
        return 0, msgs

    files = _conf_files(cms_home)
    if not files:
        return 1, msgs + ["ERROR: no conf files to sync"]

    user = ssh_user or os.environ.get("USER", "ograc")
    rc = 0
    for i, ip in enumerate(peers):
        if not ip or i == local_id:
            continue
        remote = f"{user}@{ip}:{os.path.join(cms_home, 'cfg')}/"
        cmd = (
            f"scp -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=5 "
            f"{' '.join(files)} {remote}"
        )
        ret = _run(cmd, timeout=60)
        if ret.returncode != 0:
            msgs.append(
                f"WARN: sync to node {i} ({ip}) failed: "
                f"{(ret.stderr or ret.stdout or '').strip()[:200]}"
            )
            rc = 1
        else:
            msgs.append(f"OK: synced {len(files)} conf files to node {i} ({ip})")
    if rc == 0:
        msgs.append("OK: cluster conf sync complete")
    else:
        msgs.append(
            "WARN: peer SSH sync incomplete; use "
            f"{tar_path} (cms vip -sync then deploy-host untar) "
            "or enable passwordless SSH for ograc"
        )
    return rc, msgs


# ---------- P0: DNS ----------

def check_scan_dns(cms_home: str) -> Tuple[int, List[str]]:
    msgs: List[str] = []
    scan = _load_kv(os.path.join(cms_home, "cfg", "scan.conf"))
    name = (scan.get("SCAN_NAME") or "").strip()
    expect = sorted(_parse_map(scan.get("SCAN_VIP_MAP", "") or scan.get("SCAN_VIPS", "")).values())
    if not name:
        msgs.append("WARN: SCAN_NAME empty — DNS check skipped (set scan_name in deploy)")
        return 0, msgs
    if not expect:
        msgs.append("ERROR: SCAN_VIP_MAP empty")
        return 1, msgs
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        msgs.append(f"ERROR: DNS resolve {name} failed: {exc}")
        msgs.append(f"HINT: add A records for {name} -> {', '.join(expect)}")
        return 1, msgs
    got = sorted({item[4][0] for item in infos})
    msgs.append(f"DNS {name} -> {', '.join(got)}")
    msgs.append(f"expect SCAN_VIP_MAP -> {', '.join(expect)}")
    missing = [ip for ip in expect if ip not in got]
    extra = [ip for ip in got if ip not in expect]
    if missing or extra:
        if missing:
            msgs.append(f"ERROR: DNS missing A records: {', '.join(missing)}")
        if extra:
            msgs.append(f"WARN: DNS extra A records: {', '.join(extra)}")
        return 1, msgs
    msgs.append(f"OK: SCAN DNS {name} matches SCAN_VIP_MAP")
    return 0, msgs


def dns_records_hint(cms_home: str) -> List[str]:
    scan = _load_kv(os.path.join(cms_home, "cfg", "scan.conf"))
    name = (scan.get("SCAN_NAME") or "ograc-scan").strip()
    mapping = _parse_map(scan.get("SCAN_VIP_MAP", ""))
    lines = [f"# BIND / DNS A records for SCAN ({name})"]
    for idx in sorted(mapping):
        lines.append(f"{name}.  IN  A  {mapping[idx]}  ; scanvip{idx}")
    return lines


# ---------- P0: listener declarative ----------

def build_listener_decls(cms_home: str) -> Dict[str, str]:
    vip = _load_kv(os.path.join(cms_home, "cfg", "vip.conf"))
    scan = _load_kv(os.path.join(cms_home, "cfg", "scan.conf"))
    node_id = int(vip.get("NODE_ID", "0") or 0)
    vip_map = _parse_map(vip.get("VIP_MAP", ""))
    scan_map = _parse_map(scan.get("SCAN_VIP_MAP", "") or scan.get("SCAN_VIPS", ""))
    port = scan.get("SCAN_PORT") or "1611"
    local_vip = vip_map.get(node_id, vip.get("VIP", ""))
    remote = ",".join(f"{scan_map[i]}:{port}" for i in sorted(scan_map))
    scan_name = (scan.get("SCAN_NAME") or "").strip()
    return {
        # Node VIP landing is NOT a knl param; ogracd reads VIP_MAP[INSTANCE_ID].
        "NODE_VIP": local_vip,
        "REMOTE_LISTENER": remote,
        "SCAN": f"{scan_name}:{port}" if scan_name else remote,
        "SCAN_NAME": scan_name,
        "SCAN_PORT": port,
        "NODE_ID": str(node_id),
    }


def write_listener_conf(cms_home: str) -> Tuple[int, List[str]]:
    decls = build_listener_decls(cms_home)
    path = os.path.join(cms_home, "cfg", "listener.conf")
    _write_kv(
        path,
        {
            "REMOTE_LISTENER": decls["REMOTE_LISTENER"],
            "SCAN": decls["SCAN"],
            "SCAN_NAME": decls["SCAN_NAME"],
            "SCAN_PORT": decls["SCAN_PORT"],
            "NODE_ID": decls["NODE_ID"],
            "NODE_VIP": decls["NODE_VIP"],
        },
        prefer_keys=[
            "NODE_ID", "NODE_VIP", "REMOTE_LISTENER", "SCAN", "SCAN_NAME", "SCAN_PORT"
        ],
    )
    msgs = [
        f"wrote {path}",
        f"NODE_VIP={decls['NODE_VIP']}",
        f"REMOTE_LISTENER={decls['REMOTE_LISTENER']}",
        f"SCAN={decls['SCAN']}",
    ]
    return 0, msgs


def check_listener_conf(cms_home: str) -> Tuple[int, List[str]]:
    msgs: List[str] = []
    path = os.path.join(cms_home, "cfg", "listener.conf")
    expect = build_listener_decls(cms_home)
    if not os.path.isfile(path):
        write_listener_conf(cms_home)
        msgs.append("INFO: listener.conf created")
    got = _load_kv(path)
    rc = 0
    if got.get("LOCAL_LISTENER"):
        msgs.append("WARN: obsolete LOCAL_LISTENER in listener.conf (ignored by ogracd)")
    for key in ("REMOTE_LISTENER", "SCAN"):
        if (got.get(key) or "") != (expect.get(key) or ""):
            msgs.append(
                f"DRIFT: listener.conf {key}={got.get(key)!r} expected={expect.get(key)!r}"
            )
            rc = 1
    # optional: compare ogracd.ini if present
    for cand in (
        os.path.join(os.path.dirname(cms_home), "data", "cfg", "ogracd.ini"),
        os.path.join(cms_home, "..", "data", "cfg", "ogracd.ini"),
        os.environ.get("OG_DATA", "") and os.path.join(os.environ["OG_DATA"], "cfg", "ogracd.ini"),
    ):
        if not cand or not os.path.isfile(cand):
            continue
        ini = _load_kv(cand)
        if ini.get("LOCAL_LISTENER"):
            msgs.append(f"WARN: obsolete LOCAL_LISTENER in {cand} (ignored)")
        if "REMOTE_LISTENER" in ini and expect.get("REMOTE_LISTENER") and ini["REMOTE_LISTENER"] != expect["REMOTE_LISTENER"]:
            msgs.append(
                f"WARN: {cand} REMOTE_LISTENER={ini['REMOTE_LISTENER']!r} != expect {expect['REMOTE_LISTENER']!r}"
            )
        break
    if rc == 0:
        msgs.append("OK: listener.conf matches VIP/SCAN maps")
    return rc, msgs


# ---------- P1: dependency order ----------

def check_deps(cms_home: str) -> Tuple[int, List[str]]:
    """Oracle-like order: Node VIP -> SCAN VIP/listener -> DB."""
    msgs: List[str] = [
        "dependency order: Node VIP -> SCAN VIP (+ CMS SCAN listener) -> DB",
        "start: vipN, then scanvip*, then ograc/db",
        "stop:  ograc/db, then scanvip*, then vipN / failoverd",
    ]
    ret = _run("source ~/.bashrc 2>/dev/null; cms stat 2>/dev/null", timeout=20)
    lines = (ret.stdout or "").splitlines()
    if not lines:
        msgs.append("WARN: cms stat unavailable; order documented only")
        return 0, msgs

    def _stat(name: str) -> Tuple[str, str]:
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 3 and parts[1].lower() == name.lower():
                return parts[2].upper(), (
                    parts[4].upper() if len(parts) > 4 else ""
                )
        return "", ""

    local = local_node_id(cms_home)
    vip_name = f"vip{local}"
    vip_cur, vip_tgt = _stat(vip_name)
    db_cur, db_tgt = _stat("db")
    msgs.append(f"{vip_name}: STAT={vip_cur or '-'} TARGET={vip_tgt or '-'}")
    msgs.append(f"db: STAT={db_cur or '-'} TARGET={db_tgt or '-'}")

    rc = 0
    if db_cur == "ONLINE" and vip_cur and vip_cur != "ONLINE":
        msgs.append(f"ERROR: dependency violated — db ONLINE but {vip_name} is {vip_cur}")
        rc = 1
    elif db_tgt == "ONLINE" and vip_tgt == "OFFLINE":
        msgs.append(f"WARN: db TARGET=ONLINE while {vip_name} TARGET=OFFLINE")
    else:
        msgs.append("OK: VIP→DB dependency not violated on this node")
    return rc, msgs


# ---------- P1: NIC / bond ----------

def detect_nic_candidates(ip: str) -> List[str]:
    """Return NICs that own ip; prefer bond* then others."""
    try:
        out = subprocess.check_output(
            ["ip", "-o", "addr", "show"],
            stderr=subprocess.DEVNULL,
            universal_newlines=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        return []
    found: List[str] = []
    for line in out.splitlines():
        if f" {ip}/" not in line and f" {ip} " not in line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            nic = parts[1].rstrip(":")
            if nic not in found:
                found.append(nic)
    found.sort(key=lambda n: (0 if n.startswith("bond") else 1, n))
    return found


def resolve_nic_smart(cms_ip: str, vip_nic: str = "") -> str:
    """Prefer explicit vip_nic; else bond owning cms_ip; else first match."""
    if vip_nic:
        # accept bond0 / eth0; verify exists
        ret = _run(f"ip link show {vip_nic} >/dev/null 2>&1")
        if ret.returncode != 0:
            raise VipOpsError(f"vip_nic {vip_nic} not found on host")
        return vip_nic
    cands = detect_nic_candidates(cms_ip)
    if not cands:
        raise VipOpsError(f"cannot find nic owning IP {cms_ip}")
    return cands[0]


def check_network(cms_home: str) -> Tuple[int, List[str]]:
    msgs: List[str] = []
    vip = _load_kv(os.path.join(cms_home, "cfg", "vip.conf"))
    nic = vip.get("NIC", "")
    if not nic:
        msgs.append("ERROR: vip.conf NIC empty")
        return 1, msgs
    ret = _run(f"ip link show {nic}")
    if ret.returncode != 0:
        msgs.append(f"ERROR: NIC {nic} not present")
        return 1, msgs
    msgs.append(f"OK: NIC {nic} present")
    if nic.startswith("bond"):
        # show slaves if available
        ret2 = _run(f"cat /proc/net/bonding/{nic} 2>/dev/null | head -20")
        if ret2.returncode == 0 and ret2.stdout:
            msgs.append("bond detail:")
            msgs.extend("  " + ln for ln in ret2.stdout.splitlines()[:12])
        else:
            msgs.append(f"INFO: {nic} looks like bond (no /proc detail)")
    return 0, msgs

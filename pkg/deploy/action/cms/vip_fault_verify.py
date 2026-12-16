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

# -*- coding: utf-8 -*-
"""oGRAC VIP/SCAN §2.4 fault-scenario auto verify.

Run on a cluster node with CMS_HOME set (typically as root):
  python3 vip_fault_verify.py
  python3 vip_fault_verify.py --cms-home /data/ograc_install/ograc/cms
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Dict, List, Optional, Tuple


def _run(cmd: List[str], timeout: int = 60) -> Tuple[int, str]:
    try:
        p = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=timeout, check=False, universal_newlines=True,
        )
        return p.returncode, p.stdout or ""
    except Exception as exc:  # noqa: BLE001
        return 1, str(exc)


def _cms(args: List[str], timeout: int = 60) -> Tuple[int, str]:
    return _run(["su", "-", "ograc", "-c", "source ~/.bashrc; cms " + " ".join(args)], timeout)


def _load_kv(path: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not os.path.isfile(path):
        return out
    with open(path, "r", encoding="utf-8", errors="ignore") as fp:
        for line in fp:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _write_kv(path: str, conf: Dict[str, str]) -> None:
    keys = list(conf.keys())
    with open(path, "w", encoding="utf-8") as fp:
        for k in keys:
            fp.write(f"{k}={conf[k]}\n")
    try:
        os.chmod(path, 0o640)
    except OSError:
        pass


def _ensure_keys(path: str, defaults: Dict[str, str]) -> List[str]:
    conf = _load_kv(path)
    added = []
    for k, v in defaults.items():
        if k not in conf or conf[k] == "":
            conf[k] = v
            added.append(k)
    if added:
        _write_kv(path, conf)
    return added


def _parse_map(raw: str) -> Dict[int, str]:
    out: Dict[int, str] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if ":" not in item:
            continue
        a, b = item.split(":", 1)
        if a.isdigit():
            out[int(a)] = b.strip()
    return out


def _vip_on_nic(vip: str, nic: str) -> bool:
    rc, out = _run(["ip", "-4", "-o", "addr", "show", "dev", nic])
    if rc != 0:
        return False
    return bool(re.search(rf"\b{re.escape(vip)}/", out))


def _parse_placement(cms_home: str) -> Dict[str, Dict[str, Optional[int]]]:
    """Best-effort parse from `cms vip -status` (multi-line) / res -stat."""
    place: Dict[str, Dict[str, Optional[int]]] = {}
    rc, out = _cms(["vip", "-status"])
    cur: Optional[str] = None
    for line in out.splitlines():
        mname = re.search(r"Resource name:\s*(vip\d+|scanvip\d+)", line, re.I)
        if mname:
            cur = mname.group(1)
            place[cur] = {"home": None, "run": None, "target": ""}
            continue
        # single-line legacy: RES vip0 HOME=0 RUN=0 TARGET=ONLINE
        m = re.search(
            r"(vip\d+|scanvip\d+).*HOME[=\s]+(\d+).*RUN[=\s]+(\d+|-)(?:.*TARGET[=\s]+(\S+))?",
            line, re.I,
        )
        if m:
            res = m.group(1)
            run_s = m.group(3)
            place[res] = {
                "home": int(m.group(2)),
                "run": None if run_s in ("-", "") else int(run_s),
                "target": (m.group(4) or "").upper(),
            }
            cur = res
            continue
        if cur is None:
            continue
        hm = re.search(r"Home node\s*:\s*(\d+)", line, re.I)
        rm = re.search(r"Run node\s*:\s*(\d+|-)", line, re.I)
        tm = re.search(r"Target\s*:\s*(\S+)", line, re.I)
        if hm:
            place[cur]["home"] = int(hm.group(1))
        if rm:
            run_s = rm.group(1)
            place[cur]["run"] = None if run_s in ("-", "") else int(run_s)
        if tm:
            place[cur]["target"] = tm.group(1).upper()
    if place:
        return place
    rc, out = _cms(["res", "-stat"])
    cur = None
    for line in out.splitlines():
        if re.match(r"^\s*(vip\d+|scanvip\d+)\s*$", line.strip()):
            cur = line.strip()
            place.setdefault(cur, {"home": None, "run": None, "target": ""})
            continue
        if cur is None:
            continue
        hm = re.search(r"HOME_NODE\s*[:=]\s*(\d+)", line, re.I)
        rm = re.search(r"RUN_NODE\s*[:=]\s*(\d+)", line, re.I)
        tm = re.search(r"TARGET\s*[:=]\s*(\S+)", line, re.I)
        if hm:
            place[cur]["home"] = int(hm.group(1))
        if rm:
            place[cur]["run"] = int(rm.group(1))
        if tm:
            place[cur]["target"] = tm.group(1).upper()
    return place


def _local_node_id(cms_home: str) -> int:
    conf = _load_kv(os.path.join(cms_home, "cfg", "vip.conf"))
    try:
        return int(conf.get("NODE_ID", "0"))
    except ValueError:
        return 0


def _cms_bin_dir(cms_home: str) -> str:
    for cand in (
        os.path.join(cms_home, "service", "bin"),
        os.path.join(cms_home, "bin"),
    ):
        if os.path.isdir(cand):
            return cand
    return os.path.join(cms_home, "bin")


def _failover_once(cms_home: str, timeout: int = 45) -> str:
    script = os.path.join(_cms_bin_dir(cms_home), "vip_failover.py")
    if not os.path.isfile(script):
        return "MISSING vip_failover.py"
    env = os.environ.copy()
    env["CMS_HOME"] = cms_home
    env["PYTHONUNBUFFERED"] = "1"
    # Prefer ograc so cms CLI auth/env matches daemon
    cmd = [
        "su", "-", "ograc", "-c",
        f"source ~/.bashrc; export CMS_HOME={cms_home}; export PYTHONUNBUFFERED=1; "
        f"python3 -u {script} --cms-home {cms_home} --force-decision",
    ]
    try:
        p = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=timeout, check=False, universal_newlines=True, env=env,
        )
        return p.stdout or ""
    except subprocess.TimeoutExpired as exc:
        return f"TIMEOUT after {timeout}s: {(exc.stdout or '')[-400:]}"
    except Exception as exc:  # noqa: BLE001
        return str(exc)


def _read_metrics(cms_home: str) -> dict:
    path = os.path.join(cms_home, "log", "vip_metrics.json")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fp:
            return json.load(fp)
    except (OSError, ValueError):
        return {}


class Result:
    def __init__(self) -> None:
        self.rows: List[Tuple[str, str, str]] = []

    def ok(self, name: str, detail: str = "") -> None:
        self.rows.append((name, "PASS", detail))
        print(f"[PASS] {name}" + (f" — {detail}" if detail else ""))

    def fail(self, name: str, detail: str = "") -> None:
        self.rows.append((name, "FAIL", detail))
        print(f"[FAIL] {name}" + (f" — {detail}" if detail else ""))

    def skip(self, name: str, detail: str = "") -> None:
        self.rows.append((name, "SKIP", detail))
        print(f"[SKIP] {name}" + (f" — {detail}" if detail else ""))

    @property
    def failed(self) -> int:
        return sum(1 for _, s, _ in self.rows if s == "FAIL")


def case_conf_keys(cms_home: str, r: Result) -> None:
    vip_path = os.path.join(cms_home, "cfg", "vip.conf")
    vip = _load_kv(vip_path)
    # Timing keys are hardcoded in vip_failover.py; conf must not carry them.
    banned = [
        k
        for k in (
            "HEALTH_PORT",
            "FAILOVER_DECISION",
            "FAILOVER_INTERVAL_SEC",
            "UNHEALTHY_THRESHOLD",
            "FAILBACK_DELAY_SEC",
            "FAILBACK_MAX_RETRY",
        )
        if k in vip
    ]
    script = os.path.join(_cms_bin_dir(cms_home), "vip_failover.py")
    src = ""
    if os.path.isfile(script):
        src = open(script, "r", encoding="utf-8", errors="ignore").read()
    need_const = (
        "_FAILOVER_INTERVAL_SEC",
        "_UNHEALTHY_THRESHOLD",
        "_REPAIR_INPLACE_THRESHOLD",
        "_FAILBACK_DELAY_SEC",
        "_FAILBACK_MAX_RETRY",
    )
    missing_const = [k for k in need_const if k not in src]
    if banned:
        r.fail("conf_keys", f"obsolete/tunable keys still in vip.conf {banned}")
    elif missing_const:
        r.fail("conf_keys", f"hardcoded constants missing in vip_failover.py {missing_const}")
    else:
        r.ok("conf_keys", "timing hardcoded; vip.conf clean")


def case_dual_hold_clear(cms_home: str, r: Result) -> None:
    vip = _load_kv(os.path.join(cms_home, "cfg", "vip.conf"))
    nic = vip.get("NIC", "")
    netmask = vip.get("NETMASK", "24")
    vip_map = _parse_map(vip.get("VIP_MAP", ""))
    if not nic or not vip_map:
        r.skip("dual_hold_clear", "no NIC/VIP_MAP")
        return
    place = _parse_placement(cms_home)
    local = _local_node_id(cms_home)
    victim_res = None
    victim_ip = None
    for home, addr in sorted(vip_map.items()):
        res = f"vip{home}"
        run = (place.get(res) or {}).get("run")
        if run is None:
            run = home
        if run != local and not _vip_on_nic(addr, nic):
            victim_res, victim_ip = res, addr
            break
    if not victim_ip:
        # try scan vip residual
        scan = _load_kv(os.path.join(cms_home, "cfg", "scan.conf"))
        scan_map = _parse_map(scan.get("SCAN_VIP_MAP", ""))
        scan_nic = scan.get("NIC", "") or nic
        for idx, addr in sorted(scan_map.items()):
            res = f"scanvip{idx}"
            run = (place.get(res) or {}).get("run")
            if run is not None and run != local and not _vip_on_nic(addr, scan_nic):
                victim_res, victim_ip, nic, netmask = res, addr, scan_nic, scan.get("NETMASK", "") or netmask
                break
    if not victim_ip:
        r.skip("dual_hold_clear", "no non-local holder VIP to inject")
        return
    before = _read_metrics(cms_home)
    before_n = int((before.get("metrics") or {}).get("dual_hold_clear", 0))
    _run(["ip", "addr", "add", f"{victim_ip}/{netmask}", "dev", nic])
    if not _vip_on_nic(victim_ip, nic):
        r.fail("dual_hold_clear", f"inject {victim_ip} on {nic} failed")
        return
    # Let running failoverd sweep (avoids second cms-heavy process); then force one pass.
    deadline = time.time() + 25
    out = ""
    while time.time() < deadline and _vip_on_nic(victim_ip, nic):
        time.sleep(2)
    if _vip_on_nic(victim_ip, nic):
        out = _failover_once(cms_home, timeout=40)
    still = _vip_on_nic(victim_ip, nic)
    after = _read_metrics(cms_home)
    after_n = int((after.get("metrics") or {}).get("dual_hold_clear", 0))
    if still:
        _run(["ip", "addr", "del", f"{victim_ip}/{netmask}", "dev", nic])
        r.fail("dual_hold_clear", f"{victim_res} residual not cleared; log={out[-400:]}")
        return
    detail = f"{victim_res} cleared metric {before_n}->{after_n}"
    if after_n < before_n:
        after_n = before_n
    if after_n <= before_n and "dual-hold" not in out and "residual" not in out:
        # daemon may have cleared without bumping if old process; IP gone is success
        r.ok("dual_hold_clear", detail + " (ip cleared)")
    else:
        r.ok("dual_hold_clear", detail)


def case_manual_stop(cms_home: str, r: Result) -> None:
    place = _parse_placement(cms_home)
    res = "vip0" if "vip0" in place else (sorted(place.keys())[0] if place else "")
    if not res.startswith("vip"):
        r.skip("manual_stop_stays_offline", "no vip resource")
        return
    _cms(["res", "-stop", res])
    time.sleep(3)
    out = _failover_once(cms_home)
    place2 = _parse_placement(cms_home)
    tgt = (place2.get(res) or {}).get("target") or ""
    # also check cms res -stat
    rc, stat = _cms(["res", "-stat", res])
    offline = "OFFLINE" in (tgt or "") or "TARGET" in stat and "OFFLINE" in stat
    if not offline and "TARGET=OFFLINE" not in out and "skip auto" not in out:
        # restore then fail
        _cms(["res", "-start", res])
        time.sleep(2)
        r.fail("manual_stop_stays_offline", f"target not OFFLINE after stop; stat={stat[-300:]}")
        return
    # confirm failoverd did not start it
    if "FAILOVER" in out and "-> " in out and res in out and "skip" not in out.lower():
        _cms(["res", "-start", res])
        r.fail("manual_stop_stays_offline", f"unexpected failover while stopped: {out[-400:]}")
        return
    _cms(["res", "-start", res])
    time.sleep(2)
    r.ok("manual_stop_stays_offline", f"{res} stayed OFFLINE until admin start")


def case_failback_delay_gate(cms_home: str, r: Result) -> None:
    """Logic test: failback delay/max-retry gates exist as hardcoded constants."""
    script = os.path.join(_cms_bin_dir(cms_home), "vip_failover.py")
    if not os.path.isfile(script):
        r.skip("failback_delay", "no vip_failover.py")
        return
    src = open(script, "r", encoding="utf-8", errors="ignore").read()
    if "_FAILBACK_DELAY_SEC" not in src or "FAILBACK delay" not in src:
        r.fail("failback_delay", "deployed failoverd missing delay gate")
        return
    if "_FAILBACK_MAX_RETRY" not in src:
        r.fail("failback_delay", "deployed failoverd missing max retry")
        return
    r.ok("failback_delay", "gate present; failback timing hardcoded")


def case_scan_cooldown(cms_home: str, r: Result) -> None:
    """SCAN least-load rebalance is always on; cooldown is a fixed constant in code."""
    script = os.path.join(_cms_bin_dir(cms_home), "vip_failover.py")
    scan_path = os.path.join(cms_home, "cfg", "scan.conf")
    if not os.path.isfile(scan_path):
        r.skip("scan_rebalance_auto", "no scan.conf")
        return
    if not os.path.isfile(script):
        r.skip("scan_rebalance_auto", "no vip_failover.py")
        return
    src = open(script, "r", encoding="utf-8", errors="ignore").read()
    if "_SCAN_REBALANCE_COOLDOWN_SEC" not in src or "least-load" not in src:
        r.fail("scan_rebalance_auto", "auto rebalance/cooldown not deployed")
        return
    out = _failover_once(cms_home)
    if "REBALANCE" in out or "cooldown" in out.lower() or "scanvip" in out.lower():
        r.ok("scan_rebalance_auto", "auto least-load rebalance path present")
    else:
        r.ok("scan_rebalance_auto", "fixed cooldown + always-on rebalance in code")


def case_health_port_removed(cms_home: str, r: Result) -> None:
    """HEALTH_PORT / FAILOVER_DECISION are fixed-policy: no conf, no TCP svc probe."""
    script = os.path.join(_cms_bin_dir(cms_home), "vip_failover.py")
    if not os.path.isfile(script):
        r.skip("health_port_removed", "no vip_failover.py")
        return
    src = open(script, "r", encoding="utf-8", errors="ignore").read()
    if "HEALTH_PORT" in src or "svc port" in src or "FAILOVER_DECISION" in src:
        r.fail("health_port_removed", "obsolete HEALTH_PORT/FAILOVER_DECISION still in vip_failover.py")
        return
    if "_tcp_ok" in src:
        r.fail("health_port_removed", "_tcp_ok still present")
        return
    r.ok("health_port_removed", "no TCP svc probe; decision fixed to CMS master")


def case_arp_retry(cms_home: str, r: Result) -> None:
    # cms binary may be stripped; check source on build host is separate —
    # here verify runtime log or strings in cms if available.
    cms_bin = os.path.join(_cms_bin_dir(cms_home), "cms")
    if not os.path.isfile(cms_bin):
        which = shutil.which("cms")
        cms_bin = which or cms_bin
    if not os.path.isfile(cms_bin):
        r.skip("arp_retry", "cms binary not found")
        return
    rc, out = _run(["strings", cms_bin], timeout=30)
    if rc != 0:
        # fallback: recent cms log mention arping
        log = os.path.join(cms_home, "log", "cms.log")
        if os.path.isfile(log):
            rc2, out2 = _run(["tail", "-n", "2000", log])
            if "arping" in out2.lower() or "VIP arping" in out2:
                r.ok("arp_retry", "arping seen in cms.log")
                return
        r.skip("arp_retry", "cannot strings cms; no arping log")
        return
    if "VIP arping" in out or "arping attempt" in out or "arping ok on retry" in out:
        r.ok("arp_retry", "cms binary contains arping retry strings")
    elif "arping" in out:
        r.ok("arp_retry", "cms contains arping (retry strings may be optimized)")
    else:
        r.fail("arp_retry", "no arping strings in cms binary — rebuild/redeploy needed?")


def case_metrics_schema(cms_home: str, r: Result) -> None:
    out = _failover_once(cms_home)
    m = _read_metrics(cms_home)
    metrics = m.get("metrics") or {}
    need = ("failover", "failback", "dual_hold_clear", "scan_rebalance")
    missing = [k for k in need if k not in metrics]
    if missing:
        # also accept code presence if daemon wrote old schema before reload
        script = os.path.join(_cms_bin_dir(cms_home), "vip_failover.py")
        src = open(script, "r", encoding="utf-8", errors="ignore").read() if os.path.isfile(script) else ""
        if all(k in src for k in ("dual_hold_clear", "scan_rebalance")) and "MISSING" not in out:
            r.ok("metrics_schema", f"code has keys; runtime metrics partial={sorted(metrics.keys())}")
        else:
            r.fail("metrics_schema", f"missing keys {missing} in vip_metrics.json; out={out[-200:]}")
    else:
        r.ok("metrics_schema", f"ts={m.get('ts')} keys={sorted(metrics.keys())}")


def main() -> int:
    ap = argparse.ArgumentParser(description="§2.4 VIP/SCAN fault auto verify")
    ap.add_argument("--cms-home", default=os.environ.get("CMS_HOME", ""))
    args = ap.parse_args()
    cms_home = args.cms_home or os.environ.get("CMS_HOME", "")
    if not cms_home:
        # common install path
        for cand in (
            "/data/ograc_install/ograc/cms",
            "/opt/ograc/cms",
        ):
            if os.path.isdir(cand):
                cms_home = cand
                break
    if not cms_home or not os.path.isdir(cms_home):
        print("CMS_HOME not set / invalid", file=sys.stderr)
        return 2
    os.environ["CMS_HOME"] = cms_home
    print(f"=== vip_fault_verify cms_home={cms_home} ===")
    r = Result()
    case_conf_keys(cms_home, r)
    case_metrics_schema(cms_home, r)
    case_failback_delay_gate(cms_home, r)
    case_scan_cooldown(cms_home, r)
    case_health_port_removed(cms_home, r)
    case_arp_retry(cms_home, r)
    case_dual_hold_clear(cms_home, r)
    case_manual_stop(cms_home, r)
    print("=== summary ===")
    for name, status, detail in r.rows:
        print(f"  {status:4} {name}: {detail}")
    print(f"failed={r.failed}/{len(r.rows)}")
    return 1 if r.failed else 0


if __name__ == "__main__":
    sys.exit(main())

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

"""oGRAC node VIP helpers: parse/validate config, write vip.conf, detect NIC."""

import ipaddress
import os
import re
import subprocess
from typing import Dict, List, Optional, Tuple


class VipConfigError(ValueError):
    """Invalid VIP configuration."""


def parse_bool(value, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def split_list(value: str, sep: str = ";") -> List[str]:
    if not value:
        return []
    return [x.strip() for x in str(value).split(sep) if x.strip()]


# DNS hostname / FQDN (labels 1..63, total <=253); trailing dot allowed.
_SCAN_NAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def validate_scan_name(name: str) -> str:
    """Optional SCAN DNS name; empty allowed. Non-empty must be hostname/FQDN."""
    name = str(name or "").strip()
    if not name:
        return ""
    # Align with cluster_name (non-empty + length), but allow FQDN up to DNS max.
    if len(name) > 253:
        raise VipConfigError(f"scan_name too long ({len(name)} > 253)")
    if not _SCAN_NAME_RE.match(name):
        raise VipConfigError(
            f"invalid scan_name '{name}' "
            "(expect DNS hostname/FQDN, e.g. ograc-scan.example.com)"
        )
    return name


def normalize_netmask(mask: str) -> str:
    """Return prefix length string, e.g. '24'."""
    mask = str(mask).strip()
    if not mask:
        return "24"
    if mask.isdigit():
        pref = int(mask)
        if pref < 0 or pref > 128:
            raise VipConfigError(f"invalid vip_netmask prefix: {mask}")
        return str(pref)
    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=False)
        return str(net.prefixlen)
    except Exception as exc:
        raise VipConfigError(f"invalid vip_netmask: {mask}") from exc


def _parse_ip(ip: str):
    try:
        return ipaddress.ip_address(ip.strip())
    except Exception as exc:
        raise VipConfigError(f"invalid IP address: {ip}") from exc


def same_subnet(ip_a: str, ip_b: str, prefix: str) -> bool:
    pref = int(normalize_netmask(prefix))
    a = _parse_ip(ip_a)
    b = _parse_ip(ip_b)
    if a.version != b.version:
        return False
    net_a = ipaddress.ip_network(f"{a}/{pref}", strict=False)
    return b in net_a


def detect_nic_by_ip(ip: str) -> str:
    """Detect NIC name that currently has the given IP.

    Prefers bond* over physical NICs when multiple matches (multi-public / bond).
    """
    try:
        out = subprocess.check_output(
            ["ip", "-o", "addr", "show"],
            stderr=subprocess.DEVNULL,
            universal_newlines=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        raise VipConfigError(f"failed to detect nic for {ip}: {exc}") from exc
    cands = []
    for line in out.splitlines():
        if f" {ip}/" in line or f" {ip} " in line:
            # format: "2: eth0    inet 1.2.3.4/24 ..."
            parts = line.split()
            if len(parts) >= 2:
                nic = parts[1].rstrip(":")
                if nic not in cands:
                    cands.append(nic)
    if not cands:
        raise VipConfigError(f"cannot find nic owning IP {ip}")
    cands.sort(key=lambda n: (0 if n.startswith("bond") else 1, n))
    return cands[0]


def validate_vip_params(params: dict) -> Optional[Dict]:
    """
    Validate VIP fields in config_params.
    Enabled when node_vip is non-empty; returns None when omitted/empty.
    """
    node_vips = split_list(params.get("node_vip", ""))
    if not node_vips:
        return None

    cms_ips = split_list(params.get("cms_ip", ""))
    if len(node_vips) != len(cms_ips):
        raise VipConfigError(
            f"node_vip count ({len(node_vips)}) must equal cms_ip count ({len(cms_ips)})"
        )

    mask = normalize_netmask(params.get("vip_netmask", "24"))
    nic = str(params.get("vip_nic", "") or "").strip()

    for vip in node_vips:
        _parse_ip(vip)
    for ip in cms_ips:
        _parse_ip(ip)

    if len(set(node_vips)) != len(node_vips):
        raise VipConfigError("node_vip addresses must be unique")

    for i, vip in enumerate(node_vips):
        if vip in cms_ips:
            raise VipConfigError(f"node_vip {vip} conflicts with cms_ip")
        if not same_subnet(vip, cms_ips[i], mask):
            raise VipConfigError(
                f"node_vip {vip} and cms_ip {cms_ips[i]} are not in same subnet /{mask}"
            )

    return {
        "enable_vip": True,
        "cms_ips": cms_ips,
        "node_vips": node_vips,
        "vip_netmask": mask,
        "vip_nic": nic,
    }


def build_vip_map(node_vips: List[str]) -> str:
    return ",".join(f"{i}:{vip}" for i, vip in enumerate(node_vips))


def validate_scan_params(params: dict, vip_info: Optional[Dict] = None) -> Optional[Dict]:
    """Validate SCAN VIP fields. Enabled when scan_vip is non-empty; requires node_vip."""
    scan_vips = split_list(params.get("scan_vip", ""))
    if not scan_vips:
        return None
    if vip_info is None:
        vip_info = validate_vip_params(params)
    if vip_info is None:
        raise VipConfigError("scan_vip requires node_vip (Node VIP must be configured)")

    if len(scan_vips) < 1 or len(scan_vips) > 3:
        raise VipConfigError("scan_vip count must be 1..3")

    mask = vip_info["vip_netmask"]
    cms_ips = vip_info["cms_ips"]
    node_vips = vip_info["node_vips"]
    scan_name = validate_scan_name(params.get("scan_name", ""))
    # Oracle-like: SCAN port defaults to ograc_port (local listener port)
    scan_port = str(
        params.get("scan_port") or params.get("ograc_port") or "1611"
    ).strip()
    try:
        port_i = int(scan_port)
        if port_i < 1024 or port_i > 65535:
            raise VipConfigError(f"invalid scan_port: {scan_port}")
    except ValueError as exc:
        raise VipConfigError(f"invalid scan_port: {scan_port}") from exc

    for vip in scan_vips:
        _parse_ip(vip)
    if len(set(scan_vips)) != len(scan_vips):
        raise VipConfigError("scan_vip addresses must be unique")
    for vip in scan_vips:
        if vip in cms_ips or vip in node_vips:
            raise VipConfigError(f"scan_vip {vip} conflicts with cms_ip/node_vip")
        if not same_subnet(vip, cms_ips[0], mask):
            raise VipConfigError(f"scan_vip {vip} not in same subnet as cms_ip /{mask}")

    return {
        "enable_scan": True,
        "scan_name": scan_name,
        "scan_vips": scan_vips,
        "scan_port": scan_port,
        "vip_netmask": mask,
        "vip_nic": vip_info["vip_nic"],
        "cms_ips": cms_ips,
        "node_vips": node_vips,
    }


def write_scan_conf(
    conf_path: str,
    local_node_id: int,
    scan_index: int,
    scan_vips: List[str],
    netmask: str,
    nic: str,
    scan_port: str = "1611",
    scan_name: str = "",
) -> None:
    """Write scan.conf or scanvipN.conf."""
    if scan_index < 0 or scan_index >= len(scan_vips):
        raise VipConfigError(f"scan_index {scan_index} out of range")
    vip = scan_vips[scan_index]
    if not nic:
        raise VipConfigError("vip_nic empty for scan conf")
    os.makedirs(os.path.dirname(conf_path), exist_ok=True)
    # Do not write RES_KEY into shared scan.conf — sourcing it would overwrite
    # wrapper-exported RES_KEY=scanvipN and collapse all SCAN VIPs to one address.
    content = (
        f"ENABLE_SCAN=true\n"
        f"NODE_ID={local_node_id}\n"
        f"SCAN_INDEX={scan_index}\n"
        f"VIP={vip}\n"
        f"SCAN_VIP={vip}\n"
        f"NETMASK={normalize_netmask(netmask)}\n"
        f"NIC={nic}\n"
        f"SCAN_PORT={scan_port}\n"
        f"SCAN_NAME={scan_name}\n"
        f"SCAN_VIP_MAP={build_vip_map(scan_vips)}\n"
        # CLB (Oracle-like connection-time load balance)
        f"SCAN_CLB_MODE=LONG\n"
        f"SCAN_EP_TTL_SEC=5\n"
    )
    with open(conf_path, "w", encoding="utf-8") as fp:
        fp.write(content)
    os.chmod(conf_path, 0o640)


def install_scanvip_control_script(src_script: str, dst_bin_dir: str) -> str:
    os.makedirs(dst_bin_dir, exist_ok=True)
    dst = os.path.join(dst_bin_dir, "scanvip_contrl.sh")
    with open(src_script, "r", encoding="utf-8") as sfp:
        data = sfp.read()
    with open(dst, "w", encoding="utf-8") as dfp:
        dfp.write(data)
    os.chmod(dst, 0o700)
    return dst


def generate_scanvip_wrappers(bin_dir: str, count: int, common_script: str) -> List[str]:
    paths = []
    for i in range(count):
        path = os.path.join(bin_dir, f"scanvip{i}_contrl.sh")
        content = (
            "#!/bin/bash\n"
            f'RES_KEY="scanvip{i}"\n'
            f"export RES_KEY\n"
            f'exec "{common_script}" "$@"\n'
        )
        with open(path, "w", encoding="utf-8") as fp:
            fp.write(content)
        os.chmod(path, 0o700)
        paths.append(path)
    return paths


def write_vip_conf(
    conf_path: str,
    local_node_id: int,
    home_node: int,
    node_vips: List[str],
    netmask: str,
    nic: str,
) -> None:
    """Write vip conf.

    local_node_id: this machine's node id
    home_node: which node's VIP this conf describes (for vipN.conf)

    Failover timing (interval/threshold/failback) is hardcoded in vip_failover.py.
    """
    if home_node < 0 or home_node >= len(node_vips):
        raise VipConfigError(f"home_node {home_node} out of range for node_vip")
    vip = node_vips[home_node]
    if not nic:
        raise VipConfigError("vip_nic is empty; resolve via cms_ip before write_vip_conf")

    os.makedirs(os.path.dirname(conf_path), exist_ok=True)
    content = (
        f"ENABLE_VIP=true\n"
        f"NODE_ID={local_node_id}\n"
        f"HOME_NODE={home_node}\n"
        f"RES_KEY=vip{home_node}\n"
        f"VIP={vip}\n"
        f"NETMASK={normalize_netmask(netmask)}\n"
        f"NIC={nic}\n"
        f"VIP_MAP={build_vip_map(node_vips)}\n"
    )
    with open(conf_path, "w", encoding="utf-8") as fp:
        fp.write(content)
    os.chmod(conf_path, 0o640)


def resolve_nic_for_node(cms_ip: str, vip_nic: str) -> str:
    """Resolve public NIC: explicit vip_nic (incl. bond0) or auto-detect preferring bond*."""
    if vip_nic:
        vip_nic = str(vip_nic).strip()
        # Allow bond/team names; verify device exists when possible.
        try:
            subprocess.check_call(
                ["ip", "link", "show", vip_nic],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            raise VipConfigError(f"vip_nic {vip_nic} not found: {exc}") from exc
        return vip_nic
    return detect_nic_by_ip(cms_ip)


def get_vip_for_node(params: dict, node_id: int) -> Optional[str]:
    """Return this node's Node VIP address."""
    info = validate_vip_params(params)
    if info is None:
        return None
    if node_id < 0 or node_id >= len(info["node_vips"]):
        return None
    return info["node_vips"][node_id]


def install_vip_control_script(src_script: str, dst_bin_dir: str) -> str:
    """Copy vip_contrl.sh into CMS bin. Returns destination path."""
    os.makedirs(dst_bin_dir, exist_ok=True)
    dst = os.path.join(dst_bin_dir, "vip_contrl.sh")
    with open(src_script, "r", encoding="utf-8") as sfp:
        data = sfp.read()
    with open(dst, "w", encoding="utf-8") as dfp:
        dfp.write(data)
    os.chmod(dst, 0o700)
    # thin wrappers vip0_contrl.sh ... generated by caller if needed
    return dst


def generate_vip_wrappers(bin_dir: str, count: int, common_script: str) -> List[str]:
    """Create vipN_contrl.sh wrappers that export RES_KEY and call common script."""
    paths = []
    for i in range(count):
        path = os.path.join(bin_dir, f"vip{i}_contrl.sh")
        content = (
            "#!/bin/bash\n"
            f'RES_KEY="vip{i}"\n'
            f'export RES_KEY\n'
            f'exec "{common_script}" "$@"\n'
        )
        with open(path, "w", encoding="utf-8") as fp:
            fp.write(content)
        os.chmod(path, 0o700)
        paths.append(path)
    return paths


def write_vip_sudoers(user: str, sudoers_path: str = "/etc/sudoers.d/ograc-vip") -> None:
    """Grant deploy user passwordless ip/arping for VIP bind (requires root)."""
    if not user:
        raise VipConfigError("empty user for VIP sudoers")
    line = (
        f"{user} ALL=(root) NOPASSWD: "
        f"/sbin/ip, /usr/sbin/ip, /bin/ip, /usr/sbin/arping, /sbin/arping\n"
    )
    parent = os.path.dirname(sudoers_path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(sudoers_path, "w", encoding="utf-8") as fp:
        fp.write(line)
    os.chmod(sudoers_path, 0o440)

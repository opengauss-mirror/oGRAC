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
CMS startup module -- full replacement for start_cms.sh + cms_start2.sh.

Actions:
  - install_cms:    GCC preparation + node registration (first install)
  - start_cms:      Start CMS server background process
  - init_container: Container-mode GCC preparation + node registration
  - start2 / stop2 / check2: Daily start/stop shortcuts (replaces cms_start2.sh)

Usage:
  1. Module import: from cms_startup import CmsStartup; CmsStartup(cfg).start_cms()
  2. CLI:           python3 cms_startup.py --process start_cms
  3. CLI (v2):      python3 cms_startup.py -start / -stop / -check
"""

import os
import sys
import argparse
import time
import subprocess
import tempfile

CUR_DIR = os.path.dirname(os.path.abspath(__file__))
if CUR_DIR not in sys.path:
    sys.path.insert(0, CUR_DIR)

from config import get_config
from log_config import get_logger
from utils import exec_popen, run_cmd, CommandError, ensure_file

LOGGER = get_logger()

# vip_utils lives in sibling ograc_common
_ACTION_DIR = os.path.dirname(CUR_DIR)
if _ACTION_DIR not in sys.path:
    sys.path.insert(0, _ACTION_DIR)
try:
    from ograc_common.vip_utils import (
        generate_scanvip_wrappers,
        generate_vip_wrappers,
        install_scanvip_control_script,
        install_vip_control_script,
        parse_bool,
        resolve_nic_for_node,
        split_list,
        validate_scan_params,
        validate_vip_params,
        write_scan_conf,
        write_vip_conf,
        VipConfigError,
    )
except ImportError:
    validate_vip_params = None
    validate_scan_params = None
    write_vip_conf = None
    write_scan_conf = None
    generate_vip_wrappers = None
    generate_scanvip_wrappers = None
    install_vip_control_script = None
    install_scanvip_control_script = None
    resolve_nic_for_node = None
    parse_bool = None
    split_list = None
    VipConfigError = Exception  # noqa: N816
    LOGGER.warning("vip_utils not available; VIP feature disabled")



class ClusterConfig:
    """
    Parse cluster.ini (INI-style with shell array syntax).

    Example format:
        NODE_ID = 0
        CLUSTER_SIZE = 2
        NODE_IP[0] = 192.168.1.1
        NODE_IP[1] = 192.168.1.2
        CMS_PORT[0] = 14587
    """

    def __init__(self, config_file):
        self._scalars = {}
        self._arrays = {}
        self._parse(config_file)

    def _parse(self, path):
        if not os.path.exists(path):
            raise FileNotFoundError(f"Cluster config not found: {path}")
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip()
                if "[" in key and key.endswith("]"):
                    base = key[:key.index("[")]
                    idx = int(key[key.index("[") + 1:-1])
                    self._arrays.setdefault(base, {})[idx] = value
                else:
                    self._scalars[key] = value

    def get(self, key, default=""):
        return self._scalars.get(key, default)

    def get_int(self, key, default=0):
        v = self._scalars.get(key)
        return int(v) if v is not None else default

    def get_array(self, key):
        """Return ordered list sorted by index."""
        arr = self._arrays.get(key, {})
        if not arr:
            return []
        max_idx = max(arr.keys())
        return [arr.get(i, "") for i in range(max_idx + 1)]

    def __contains__(self, key):
        return key in self._scalars or key in self._arrays



class CmsStartup:
    """
    CMS startup operations -- full replacement for start_cms.sh logic.

    Loads cluster.ini and deploy configuration on init.
    """

    def __init__(self, cluster_config_path=None, is_rerun=False):
        self._cfg = get_config()
        self.paths = self._cfg.paths

        self.deploy_mode = self._cfg.deploy.deploy_mode
        self.ograc_in_container = self._cfg.deploy.ograc_in_container
        self.metadata_fs = self._cfg.deploy.storage_metadata_fs

        self.cms_home = os.environ.get("CMS_HOME", self.paths.cms_home)
        self.cms_install_path = os.path.join(self.cms_home, "service")

        if cluster_config_path is None:
            cluster_config_path = os.path.join(self.cms_home, "cfg", "cluster.ini")
        if not os.path.exists(cluster_config_path):
            raise FileNotFoundError(f"Cluster config not found: {cluster_config_path}")
        self.cluster = ClusterConfig(cluster_config_path)

        self.node_id = self.cluster.get_int("NODE_ID", 0)
        self.cluster_size = self.cluster.get_int("CLUSTER_SIZE", 2)
        self.node_ips = self.cluster.get_array("NODE_IP")
        self.cms_ports = self.cluster.get_array("CMS_PORT")
        self.gcc_home = self.cluster.get("GCC_HOME", "")
        # When imported via ograc_deploy, sys.modules['config'] may be action/config.py
        # (PathConfig without cms_log_dir). Fall back to $OGRAC_HOME/log/cms.
        cms_log_dir = getattr(self.paths, "cms_log_dir", None)
        if not cms_log_dir:
            ograc_home = getattr(self.paths, "ograc_home", None) or os.path.dirname(
                self.cms_home.rstrip(os.sep)
            )
            cms_log_dir = os.path.join(ograc_home, "log", "cms")
        self.status_log = self.cluster.get(
            "STATUS_LOG",
            os.path.join(cms_log_dir, "CmsStatus.log"),
        )
        self.use_gss = self.cluster.get("USE_GSS", "False")

        self.is_rerun = is_rerun
        self.cms_bin = os.path.join(self.cms_install_path, "bin", "cms")

        self._ensure_ld_library_path()

    def _ensure_ld_library_path(self):
        """Inject cms lib/add-ons into LD_LIBRARY_PATH for all child processes."""
        lib_dir = os.path.join(self.cms_install_path, "lib")
        addons_dir = os.path.join(self.cms_install_path, "add-ons")
        existing = os.environ.get("LD_LIBRARY_PATH", "")
        needed = [lib_dir, addons_dir]
        parts = existing.split(":") if existing else []
        for d in needed:
            if d not in parts:
                parts.insert(0, d)
        os.environ["LD_LIBRARY_PATH"] = ":".join(parts)

    def _cms_cmd(self, subcmd):
        """Execute a cms command (sources .bashrc for environment)."""
        full = f"source ~/.bashrc 2>/dev/null; {self.cms_bin} {subcmd}"
        return run_cmd(full, f"cms {subcmd} failed")

    def _cms_res_exists(self, name):
        ret, stdout, _ = exec_popen(
            f"source ~/.bashrc 2>/dev/null; {self.cms_bin} res -list"
        )
        if ret != 0:
            return False
        name = name.lower()
        for line in stdout.splitlines():
            cols = line.split()
            if cols and cols[0].lower() == name:
                return True
        return False

    def _add_rbps_res(self):
        rbps_script = os.path.join(self.cms_install_path, "bin", "rbps_contrl.sh")
        if not os.path.isfile(rbps_script):
            LOGGER.warning("skip rbps cms resource, script not found: %s", rbps_script)
            return
        if self._cms_res_exists("rbps"):
            LOGGER.info("rbps cms resource already exists")
            return
        self._cms_cmd(f'res -add rbps -type rbps -attr "script={rbps_script}"')

    def _vip_params(self):
        if validate_vip_params is None:
            return None
        try:
            return validate_vip_params(self._cfg.deploy.raw_params)
        except VipConfigError as exc:
            LOGGER.error("VIP config invalid: %s", exc)
            raise

    def _prepare_vip_files(self, vip_info):
        """Write vip.conf and vip*_contrl.sh under CMS home (script-mode like DSS/DB)."""
        bin_dir = os.path.join(self.cms_install_path, "bin")
        cfg_dir = os.path.join(self.cms_home, "cfg")
        os.makedirs(bin_dir, exist_ok=True)
        os.makedirs(cfg_dir, exist_ok=True)

        src_script = os.path.join(CUR_DIR, "vip_contrl.sh")
        if os.path.isfile(src_script) and install_vip_control_script is not None:
            try:
                common = install_vip_control_script(src_script, bin_dir)
                if generate_vip_wrappers is not None:
                    generate_vip_wrappers(bin_dir, len(vip_info["node_vips"]), common)
            except Exception as exc:
                LOGGER.warning("vip_contrl install skipped: %s", exc)

        # VIP failover daemon (public_path_ok drift) ??still uses cms res -start/-stop
        # + P0/P1 conf tool (check/sync/dns/listener/deps)
        # vip_fault_verify.py is optional QA only ??keep in source tree, do not install to bin
        for name in ("vip_failover.py", "vip_failoverd.sh", "vip_conf_tool.py"):
            src_fo = os.path.join(CUR_DIR, name)
            if not os.path.isfile(src_fo):
                continue
            dst_fo = os.path.join(bin_dir, name)
            with open(src_fo, "r", encoding="utf-8") as sfp:
                data = sfp.read()
            with open(dst_fo, "w", encoding="utf-8") as dfp:
                dfp.write(data)
            os.chmod(dst_fo, 0o700)
        # vip_conf_ops lives under ograc_common ??copy next to tool for runtime import
        ops_src = os.path.join(os.path.dirname(CUR_DIR), "ograc_common", "vip_conf_ops.py")
        if not os.path.isfile(ops_src):
            ops_src = os.path.join(CUR_DIR, "vip_conf_ops.py")
        if os.path.isfile(ops_src):
            dst_ops = os.path.join(bin_dir, "vip_conf_ops.py")
            with open(ops_src, "r", encoding="utf-8") as sfp:
                data = sfp.read()
            with open(dst_ops, "w", encoding="utf-8") as dfp:
                dfp.write(data)
            os.chmod(dst_ops, 0o700)

        node_id = self.node_id
        if node_id < 0 or node_id >= len(vip_info["cms_ips"]):
            raise VipConfigError(f"node_id {node_id} out of range for cms_ip")
        cms_ip = vip_info["cms_ips"][node_id]
        nic = resolve_nic_for_node(cms_ip, vip_info["vip_nic"])
        conf_kw = dict(
            node_vips=vip_info["node_vips"],
            netmask=vip_info["vip_netmask"],
            nic=nic,
        )
        # Cluster-wide vip.conf only (CMS resolves vipN from VIP_MAP).
        write_vip_conf(
            os.path.join(cfg_dir, "vip.conf"),
            node_id,
            node_id,
            **conf_kw,
        )
        # Drop legacy per-resource vipN.conf if present from older installs.
        for i in range(len(vip_info["node_vips"])):
            legacy = os.path.join(cfg_dir, f"vip{i}.conf")
            if os.path.isfile(legacy):
                try:
                    os.remove(legacy)
                except OSError:
                    pass
        tool = os.path.join(bin_dir, "vip_conf_tool.py")
        if os.path.isfile(tool):
            ret, out, err = exec_popen(
                f"python3 -u {tool} heal --cms-home {self.cms_home}; "
                f"python3 -u {tool} listener --cms-home {self.cms_home}"
            )
            if ret != 0:
                LOGGER.warning("vip_conf_tool heal/listener: %s", err or out)
        LOGGER.info("VIP conf/scripts prepared under %s", self.cms_home)
        return bin_dir

    def _scan_params(self, vip_info):
        if validate_scan_params is None:
            return None
        try:
            return validate_scan_params(self._cfg.deploy.raw_params, vip_info)
        except VipConfigError as exc:
            LOGGER.error("SCAN config invalid: %s", exc)
            raise

    def _prepare_scan_files(self, vip_info, scan_info):
        bin_dir = os.path.join(self.cms_install_path, "bin")
        cfg_dir = os.path.join(self.cms_home, "cfg")
        os.makedirs(bin_dir, exist_ok=True)
        os.makedirs(cfg_dir, exist_ok=True)
        src_script = os.path.join(CUR_DIR, "scanvip_contrl.sh")
        if os.path.isfile(src_script) and install_scanvip_control_script is not None:
            try:
                common = install_scanvip_control_script(src_script, bin_dir)
                if generate_scanvip_wrappers is not None:
                    generate_scanvip_wrappers(bin_dir, len(scan_info["scan_vips"]), common)
            except Exception as exc:
                LOGGER.warning("scanvip_contrl install skipped: %s", exc)
        # Instance REG is in ogracd (srv_scan_register.c); no Python register helper.
        node_id = self.node_id
        cms_ip = vip_info["cms_ips"][node_id]
        nic = resolve_nic_for_node(cms_ip, scan_info["vip_nic"] or vip_info["vip_nic"])
        # Cluster-wide scan.conf only (CMS resolves scanvipN from SCAN_VIP_MAP).
        write_scan_conf(
            os.path.join(cfg_dir, "scan.conf"),
            node_id,
            0,
            scan_info["scan_vips"],
            scan_info["vip_netmask"],
            nic,
            scan_info["scan_port"],
            scan_info.get("scan_name", ""),
        )
        for i in range(len(scan_info["scan_vips"])):
            legacy = os.path.join(cfg_dir, f"scanvip{i}.conf")
            if os.path.isfile(legacy):
                try:
                    os.remove(legacy)
                except OSError:
                    pass
        LOGGER.info("SCAN conf/scripts prepared under %s", self.cms_home)
        return bin_dir

    def _start_vip_failoverd(self):
        """Builtin CMS arbitration; start Python daemon only if CMS_VIP_FAILOVERD=1."""
        if os.environ.get("CMS_VIP_FAILOVERD", "").strip() not in ("1", "true", "yes", "on"):
            LOGGER.info("skip vip_failoverd on node %s", self.node_id)
            self._stop_vip_failoverd()
            return
        script = os.path.join(self.cms_install_path, "bin", "vip_failoverd.sh")
        conf = os.path.join(self.cms_home, "cfg", "vip.conf")
        if not os.path.isfile(script) or not os.path.isfile(conf):
            return
        LOGGER.info("starting vip_failoverd on node %s (CMS_VIP_FAILOVERD=1)", self.node_id)
        ret, out, err = exec_popen(
            f"source ~/.bashrc 2>/dev/null; "
            f"CMS_HOME={self.cms_home} {script} start"
        )
        if ret != 0:
            LOGGER.warning("vip_failoverd start failed ret=%s err=%s", ret, err or out)

    def _stop_vip_failoverd(self):
        script = os.path.join(self.cms_install_path, "bin", "vip_failoverd.sh")
        if not os.path.isfile(script):
            return
        ret, _, _ = exec_popen(
            f"source ~/.bashrc 2>/dev/null; "
            f"CMS_HOME={self.cms_home} {script} stop"
        )
        if ret != 0:
            LOGGER.warning("vip_failoverd stop returned %s", ret)

    def _prepare_vip_assets(self):
        """Install-time: write conf/scripts only. Do NOT cms res -add yet.

        Add/start vipN only when that node starts, so vip_failoverd
        cannot relocate vip1 onto node0 while node1 is still installing.
        """
        vip_info = self._vip_params()
        # SCAN depends on node VIP; reject scan_vip without node_vip
        # even when VIP assets are skipped.
        scan_info = self._scan_params(vip_info)
        if vip_info is None:
            LOGGER.info("node_vip empty or unset, skip VIP assets")
            return None
        bin_dir = self._prepare_vip_files(vip_info)
        if scan_info is not None:
            self._prepare_scan_files(vip_info, scan_info)
        LOGGER.info(
            "VIP/SCAN files prepared on node %s (cms res -add deferred to node start)",
            self.node_id,
        )
        return bin_dir

    def _register_local_vip_res(self):
        """After this node starts CMS: add vip{node_id}; node0 also adds scanvip*.

        Returns bin_dir or None when VIP disabled.
        """
        vip_info = self._vip_params()
        if vip_info is None:
            return None
        bin_dir = self._prepare_vip_files(vip_info)
        scan_info = self._scan_params(vip_info)
        if scan_info is not None:
            self._prepare_scan_files(vip_info, scan_info)

        # Only this node's home VIP ? never pre-register peer vipN.
        # empty script= -> CMS built-in cms_vip_do_*
        if self.node_id < 0 or self.node_id >= len(vip_info["node_vips"]):
            LOGGER.warning("node_id %s out of VIP_MAP range, skip res -add", self.node_id)
            return bin_dir
        name = f"vip{self.node_id}"
        vip_attrs = (
            f'script=,home_node={self.node_id},'
            f'start_timeout=30000,stop_timeout=30000,'
            f'check_timeout=10000,check_interval=1000,HB_TIMEOUT=5000,RESTART_TIMES=3'
        )
        if self._cms_res_exists(name):
            LOGGER.info("cms resource %s already exists, ensure builtin VIP attrs", name)
            self._cms_cmd(f'res -edit {name} -attr "{vip_attrs}"')
        else:
            self._cms_cmd(f'res -add {name} -type vip -attr "{vip_attrs}"')
            LOGGER.info(
                "added cms resource %s (home_node=%s, builtin C VIP) after node start",
                name,
                self.node_id,
            )

        # SCAN VIP: register once from node0 (cluster placement), not per peer VIP.
        if self.node_id == 0 and scan_info is not None:
            for i in range(len(scan_info["scan_vips"])):
                sname = f"scanvip{i}"
                sv_attrs = (
                    f'script=,start_timeout=30000,stop_timeout=30000,'
                    f'check_timeout=10000,check_interval=1000,HB_TIMEOUT=5000,RESTART_TIMES=3'
                )
                if self._cms_res_exists(sname):
                    LOGGER.info("cms resource %s already exists, ensure builtin SCANVIP attrs", sname)
                    self._cms_cmd(f'res -edit {sname} -attr "{sv_attrs}"')
                    continue
                self._cms_cmd(f'res -add {sname} -type scanvip -attr "{sv_attrs}"')
                LOGGER.info("added cms resource %s (type=scanvip, builtin C) on node0 start", sname)
        return bin_dir

    def _scanvip_is_online(self, name):
        """True if cms stat shows this scanvip ONLINE with TARGET ONLINE on any node."""
        ret, out, _ = exec_popen(
            "source ~/.bashrc 2>/dev/null; cms stat 2>/dev/null | "
            f"awk -v n={name} 'NR==1 {{next}} $2==n && $3==\"ONLINE\" && $5==\"ONLINE\" {{found=1}} "
            "END {if (found) exit 0; exit 1}'"
        )
        return ret == 0

    def _ensure_scanvips_started(self):
        """Start registered scanvip* that are still OFFLINE after install/start.

        Always pin start to the local node (`-node {node_id}`). During node0 install,
        peers are often not up yet; starting without -node may schedule onto node1 and
        then get stopped (TARGET left OFFLINE). Failoverd least-load rebalances later.
        """
        names = []
        vip_info = self._vip_params()
        scan_info = self._scan_params(vip_info) if vip_info else None
        if scan_info is not None:
            names = [f"scanvip{i}" for i in range(len(scan_info["scan_vips"]))]
        if not names:
            ret_s, out_s, _ = exec_popen(
                "source ~/.bashrc 2>/dev/null; cms res -list | "
                "awk 'NR>1 {print $1}' | grep -i '^scanvip' || true"
            )
            names = [ln.strip() for ln in (out_s or "").splitlines() if ln.strip()]
        if not names:
            LOGGER.info("no scanvip resources to start")
            return
        for name in names:
            if not self._cms_res_exists(name):
                LOGGER.info("cms resource %s not registered yet, skip start", name)
                continue
            if self._scanvip_is_online(name):
                LOGGER.info("%s already ONLINE, skip", name)
                continue
            for attempt in (1, 2):
                LOGGER.info(
                    "starting %s on local node %s (attempt %s)",
                    name,
                    self.node_id,
                    attempt,
                )
                ret_sv, out_sv, err_sv = exec_popen(
                    f"source ~/.bashrc 2>/dev/null; "
                    f"cms res -start {name} -node {self.node_id}"
                )
                if ret_sv == 0 and self._scanvip_is_online(name):
                    break
                LOGGER.warning(
                    "start %s on node %s returned %s: %s %s",
                    name,
                    self.node_id,
                    ret_sv,
                    out_sv,
                    err_sv,
                )
                time.sleep(2)

    def _wait_for_success(self, attempts, check_fn, label=""):
        """Wait for check_fn to return True, up to `attempts` seconds."""
        for i in range(attempts):
            if check_fn():
                return True
            time.sleep(1)
        LOGGER.warning(f"wait_for_success timeout ({attempts}s): {label}")
        if not check_fn():
            raise TimeoutError(f"Timed out waiting for: {label}")
        return True


    def prepare_gcc(self):
        """Prepare GCC storage (node0 only).

        In DSS mode gcc_home is a block device (e.g. /dev/gcc-disk); dd/chmod
        requires root and is handled by cms_deploy.py._prepare_gcc_device().
        Here we only handle file-mode preparation and gcc -reset.
        """
        if self.is_rerun:
            return
        if self.node_id != 0:
            return

        youmai_demo = self.paths.youmai_demo

        if self.deploy_mode == "file" or os.path.exists(youmai_demo):
            LOGGER.info(f"zeroing {self.gcc_home} on node {self.node_id}")
            run_cmd(f"rm -rf {self.gcc_home}*")
            run_cmd(f"dd if=/dev/zero of={self.gcc_home} bs=1M count=1024")
            run_cmd(f"chmod 600 {self.gcc_home}")
        elif self.deploy_mode == "dss":
            LOGGER.info(f"GCC device {self.gcc_home} prepared by root, skipping dd/chmod")

        self._cms_cmd("gcc -reset -f")
        LOGGER.info("prepare_gcc done")


    def _check_node_in_cluster(self):
        """Check if the current node is registered in the cluster."""
        ret, stdout, _ = exec_popen(
            f"source ~/.bashrc 2>/dev/null; {self.cms_bin} node -list"
        )
        expected = f"node{self.node_id}"
        if expected not in stdout:
            raise RuntimeError(f"CHECK NODE LIST FAILED: {expected} not found")

    def _check_res_in_cluster(self):
        """Check if resources are registered in the cluster."""
        ret, stdout, _ = exec_popen(
            f"source ~/.bashrc 2>/dev/null; {self.cms_bin} res -list"
        )
        if "cluster" not in stdout and "db" not in stdout:
            raise RuntimeError("CHECK RES LIST FAILED")

    def _is_node1_joined(self):
        ret, stdout, stderr = exec_popen(
            f"source ~/.bashrc 2>/dev/null; {self.cms_bin} node -list"
        )
        if ret != 0:
            LOGGER.warning("cms node -list failed (rc=%d): %s %s", ret, stdout, stderr)
        return ret == 0 and "node1" in stdout

    def _is_gcc_initialized(self):
        ret, stdout, _ = exec_popen(
            f"source ~/.bashrc 2>/dev/null; {self.cms_bin} gccmark -check"
        )
        return "success" in stdout

    def _wait_for_node1(self):
        LOGGER.info("waiting for node1 to join cluster...")
        self._wait_for_success(180, self._is_node1_joined, "node1 join")

    def setup_cms(self):
        """Register nodes and resources."""
        LOGGER.info(f"===== setup cms node {self.node_id} =====")
        youmai_demo = self.paths.youmai_demo

        if self.node_id == 0:
            if self.cluster_size == 1:
                self._cms_cmd(
                    f"node -add 0 node0 127.0.0.1 {self.cms_ports[0] if self.cms_ports else '14587'}"
                )
            else:
                for i in range(self.cluster_size):
                    ip = self.node_ips[i] if i < len(self.node_ips) else "127.0.0.1"
                    port = self.cms_ports[i] if i < len(self.cms_ports) else "14587"
                    self._cms_cmd(f"node -add {i} node{i} {ip} {port}")

            self._cms_cmd(
                f'res -add db -type db -attr "script={self.cms_install_path}/bin/cluster.sh"'
            )
            self._add_rbps_res()
            try:
                self._prepare_vip_assets()
            except Exception as exc:
                LOGGER.warning("prepare VIP files on node %s: %s", self.node_id, exc)
        else:
            # non-node0: conf/scripts only; vipN res -add happens on this node's start
            try:
                self._prepare_vip_assets()
            except Exception as exc:
                LOGGER.warning("prepare VIP files on node %s: %s", self.node_id, exc)

        if self.node_id == 1:
            self._wait_for_node1()

        self._check_node_in_cluster()
        self._cms_cmd("node -list")
        self._check_res_in_cluster()
        self._cms_cmd("res -list")
        LOGGER.info(f"===== setup cms node {self.node_id} done =====")


    def install_cms(self):
        """Install CMS (GCC preparation + node registration)."""
        LOGGER.info("===== install_cms =====")
        if self.ograc_in_container == "0":
            self.prepare_gcc()
            self.setup_cms()
        LOGGER.info("===== install_cms done =====")

    def _dss_home_from_user_env(self):
        """Load the ograc login environment, then read DSS_HOME."""
        ret, stdout, stderr = exec_popen(
            'source ~/.bashrc >/dev/null 2>&1; printf "%s" "${DSS_HOME:-}"'
        )
        if ret != 0:
            LOGGER.error(
                "load DSS_HOME from ~/.bashrc failed, rc=%s, stdout=%s, stderr=%s",
                ret, stdout, stderr,
            )
            return ""
        return (stdout or "").strip()

    def start_cms(self):
        """Start the CMS server process."""
        LOGGER.info(f"===== start cms node {self.node_id} =====")
        self._check_node_in_cluster()
        self._cms_cmd("node -list")
        self._check_res_in_cluster()
        self._cms_cmd("res -list")

        ensure_file(self.status_log, 0o640)

        if self.deploy_mode == "dss":
            dss_home = self._dss_home_from_user_env()
            if not dss_home:
                raise RuntimeError("DSS_HOME is empty after loading ~/.bashrc")
            os.environ["DSS_HOME"] = dss_home
            os.environ["LD_LIBRARY_PATH"] = (
                f"{dss_home}/lib:" + os.environ.get("LD_LIBRARY_PATH", "")
            )
            LOGGER.info("start cms with DSS_HOME=%s", dss_home)
            run_cmd(
                f"source ~/.bashrc 2>/dev/null; dsscmd reghl -D {dss_home}",
                "dsscmd reghl failed",
            )

        run_cmd(
            f"source ~/.bashrc 2>/dev/null; "
            f"nohup {self.cms_bin} server -start >> {self.status_log} 2>&1 &",
            "START CMS FAILED",
        )
        self._cms_cmd("stat -server")
        # Defer vip_failoverd until local vipN is registered/started (see start2 /
        # ograc_deploy vip step). Starting it here with peer vip already added
        # caused install-time FAILOVER of vip1 onto node0.
        LOGGER.info(f"===== start cms node {self.node_id} done =====")

    def init_container(self):
        """Container initialization."""
        self.prepare_gcc()
        self.setup_cms()
        flag = os.path.join(self.cms_home, "cfg", "container_flag")
        with open(flag, "w"):
            pass


    def _wait_for_cms_server_ready(self, pid, timeout=120):
        """Wait for cms server to become ready."""
        for _ in range(timeout):
            ret, current_pid, _ = exec_popen(
                "ps -ef | grep 'cms server -start' | grep -v grep | awk '{print $2}' | head -n 1"
            )
            current_pid = current_pid.strip()
            if not current_pid:
                time.sleep(1)
                continue
            if current_pid != str(pid):
                raise RuntimeError(
                    f"Another cms [{current_pid}] running, expected [{pid}]"
                )
            ret, stdout, _ = exec_popen(
                f"source ~/.bashrc 2>/dev/null; "
                f"cms stat -server {self.node_id} | grep -q TRUE && echo OK"
            )
            if "OK" in stdout:
                return True
            time.sleep(1)
        raise TimeoutError("cms server start timeout")

    def start2(self):
        """Daily start (replaces cms_start2.sh -start)."""
        LOGGER.info(f"===== start2 cms node {self.node_id} =====")
        run_cmd(
            f"source ~/.bashrc 2>/dev/null; "
            f"nohup cms server -start >> {self.status_log} 2>&1 &"
        )
        time.sleep(0.5)
        ret, pid_str, _ = exec_popen(
            "ps -ef | grep 'cms server -start' | grep -v grep | awk '{print $2}' | head -n 1"
        )
        pid = pid_str.strip()
        LOGGER.info(f"cms server starting, pid={pid}")
        self._wait_for_cms_server_ready(pid)

        ret, stdout, _ = exec_popen(
            "source ~/.bashrc 2>/dev/null; cms res -list | grep dss | wc -l"
        )
        if stdout.strip() != "0":
            LOGGER.info(f"starting dss on node {self.node_id}")
            run_cmd(
                f"source ~/.bashrc 2>/dev/null; cms res -start dss -node {self.node_id}"
            )
        # Register+start this node's home VIP only (vip0 on node0 start, vip1 on node1).
        try:
            self._register_local_vip_res()
        except Exception as exc:
            LOGGER.warning("register local VIP on node %s: %s", self.node_id, exc)
        vip_name = f"vip{self.node_id}"
        if self._cms_res_exists(vip_name):
            vip_info = self._vip_params()
            peer_ids = range(len(vip_info["node_vips"])) if vip_info else range(2)
            for peer in peer_ids:
                if peer == self.node_id:
                    continue
                LOGGER.info("stop %s on peer node %s before home start", vip_name, peer)
                exec_popen(
                    f"source ~/.bashrc 2>/dev/null; cms res -stop {vip_name} -node {peer}"
                )
            LOGGER.info("starting %s on home node %s", vip_name, self.node_id)
            run_cmd(
                f"source ~/.bashrc 2>/dev/null; cms res -start {vip_name} -node {self.node_id}"
            )
        # SCAN VIP: node0 places all; other nodes catch up any still TARGET=OFFLINE
        # (failoverd intentionally never auto-starts TARGET=OFFLINE).
        self._ensure_scanvips_started()
        self._start_vip_failoverd()
        LOGGER.info(f"starting db on node {self.node_id}")
        run_cmd(
            f"source ~/.bashrc 2>/dev/null; cms res -start db -node {self.node_id}"
        )
        LOGGER.info("===== start2 done =====")

    def stop2(self):
        """Daily stop (replaces cms_start2.sh -stop)."""
        LOGGER.info("===== stop2 cms =====")
        self._stop_vip_failoverd()
        user = os.environ.get("USER", "")
        ret, count, _ = exec_popen(
            f"ps -u {user} | grep cms | grep -v grep | wc -l"
        )
        count = int(count.strip()) if count.strip().isdigit() else 0
        if count == 0:
            raise RuntimeError("CMS process not found")
        run_cmd(
            f"ps -u {user} | grep cms | grep -v grep | awk '{{print $1}}' | xargs kill -9",
            "failed to kill cms",
        )
        LOGGER.info("===== stop2 done =====")

    def check2(self):
        """Check CMS process count (replaces cms_start2.sh -check)."""
        user = os.environ.get("USER", "")
        ret, stdout, _ = exec_popen(
            f"ps -fu {user} | grep 'cms server -start' | grep -vE '(grep|defunct)' | wc -l"
        )
        count = int(stdout.strip()) if stdout.strip().isdigit() else 0
        return count



def main():
    parser = argparse.ArgumentParser(description="CMS Startup Operations")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-P", "--process",
                       choices=["install_cms", "start_cms", "init_container"],
                       help="Process type (replaces start_cms.sh -P)")
    group.add_argument("-start", action="store_true", help="Start CMS (v2)")
    group.add_argument("-stop", action="store_true", help="Stop CMS (v2)")
    group.add_argument("-check", action="store_true", help="Check CMS (v2)")
    parser.add_argument("-R", "--rerun", action="store_true", help="Rerun mode")
    args = parser.parse_args()

    try:
        home = os.path.expanduser("~")
        bashrc = os.path.join(home, ".bashrc")
        if os.path.exists(bashrc):
            ret, env_out, _ = exec_popen(
                f"source {bashrc} 2>/dev/null && env"
            )
            if ret == 0:
                for line in env_out.split("\n"):
                    if "=" in line:
                        k, _, v = line.partition("=")
                        os.environ[k] = v

        startup = CmsStartup(is_rerun=args.rerun)

        if args.process == "install_cms":
            startup.install_cms()
        elif args.process == "start_cms":
            startup.start_cms()
        elif args.process == "init_container":
            _cfg = get_config()
            version_path = _cfg.paths.metadata_path(_cfg.deploy.storage_metadata_fs)
            version_file = os.path.join(version_path, "versions.yml")
            if not os.path.exists(version_file):
                startup.init_container()
            else:
                LOGGER.info("versions.yml exists, skip init_container")
        elif args.start:
            startup.start2()
        elif args.stop:
            startup.stop2()
        elif args.check:
            count = startup.check2()
            sys.exit(count)

    except Exception as e:
        LOGGER.error(f"cms_startup failed: {e}")
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

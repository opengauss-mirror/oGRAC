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

"""oGRAC deployment orchestrator."""

import getpass
import grp
import json
import os
import pwd
import re
import shlex
import shutil
import sys
import subprocess
import tempfile
import time

CUR_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, CUR_DIR)

from nofile_utils import update_limits_conf_user_nofile
from config import get_config, cfg
from log_config import get_logger
from utils import (
    exec_popen, run_cmd, run_as_user, run_python_as_user,
    ensure_dir, safe_remove, copy_tree, chown_recursive,
    read_version, CommandError,
)
from config_validation_runner import validate_config_params_or_raise
from shared_disk_check import SharedDiskCheckError, run_shared_disk_check

LOG = get_logger("deploy")

HW_TOPO_MAX_GROUPS = 64
_VG_USABLE_RATIO = 0.9
_SECTOR_BYTES = 512

PRE_INSTALL_ORDER = ["ograc", "cms", "dss"]
INSTALL_ORDER = ["cms", "dss", "ograc", "og_om", "ograc_exporter"]
# vip must bind before ograc: LSNR_ADDR includes node VIP
START_ORDER = ["cms", "dss", "vip", "ograc", "og_om", "ograc_exporter"]
# Exporter/OM first; ograc then vip while cms still up for cms res -stop.
STOP_ORDER = ["ograc_exporter", "og_om", "ograc", "vip", "dss", "cms"]
UNINSTALL_ORDER = ["og_om", "ograc_exporter", "ograc", "dss", "cms"]
BACKUP_ORDER = ["ograc", "dss", "cms", "og_om"]
RESTORE_ORDER = ["og_om", "cms", "dss", "ograc"]
CHECK_STATUS_ORDER = ["ograc", "cms", "dss", "og_om", "ograc_exporter"]
PRE_UPGRADE_ORDER = ["og_om", "ograc_exporter", "cms", "ograc"]
UPGRADE_ORDER = ["og_om", "ograc_exporter", "cms", "ograc"]
POST_UPGRADE_ORDER = ["og_om", "ograc_exporter", "cms", "ograc"]
ROLLBACK_ORDER = ["cms", "ograc", "og_om", "ograc_exporter"]
INIT_CONTAINER_ORDER = ["cms", "ograc"]

# Set to 1/true/yes to keep the half-installed state of a failed install for debugging.
INSTALL_ROLLBACK_DISABLE_ENV = "OGRAC_INSTALL_NO_ROLLBACK"
# Accounts created by pre_install (so a failed-install rollback never deletes pre-existing ones).
CREATED_ACCOUNTS_FILE = ".deploy_created_accounts.json"
# Env vars that cms/dss/ograc installers export into the service user's .bashrc.
PROFILE_ENV_VARS = ("CMS_HOME", "GCC_HOME", "DSS_HOME", "OGDB_HOME", "OGDB_DATA", "OGRACLOG")


class OgracDeploy:
    """oGRAC deployment orchestrator."""

    def __init__(self):
        self.cfg = get_config()
        self.paths = self.cfg.paths
        self.deploy = self.cfg.deploy
        self._sync_deploy_attrs()

        os.environ["DEPLOY_PKG_DIR"] = os.path.dirname(CUR_DIR)

    def _sync_deploy_attrs(self):
        self.ograc_user = self.deploy.ograc_user
        self.ograc_group = self.deploy.ograc_group
        self.ograc_common_group = self.deploy.ograc_common_group
        self.ogmgr_user = self.deploy.ogmgr_user
        self.deploy_mode = self.deploy.deploy_mode
        self.ograc_in_container = self.deploy.ograc_in_container
        self.node_id = self.deploy.node_id

    def _call_module(self, module, action, *extra_args):
        """Invoke submodule appctl.sh."""
        appctl = os.path.join(self.paths.action_dir, module, "appctl.sh")
        if not os.path.exists(appctl):
            appctl = os.path.join(CUR_DIR, module, "appctl.sh")
        if not os.path.exists(appctl):
            LOG.warning("Module %s appctl.sh not found, skipping", module)
            return 0

        cmd = f"bash {appctl} {action}"
        if extra_args:
            cmd += " " + " ".join(str(a) for a in extra_args)

        LOG.info("Calling %s %s", module, action)
        ret, stdout, stderr = exec_popen(
            cmd, timeout=self.cfg.timeout(action) or 1800)
        if ret != 0:
            details = "\n".join(part for part in (stdout.strip(), stderr.strip()) if part)
            LOG.error("%s %s failed: %s", module, action, details)
        else:
            LOG.info("%s %s success", module, action)
        return ret

    @staticmethod
    def _para_log_flush_enabled(params):
        val = params.get("ENABLE_PARA_LOG_FLUSH", False)
        if isinstance(val, bool):
            return val
        return str(val).strip().upper() in ("TRUE", "1", "YES", "ON")

    @staticmethod
    def _hw_group_count():
        """Same grouping as C SYS_NUMA_GROUP_COUNT (hw_topo_get_info)."""
        cluster0 = "/sys/devices/system/cpu/cpu0/topology/cluster_cpus_list"
        seen = set()
        if os.path.exists(cluster0):
            cpu = 0
            while os.path.isdir("/sys/devices/system/cpu/cpu%d" % cpu):
                clist = "/sys/devices/system/cpu/cpu%d/topology/cluster_cpus_list" % cpu
                if os.path.isfile(clist):
                    try:
                        with open(clist, "r", encoding="utf-8") as fp:
                            seen.add(fp.read().strip())
                    except OSError:
                        pass
                cpu += 1
            if seen:
                return max(1, min(HW_TOPO_MAX_GROUPS, len(seen)))

        node = 0
        while node < HW_TOPO_MAX_GROUPS and os.path.isdir("/sys/devices/system/node/node%d" % node):
            node += 1
        if node > 0:
            return min(HW_TOPO_MAX_GROUPS, node)
        return 1

    @staticmethod
    def _parse_size_to_bytes(size_str):
        text = str(size_str).strip().upper().replace(" ", "")
        if not text:
            raise ValueError("empty size")
        units = (
            ("TB", 1024 ** 4),
            ("GB", 1024 ** 3),
            ("MB", 1024 ** 2),
            ("KB", 1024),
            ("T", 1024 ** 4),
            ("G", 1024 ** 3),
            ("M", 1024 ** 2),
            ("K", 1024),
        )
        for suffix, mul in units:
            if text.endswith(suffix):
                return int(float(text[: -len(suffix)]) * mul)
        return int(text)

    @staticmethod
    def _block_device_size_bytes(device_path):
        real_path = os.path.realpath(device_path)
        device_name = os.path.basename(real_path)
        size_path = "/sys/block/%s/size" % device_name
        if not os.path.isfile(size_path):
            size_path = "/sys/class/block/%s/size" % device_name
        if not os.path.isfile(size_path):
            raise ValueError(
                "cannot read block size for %s (realpath=%s, sysfs=%s missing)"
                % (device_path, real_path, size_path)
            )
        with open(size_path, "r", encoding="utf-8") as fp:
            sectors = int(fp.read().strip())
        return sectors * _SECTOR_BYTES, real_path, device_name

    def _check_para_log_redo_vg(self, config_file):
        """pre_install: fail if parallel flush is on but redo VG is too small."""
        try:
            with open(config_file, "r", encoding="utf-8") as fp:
                params = json.load(fp)
        except Exception as error:
            LOG.error("load %s error: %s", config_file, error)
            return 1

        if not isinstance(params, dict):
            LOG.error("%s must be a JSON object", config_file)
            return 1

        if not self._para_log_flush_enabled(params):
            return 0

        try:
            redo_num = int(params.get("redo_num", 0))
        except (TypeError, ValueError):
            LOG.error("ENABLE_PARA_LOG_FLUSH is on but redo_num is invalid: %s", params.get("redo_num"))
            return 1

        if redo_num < 3:
            LOG.error("ENABLE_PARA_LOG_FLUSH is on but redo_num=%s is less than 3", redo_num)
            return 1

        try:
            redo_size = self._parse_size_to_bytes(params.get("redo_size", ""))
        except (TypeError, ValueError) as error:
            LOG.error("ENABLE_PARA_LOG_FLUSH is on but redo_size is invalid: %s (%s)",
                      params.get("redo_size"), error)
            return 1

        vg_list = params.get("dss_vg_list", {})
        vg2 = ""
        vg4 = ""
        if isinstance(vg_list, dict):
            vg2 = str(vg_list.get("vg2") or "").strip()
            vg4 = str(vg_list.get("vg4") or "").strip()
        if not vg2:
            LOG.error("ENABLE_PARA_LOG_FLUSH is on but dss_vg_list.vg2 is not configured")
            return 1

        group_count = self._hw_group_count()
        node_id = str(params.get("node_id", "0")).strip()
        per_node_bytes = group_count * redo_num * redo_size

        if vg4:
            if node_id == "1":
                check_path, need_bytes, label = vg4, per_node_bytes, "vg4 (node1 redo)"
            else:
                check_path, need_bytes, label = vg2, per_node_bytes, "vg2 (node0 redo)"
        else:
            check_path, need_bytes, label = vg2, per_node_bytes * 2, "vg2 (node0+node1 redo)"

        try:
            actual_bytes, real_path, device_name = self._block_device_size_bytes(check_path)
        except (TypeError, ValueError, OSError) as error:
            LOG.error("failed to get %s size for %s: %s", label, check_path, error)
            return 1

        usable = actual_bytes * _VG_USABLE_RATIO
        LOG.info(
            "para log redo VG check: %s path=%s realpath=%s sysfs=%s size=%d "
            "usable(0.9)=%d need=%d (groups=%d redo_num=%d redo_size=%s node_id=%s)",
            label, check_path, real_path, device_name, actual_bytes, int(usable),
            need_bytes, group_count, redo_num, params.get("redo_size"), node_id)

        if usable <= need_bytes:
            LOG.error(
                "%s capacity not enough: usable %d bytes (device %d * 0.9) "
                "<= required %d bytes (groups %d * redo_num %d * redo_size %s%s)",
                label, int(usable), actual_bytes, need_bytes, group_count, redo_num,
                params.get("redo_size"), "" if vg4 else " * 2")
            return 1

        return 0

    def _check_shared_disks(self):
        """pre_install (DSS mode): every configured LUN must resolve to a usable block device.

        Runs after the deploy user exists and before any module touches the disks,
        so a wrong symlink fails here instead of inside dd / dsscmd cv / gcc -reset.
        """
        if self.deploy_mode != "dss" or self.ograc_in_container != "0":
            return 0
        LOG.info("[Check Item]-[shared disk]: begin")
        try:
            run_shared_disk_check(self.deploy.raw_params, self.ograc_user, LOG)
        except SharedDiskCheckError as error:
            LOG.error(str(error))
            LOG.info("[Check Item]-[shared disk]: result: False")
            return 1
        LOG.info("[Check Item]-[shared disk]: result: True")
        return 0

    def _prompt_sys_password_and_write_file(self):
        if not sys.stdin.isatty():
            LOG.error("password set error, please run sh appctl.sh install config_params_lun.json")
            raise RuntimeError("password should be set in interactive terminal.")
        prompt = "please input ograc password: "
        confirm = "please confirm the password: "
        pwd1 = getpass.getpass(prompt)
        if not pwd1:
            raise RuntimeError("password cannot be empty.")
        pwd2 = getpass.getpass(confirm)
        if pwd1 != pwd2:
            raise RuntimeError("the password entered twice does not match, please re-execute the installation.")
        fd, path = tempfile.mkstemp(prefix="ograc_sys_pwd.", dir="/tmp")
        try:
            os.write(fd, pwd1.encode("utf-8"))
            os.close(fd)
            fd = None
            os.chmod(path, 0o600)
            try:
                uid = pwd.getpwnam(self.ograc_user).pw_uid
                gid = grp.getgrnam(self.ograc_group).gr_gid
                os.chown(path, uid, gid)
            except (KeyError, OSError) as e:
                os.unlink(path)
                raise RuntimeError(
                    f"failed to set password file owner ({self.ograc_user}:{self.ograc_group}): {e}"
                ) from e
            return path
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if os.path.isfile(path):
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise

    def pre_install(self, install_type="override", config_file=""):
        LOG.info("Begin pre_install, install_type=%s", install_type)
        try:
            config_file = validate_config_params_or_raise(CUR_DIR, config_file, logger=LOG)
        except RuntimeError as error:
            LOG.error(str(error))
            return 1

        if self._check_para_log_redo_vg(config_file):
            return 1

        if self.ograc_in_container not in ("1", "2"):
            pre_install_py = os.path.join(CUR_DIR, "pre_install.py")
            ret, stdout, stderr = exec_popen(
                "python3 %s %s %s" % (
                    shlex.quote(pre_install_py),
                    shlex.quote(install_type),
                    shlex.quote(config_file),
                ),
                timeout=self.cfg.timeout("pre_install"))
            if ret != 0:
                LOG.error("pre_install.py failed: %s", stderr)
                return 1
        else:
            config_path = config_file
            if os.path.exists(config_path):
                deploy_param = os.path.join(CUR_DIR, "deploy_param.json")
                copy_tree(config_path, deploy_param)

        config_dir = os.path.join(os.path.dirname(CUR_DIR), "config")
        deploy_param_src = os.path.join(CUR_DIR, "deploy_param.json")
        if os.path.exists(deploy_param_src):
            os.rename(deploy_param_src, os.path.join(config_dir, "deploy_param.json"))

        self.deploy.write_param("install_type", install_type)
        self._reload_config()

        self._init_user_and_group()
        if self._check_shared_disks():
            return 1
        self._correct_files_mod()

        for module in PRE_INSTALL_ORDER:
            ret = self._call_module(module, "pre_install", install_type)
            if ret != 0:
                LOG.error("pre_install %s failed", module)
                return 1
            LOG.info("pre_install %s success", module)

        LOG.info("pre_install completed successfully")
        return 0

    def install(self, install_type="override", config_file=""):
        LOG.info("Begin install, install_type=%s", install_type)

        self._reload_config()
        if not self._check_pre_install_done():
            return 1
        config_install_type = self.deploy.get("install_type", "override")
        mes_ssl_switch = self.deploy.mes_ssl_switch

        # Ask for the password before touching the system: a typo fails fast
        # and leaves nothing to roll back.
        sys_password_file = None
        if "ograc" in INSTALL_ORDER and sys.stdin.isatty():
            sys_password_file = self._prompt_sys_password_and_write_file()
            if sys_password_file:
                os.environ["OGRAC_SYS_PASSWORD_FILE"] = sys_password_file

        try:
            if config_install_type == "override":
                self._create_common_dirs()
                self._mount_fs()
                if mes_ssl_switch:
                    self._copy_certificate()

            # rpm installs ship the image already; the package flow must have the tarball.
            if not os.path.isfile(self.paths.rpm_flag) and self._install_ograc_package() != 0:
                raise RuntimeError("oGRAC package (repo/ograc-*.tar.gz) not found")
            self._copy_resources()
            self._fix_common_permissions()

            for module in INSTALL_ORDER:
                LOG.info("Installing %s", module)
                ret = self._call_module(module, "install")
                if ret != 0:
                    raise RuntimeError(f"install {module} failed (ret={ret})")
                LOG.info("Install %s success", module)

            self._config_security_limits()
            self._show_version()
        except Exception as err:
            LOG.error("Install failed: %s", err)
            self._rollback_failed_install(err, config_install_type)
            return 1
        finally:
            if sys_password_file and os.path.isfile(sys_password_file):
                try:
                    os.unlink(sys_password_file)
                except OSError:
                    pass
            os.environ.pop("OGRAC_SYS_PASSWORD_FILE", None)

        LOG.info("install completed successfully")
        return 0

    def _check_pre_install_done(self):
        """install relies on the accounts created by pre_install; fail fast with a hint otherwise."""
        missing = [u for u in (self.ograc_user, self.ogmgr_user) if not self._user_exists(u)]
        if missing:
            LOG.error("User(s) %s not found, run 'appctl.sh pre_install' before 'appctl.sh install'",
                      ", ".join(missing))
            return False
        return True

    def _rollback_failed_install(self, error, install_type):
        """Best-effort cleanup after a failed install.

        Brings the node back to the state before pre_install (no service users,
        no ograc_home, no local data, shared storage re-initialised) so that
        'pre_install' + 'install' can simply be re-run once the cause is fixed.
        Steps are independent: a failing step is logged and the rest still run.
        The original install error stays the reported reason.
        """
        if os.environ.get(INSTALL_ROLLBACK_DISABLE_ENV, "").lower() in ("1", "true", "yes"):
            LOG.warning("%s is set, keep the failed state for debugging (no rollback)",
                        INSTALL_ROLLBACK_DISABLE_ENV)
            return
        if install_type != "override":
            LOG.warning("install_type=%s, skip rollback to keep reserved data; "
                        "clean up with 'appctl.sh uninstall' manually", install_type)
            return
        if os.path.isfile(self.paths.rpm_flag):
            LOG.warning("Installed by rpm, skip rollback")
            return

        LOG.error("Begin rollback of failed install")
        state = {"backup_dir": None}

        def _backup_logs():
            state["backup_dir"] = self._backup_failed_install_logs()

        steps = [
            ("backup failed logs", _backup_logs),
            ("stop processes and clean ipc", lambda: self._cleanup_instance_ipc(force=True)),
            ("reset shared storage", self._reset_shared_storage),
            ("unmount file systems", self._umount_fs),
            ("remove local data", self._remove_local_data),
            ("clear security limits", self._clear_security_limits),
            ("remove users and groups", self._remove_deploy_accounts),
            ("remove instance home", lambda: self._remove_instance_home(sync=True)),
        ]
        failed = []
        for name, step in steps:
            LOG.info("Rollback: %s", name)
            try:
                step()
            except Exception as step_err:
                failed.append(f"{name}: {step_err}")
                LOG.error("Rollback step '%s' failed: %s", name, step_err)

        # ograc_home is gone; recreate the deploy log dir so appctl.sh can still
        # append its final status line and the next run logs into a fresh file.
        ensure_dir(self.paths.deploy_log_dir, mode=0o750)
        self._write_rollback_summary(state["backup_dir"], error, failed)
        if failed:
            LOG.error("Rollback finished with %d failed step(s): %s",
                      len(failed), "; ".join(failed))
        else:
            LOG.error("Rollback finished, node is clean")
        LOG.error("Install failed: %s. Logs of the failed install saved to %s. "
                  "Fix the problem, then re-run 'appctl.sh pre_install' and 'appctl.sh install'",
                  error, state["backup_dir"] or "<log backup failed>")

    def _backup_failed_install_logs(self):
        """Copy logs/configs of the failed install next to ograc_home before it is removed."""
        home = os.path.realpath(self.paths.ograc_home)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        backup_dir = os.path.join(
            os.path.dirname(home), f"{os.path.basename(home)}_install_failed_{stamp}")
        ensure_dir(backup_dir, mode=0o700)
        for rel in ("log", "config", os.path.join("cms", "cfg"),
                    os.path.join("dss", "cfg"), os.path.join("ograc", "cfg")):
            src = os.path.join(home, rel)
            if os.path.exists(src):
                copy_tree(src, os.path.join(backup_dir, rel))
        deploy_param = os.path.join(os.path.dirname(CUR_DIR), "config", "deploy_param.json")
        if os.path.isfile(deploy_param):
            copy_tree(deploy_param, os.path.join(backup_dir, "deploy_param.json"))
        LOG.info("Failed install logs saved to %s", backup_dir)
        return backup_dir

    @staticmethod
    def _write_rollback_summary(backup_dir, error, failed):
        if not backup_dir or not os.path.isdir(backup_dir):
            return
        lines = [
            f"time: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"install error: {error}",
            f"rollback result: {'ok' if not failed else 'partial'}",
        ]
        lines.extend(f"failed step: {item}" for item in failed)
        try:
            with open(os.path.join(backup_dir, "install_failed_summary.txt"),
                      "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        except OSError as err:
            LOG.warning("Failed to write rollback summary: %s", err)

    def _reset_shared_storage(self):
        """Re-initialise the shared GCC / DSS volumes that node0 formats during install.

        Mirrors what cms (_prepare_gcc_device, gcc -reset) and dss (prepare_dss_disk)
        do at install time, so a re-install starts from blank shared storage.
        Only node0 ever formats shared storage, so other nodes skip this.
        """
        if self.ograc_in_container != "0" or str(self.node_id) != "0":
            LOG.info("Not node0 on host, skip shared storage reset")
            return
        if self.deploy_mode == "dss":
            self._zero_volume(self.deploy.get("gcc_home", ""), "bs=1M count=1024", "GCC")
            for vg in self.deploy.get("dss_vg_list", "").split(";"):
                self._zero_volume(vg.strip(), "bs=2048 count=1000", "DSS VG")
        elif self.deploy_mode == "file":
            share_fs = self.deploy.storage_share_fs
            if not share_fs:
                return
            share_path = self.paths.share_path(share_fs)
            ret, _, _ = exec_popen(f"timeout 10 ls {shlex.quote(share_path)}")
            if ret != 0:
                LOG.warning("Share path %s not accessible, skip GCC reset", share_path)
                return
            gcc_home = os.path.join(share_path, "gcc_home")
            versions = os.path.join(share_path, "versions.yml")
            run_cmd(f"rm -rf {shlex.quote(gcc_home)}* {shlex.quote(versions)}",
                    f"failed to remove {gcc_home}")
            archive_fs = self.deploy.storage_archive_fs
            if archive_fs:
                safe_remove(os.path.join(self.paths.archive_path(archive_fs), "gcc_backup"))
            LOG.info("Removed GCC data under %s", share_path)
        else:
            LOG.info("deploy_mode=%s, no shared storage reset needed", self.deploy_mode)

    @staticmethod
    def _zero_volume(path, dd_opts, label):
        if not path:
            return
        if not os.path.exists(path) or os.path.isdir(path):
            LOG.warning("%s %s does not exist or is a directory, skip zeroing", label, path)
            return
        LOG.info("Zeroing %s %s", label, path)
        run_cmd(f"dd if=/dev/zero of={shlex.quote(path)} {dd_opts} conv=notrunc",
                f"failed to zero {label} {path}", timeout=600)

    def _remove_local_data(self):
        """Remove node-local data created by install (data_root/local/ograc)."""
        safe_remove(os.path.join(self.paths.data_local, "ograc"))

    def _remove_deploy_accounts(self):
        """Delete the users/groups created by pre_install.

        Accounts that existed before pre_install are kept; only the env lines
        written by the installers are removed from their .bashrc.
        """
        record = self._load_created_accounts()
        for user in (self.ograc_user, self.ogmgr_user):
            if not self._user_exists(user):
                continue
            if user in record["users"]:
                ret, stdout, stderr = exec_popen(f"userdel -rf {user}")
                if ret != 0:
                    # Keep the next pre_install runnable even if the account survives:
                    # cms refuses to pre_install while CMS_HOME is still exported.
                    LOG.warning("userdel %s failed: %s, cleaning its env instead",
                                user, stderr or stdout)
                    self._clean_user_profile_env(user)
                else:
                    LOG.info("Removed user %s", user)
            else:
                LOG.warning("User %s existed before pre_install, keep it and only clean its env",
                            user)
                self._clean_user_profile_env(user)
        for group in (self.ograc_common_group, self.ograc_group):
            if group in record["groups"] and self._group_exists(group):
                ret, stdout, stderr = exec_popen(f"groupdel -f {group}")
                if ret != 0:
                    LOG.warning("groupdel %s failed: %s", group, stderr or stdout)
                else:
                    LOG.info("Removed group %s", group)
        self._save_created_accounts({
            "users": [u for u in record["users"] if self._user_exists(u)],
            "groups": [g for g in record["groups"] if self._group_exists(g)],
        })

    def _clean_user_profile_env(self, user):
        """Drop the export lines that cms/dss/ograc installers add to ~user/.bashrc."""
        try:
            home = pwd.getpwnam(user).pw_dir
        except KeyError:
            return
        profile = os.path.join(home, ".bashrc")
        if not os.path.isfile(profile):
            return
        ograc_home = self.paths.ograc_home
        var_pattern = re.compile(r"^\s*export\s+(" + "|".join(PROFILE_ENV_VARS) + r")=")
        try:
            with open(profile, "r", encoding="utf-8") as f:
                lines = f.readlines()
            kept = [
                line for line in lines
                if not (var_pattern.match(line)
                        or (line.lstrip().startswith("export ") and ograc_home in line))
            ]
            if kept != lines:
                with open(profile, "w", encoding="utf-8") as f:
                    f.writelines(kept)
                LOG.info("Removed %d env line(s) from %s", len(lines) - len(kept), profile)
        except OSError as err:
            LOG.warning("Failed to clean %s: %s", profile, err)

    @staticmethod
    def _user_exists(user):
        try:
            pwd.getpwnam(user)
            return True
        except KeyError:
            return False

    @staticmethod
    def _group_exists(group):
        try:
            grp.getgrnam(group)
            return True
        except KeyError:
            return False

    @staticmethod
    def _created_accounts_file():
        return os.path.join(os.path.dirname(CUR_DIR), "config", CREATED_ACCOUNTS_FILE)

    def _load_created_accounts(self):
        path = self._created_accounts_file()
        if not os.path.isfile(path):
            return {"users": [], "groups": []}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return {"users": list(data.get("users", [])), "groups": list(data.get("groups", []))}
        except (OSError, ValueError) as err:
            LOG.warning("Failed to read %s: %s", path, err)
            return {"users": [], "groups": []}

    def _save_created_accounts(self, record):
        path = self._created_accounts_file()
        if not record["users"] and not record["groups"]:
            safe_remove(path)
            return
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(record, f, indent=2)
        except OSError as err:
            LOG.warning("Failed to write %s: %s", path, err)

    def _vip_res_name(self):
        """This node's Node VIP CMS resource (type=vip, home_node=node_id)."""
        return f"vip{self.node_id}"

    def _vip_enabled(self):
        try:
            from ograc_common.vip_utils import validate_vip_params
            return validate_vip_params(self.deploy.raw_params) is not None
        except Exception:
            return False

    def _scan_enabled(self):
        try:
            from ograc_common.vip_utils import validate_scan_params
            return validate_scan_params(self.deploy.raw_params) is not None
        except Exception:
            return False

    def _cms_res_list(self):
        """Return (ok, stdout) for cms res -list. ok=False when CMS/list unavailable."""
        cached = getattr(self, "_cms_res_list_cache", None)
        if cached is not None:
            return cached
        ret, out, err = run_as_user(
            "source ~/.bashrc 2>/dev/null; cms res -list 2>/dev/null",
            self.ograc_user,
            timeout=60,
        )
        if ret != 0:
            LOG.warning("cms res -list failed (rc=%s): %s", ret, (err or out or "").strip())
            cached = (False, "")
        else:
            cached = (True, out or "")
        self._cms_res_list_cache = cached
        return cached

    def _cms_res_list_text(self):
        """Return cms res -list stdout (avoid shell $N expansion bugs in run_as_user)."""
        _ok, text = self._cms_res_list()
        return text

    def _cms_has_res(self, res_name):
        name = str(res_name).lower()
        for line in self._cms_res_list_text().splitlines():
            cols = line.split()
            if cols and cols[0].lower() == name:
                return True
        return False

    def _cms_has_vip_res(self):
        return self._cms_has_res(self._vip_res_name())

    def _vip_contrl_script(self):
        vip_name = self._vip_res_name()
        script = os.path.join(
            self.paths.cms_home, "service", "bin", f"{vip_name}_contrl.sh"
        )
        if os.path.isfile(script):
            return script
        fallback = os.path.join(self.paths.cms_home, "service", "bin", "vip_contrl.sh")
        if os.path.isfile(fallback):
            return fallback
        return ""

    def _ensure_vip_registered(self):
        """Register only this node's vipN (and scanvip* on node0) after CMS is up.

        Peer vip resources are NOT pre-added — avoids install-time failover of
        vip1 onto node0 while node1 is still offline.
        """
        LOG.info(
            "Ensuring local VIP cms resources on node %s (vip%s%s)",
            self.node_id,
            self.node_id,
            " + scanvip*" if int(self.node_id) == 0 else "",
        )
        cms_dir = os.path.join(CUR_DIR, "cms")
        if cms_dir not in sys.path:
            sys.path.append(cms_dir)
        try:
            from cms_startup import CmsStartup
        except ImportError as exc:
            LOG.error("cannot import CmsStartup to register VIP: %s", exc)
            return 1

        try:
            startup = CmsStartup()
            vip_info = startup._vip_params()
            if vip_info is None:
                LOG.error("node_vip set but VIP params invalid/unavailable")
                return 1
            bin_dir = startup._prepare_vip_files(vip_info)
            scan_info = startup._scan_params(vip_info)
            if scan_info is not None:
                startup._prepare_scan_files(vip_info, scan_info)
        except Exception as exc:
            LOG.error("prepare VIP files failed: %s", exc)
            return 1

        nid = int(self.node_id)
        name = f"vip{nid}"
        # P0: empty script= -> CMS built-in cms_vip_do_* (openGauss CM-like).
        vip_attrs = (
            f"script=,home_node={nid},"
            f"start_timeout=30000,stop_timeout=30000,"
            f"check_timeout=10000,check_interval=5000,HB_TIMEOUT=5000,RESTART_TIMES=3"
        )
        if self._cms_has_res(name):
            ret, out, err = run_as_user(
                "source ~/.bashrc 2>/dev/null; "
                f"cms res -edit {name} -attr '{vip_attrs}'",
                self.ograc_user,
                timeout=60,
            )
            if ret != 0:
                details = "\n".join(
                    part for part in ((out or "").strip(), (err or "").strip()) if part
                )
                LOG.warning("cms res -edit %s failed: %s", name, details)
            else:
                LOG.info("ensured cms resource %s builtin VIP attrs", name)
        else:
            ret, out, err = run_as_user(
                "source ~/.bashrc 2>/dev/null; "
                f"cms res -add {name} -type vip -attr '{vip_attrs}'",
                self.ograc_user,
                timeout=60,
            )
            if ret != 0:
                details = "\n".join(
                    part for part in ((out or "").strip(), (err or "").strip()) if part
                )
                LOG.error("cms res -add %s failed: %s", name, details)
                return 1
            LOG.info("added cms resource %s (home_node=%s, builtin C VIP) on node start", name, nid)

        if nid == 0 and scan_info is not None:
            for i in range(len(scan_info["scan_vips"])):
                sname = f"scanvip{i}"
                sv_attrs = (
                    f"script=,start_timeout=30000,stop_timeout=30000,"
                    f"check_timeout=10000,check_interval=5000,HB_TIMEOUT=5000,RESTART_TIMES=3"
                )
                if self._cms_has_res(sname):
                    ret, out, err = run_as_user(
                        "source ~/.bashrc 2>/dev/null; "
                        f"cms res -edit {sname} -attr '{sv_attrs}'",
                        self.ograc_user,
                        timeout=60,
                    )
                    if ret != 0:
                        details = "\n".join(
                            part for part in ((out or "").strip(), (err or "").strip()) if part
                        )
                        LOG.warning("cms res -edit %s failed: %s", sname, details)
                    continue
                ret, out, err = run_as_user(
                    "source ~/.bashrc 2>/dev/null; "
                    f"cms res -add {sname} -type scanvip -attr '{sv_attrs}'",
                    self.ograc_user,
                    timeout=60,
                )
                if ret != 0:
                    details = "\n".join(
                        part for part in ((out or "").strip(), (err or "").strip()) if part
                    )
                    LOG.error("cms res -add %s failed: %s", sname, details)
                    return 1
                LOG.info("added cms resource %s (builtin C) on node0 start", sname)

        # res -add/-edit may have changed GCC; drop cached list before verify.
        self._cms_res_list_cache = None
        if not self._cms_has_vip_res():
            LOG.error("VIP resource %s still missing after register", self._vip_res_name())
            return 1
        return 0

    def _bind_vip_via_script(self):
        """Fallback: bind VIP via control script without cms res -start."""
        vip_name = self._vip_res_name()
        script = self._vip_contrl_script()
        if not script:
            LOG.error("VIP control script not found under %s/service/bin", self.paths.cms_home)
            return 1
        LOG.warning(
            "starting %s via %s (CMS resource path unavailable)", vip_name, script
        )
        ret, out, err = run_as_user(
            f"source ~/.bashrc 2>/dev/null; "
            f"RES_KEY={vip_name} sh {script} -start {self.node_id}",
            self.ograc_user,
            timeout=60,
        )
        text = "\n".join(
            part for part in ((out or "").strip(), (err or "").strip()) if part
        )
        if ret != 0 or "RES_FAILED" in text or "RES_SUCCESS" not in text:
            LOG.error("VIP script start failed: %s", text)
            return 1
        LOG.info("VIP script start success for %s", vip_name)
        return 0

    def _start_node_vip(self):
        """Bind this node's Node VIP before ograc listens (LSNR_ADDR may include VIP)."""
        self._cms_res_list_cache = None
        vip_name = self._vip_res_name()
        enabled = self._vip_enabled()
        has_res = self._cms_has_vip_res()
        if not enabled and not has_res:
            LOG.info("VIP not configured, skip %s", vip_name)
            return 0

        if enabled and not has_res:
            if self._ensure_vip_registered() != 0:
                # Genuine register failure: bind local Node VIP only so DB can listen.
                # Do not continue into SCAN start — resources may be incomplete.
                LOG.warning("CMS VIP register failed, try direct script bind")
                return self._bind_vip_via_script()
            has_res = True

        if not has_res:
            LOG.error(
                "node_vip is set but CMS resource %s not found; "
                "cannot bind VIP before database listen",
                vip_name,
            )
            return 1

        LOG.info("Starting %s on node %s (before ograc)", vip_name, self.node_id)
        ret, out, err = run_as_user(
            f"source ~/.bashrc 2>/dev/null; "
            f"cms res -start {vip_name} -node {self.node_id}",
            self.ograc_user,
            timeout=120,
        )
        if ret != 0:
            details = "\n".join(
                part for part in ((out or "").strip(), (err or "").strip()) if part
            )
            LOG.error("cms res -start %s failed: %s; try direct script bind", vip_name, details)
            if self._bind_vip_via_script() != 0:
                return 1
        else:
            LOG.info("Start %s success", vip_name)

        # SCAN VIP (#494): appctl stop leaves TARGET=OFFLINE; start must bring them back.
        # Placement stays with CMS (no -node pin). Skip resources already ONLINE.
        self._cms_res_list_cache = None
        for line in self._cms_res_list_text().splitlines():
            cols = line.split()
            if not cols or not cols[0].lower().startswith("scanvip"):
                continue
            sname = cols[0]
            ret_chk, _, _ = run_as_user(
                "source ~/.bashrc 2>/dev/null; cms stat 2>/dev/null | "
                f"awk -v n={shlex.quote(sname)} "
                "'NR==1 {next} $2==n && $3==\"ONLINE\" && $5==\"ONLINE\" {found=1} "
                "END {if (found) exit 0; exit 1}'",
                self.ograc_user,
                timeout=30,
            )
            if ret_chk == 0:
                LOG.info("%s already ONLINE, skip", sname)
                continue
            LOG.info("Starting %s (recover TARGET=OFFLINE)", sname)
            ret, out, err = run_as_user(
                f"source ~/.bashrc 2>/dev/null; cms res -start {sname}",
                self.ograc_user,
                timeout=120,
            )
            if ret != 0:
                LOG.warning(
                    "cms res -start %s rc=%s: %s %s",
                    sname,
                    ret,
                    (out or "").strip(),
                    (err or "").strip(),
                )

        # P1: VIP arbitration is in CMS C; do not start Python failoverd by default.
        # Opt-in: CMS_VIP_FAILOVERD=1
        if os.environ.get("CMS_VIP_FAILOVERD", "").strip().lower() in ("1", "true", "yes", "on"):
            script = os.path.join(self.paths.cms_home, "service", "bin", "vip_failoverd.sh")
            if os.path.isfile(script):
                run_as_user(
                    f"source ~/.bashrc 2>/dev/null; "
                    f"CMS_HOME={shlex.quote(self.paths.cms_home)} sh {shlex.quote(script)} start",
                    self.ograc_user,
                    timeout=30,
                )
        else:
            LOG.info("skip vip_failoverd (CMS C arbitration; set CMS_VIP_FAILOVERD=1 to force)")
            self._stop_vip_failoverd()
        return 0

    def _stop_vip_failoverd(self):
        """Stop vip_failoverd so it will not re-bind VIP during cluster stop."""
        script = os.path.join(self.paths.cms_home, "service", "bin", "vip_failoverd.sh")
        if not os.path.isfile(script):
            return
        run_as_user(
            f"source ~/.bashrc 2>/dev/null; "
            f"CMS_HOME={shlex.quote(self.paths.cms_home)} sh {shlex.quote(script)} stop",
            self.ograc_user,
            timeout=30,
        )

    def _list_scanvip_res_names(self):
        """SCAN VIP CMS resource names from res -list; wrapper fallback only if SCAN configured."""
        names = []
        ok, text = self._cms_res_list()
        for line in text.splitlines():
            cols = line.split()
            if cols and cols[0].lower().startswith("scanvip"):
                names.append(cols[0])
        if names:
            return sorted(set(names), key=lambda n: n.lower())
        # CMS up but empty: do not invent stop targets from leftover wrappers.
        if ok or not self._scan_enabled():
            return []
        # CMS down + scan_vip configured: fall back to wrappers for local unbind.
        try:
            from ograc_common.vip_utils import validate_scan_params
            scan_info = validate_scan_params(self.deploy.raw_params) or {}
            count = len(scan_info.get("scan_vips") or [])
        except Exception:
            count = 0
        bin_dir = os.path.join(self.paths.cms_home, "service", "bin")
        for i in range(count):
            wrapper = os.path.join(bin_dir, f"scanvip{i}_contrl.sh")
            if os.path.isfile(wrapper):
                names.append(f"scanvip{i}")
        return names

    @staticmethod
    def _cms_res_absent(detail):
        text = (detail or "").lower()
        return "does not exist" in text or "not exist" in text or "not found" in text

    def _stop_one_vip_res(self, res_name, script_hint=""):
        """Stop one vip*/scanvip* via cms, then control-script fallback (unbind local IP)."""
        LOG.info("Stopping %s on node %s", res_name, self.node_id)
        ret, out, err = run_as_user(
            f"source ~/.bashrc 2>/dev/null; "
            f"cms res -stop {res_name} -node {self.node_id}",
            self.ograc_user,
            timeout=120,
        )
        if ret == 0:
            LOG.info("Stop %s success", res_name)
            return 0
        detail = " ".join(
            part for part in ((out or "").strip(), (err or "").strip()) if part
        )
        # Already gone in GCC: treat as success, still try script to clear local IP.
        if self._cms_res_absent(detail):
            LOG.info("%s already absent in cms, try local unbind if needed", res_name)
        else:
            LOG.warning(
                "cms res -stop %s failed (cms may be down), try control script: %s",
                res_name,
                detail,
            )

        bin_dir = os.path.join(self.paths.cms_home, "service", "bin")
        script = script_hint
        if not script:
            wrapper = os.path.join(bin_dir, f"{res_name}_contrl.sh")
            if os.path.isfile(wrapper):
                script = wrapper
            elif res_name.lower().startswith("scanvip"):
                common = os.path.join(bin_dir, "scanvip_contrl.sh")
                if os.path.isfile(common):
                    script = common
            else:
                common = os.path.join(bin_dir, "vip_contrl.sh")
                if os.path.isfile(common):
                    script = common
        if not script:
            if self._cms_res_absent(detail):
                LOG.info("Stop %s success (resource absent)", res_name)
            else:
                LOG.warning("control script not found, skip stop %s", res_name)
            return 0

        ret, out, err = run_as_user(
            f"source ~/.bashrc 2>/dev/null; "
            f"RES_KEY={res_name} sh {shlex.quote(script)} -stop {self.node_id}",
            self.ograc_user,
            timeout=60,
        )
        if ret != 0:
            details = "\n".join(
                part for part in ((out or "").strip(), (err or "").strip()) if part
            )
            # Best-effort on clean/stop: IP may already be gone.
            LOG.warning("Stop %s via script rc=%s: %s", res_name, ret, details)
            return 0
        LOG.info("Stop %s success", res_name)
        return 0

    def _stop_node_vip(self):
        """Unbind Node VIP + SCAN VIP while CMS still up; script fallback if cms down."""
        self._stop_vip_failoverd()
        # Fresh list each stop; avoid stale cache across start/stop cycles.
        self._cms_res_list_cache = None

        vip_name = self._vip_res_name()
        scan_names = self._list_scanvip_res_names()
        cms_ok, _ = self._cms_res_list()
        # Prefer config/CMS resource. Orphan wrappers alone must not drive stop when
        # CMS is up and VIP was never configured (avoids noisy "resource does not exist").
        has_node_vip = self._vip_enabled() or self._cms_has_vip_res()
        if not has_node_vip and not cms_ok and bool(self._vip_contrl_script()):
            has_node_vip = True
        if not has_node_vip and not scan_names:
            LOG.info("VIP/SCAN not configured, skip stop")
            return 0

        # SCAN VIP first (often on node0); each node unbinds local residual via script fallback.
        for scan_name in scan_names:
            self._stop_one_vip_res(scan_name)

        if has_node_vip:
            self._stop_one_vip_res(vip_name, script_hint=self._vip_contrl_script() or "")
        return 0

    def start(self, start_mode=""):
        LOG.info("Begin start")
        self._init_limits_config()

        for module in START_ORDER:
            LOG.info("Starting %s", module)
            if module == "vip":
                ret = self._start_node_vip()
            else:
                ret = self._call_module(module, "start", start_mode)
            if ret != 0:
                LOG.error("Start %s failed", module)
                return 1
            LOG.info("Start %s success", module)

        self._start_daemon()
        self._start_systemd_timers()

        LOG.info("start completed successfully")
        return 0

    def stop(self):
        LOG.info("Begin stop")
        ensure_dir(os.path.dirname(self.paths.stop_enable))
        open(self.paths.stop_enable, 'a').close()

        if self.ograc_in_container == "0":
            self._stop_systemd_timers()

        self._stop_daemon()
        self._kill_user_processes("cms_start2.sh -start")

        # Continue on module failure so VIP/SCAN unbind still runs if ograc stop fails.
        stop_failed = False
        for module in STOP_ORDER:
            LOG.info("Stopping %s", module)
            if module == "vip":
                ret = self._stop_node_vip()
            else:
                ret = self._call_module(module, "stop")
            if ret != 0:
                LOG.error("Stop %s failed", module)
                stop_failed = True
                continue
            LOG.info("Stop %s success", module)

        if stop_failed:
            LOG.error("stop completed with module failures")
            return 1
        LOG.info("stop completed successfully")
        return 0

    def uninstall(self, uninstall_type="override", force_type=""):
        LOG.info("Begin uninstall, type=%s", uninstall_type)
        self._reload_config()
        self.deploy.write_param("uninstall_type", uninstall_type)

        self._clear_security_limits()
        self._clear_residual_files()
        if not self._stop_rbps_for_uninstall():
            return 1

        if uninstall_type == "override" and not self._user_exists(self.ograc_user):
            LOG.warning("User %s not found; clean rolled-back installation directly", self.ograc_user)
            self._umount_fs()
            self._cleanup_override()
            LOG.info("uninstall completed successfully")
            return 0

        for module in UNINSTALL_ORDER:
            LOG.info("Uninstalling %s", module)
            args = [uninstall_type]
            if force_type:
                args.append(force_type)
            ret = self._call_module(module, "uninstall", *args)
            if ret != 0:
                LOG.error("Uninstall %s failed", module)
                return 1
            LOG.info("Uninstall %s success", module)

        if uninstall_type == "override":
            self._umount_fs()
            self._cleanup_override()

        LOG.info("uninstall completed successfully")
        return 0

    def check_status(self):
        LOG.info("Begin check_status")
        all_online = True
        all_offline = True

        for module in CHECK_STATUS_ORDER:
            ret = self._call_module(module, "check_status")
            if ret == 0:
                LOG.info("%s is online", module)
                all_offline = False
            else:
                LOG.error("%s is offline", module)
                all_online = False

        daemon_running = self._is_daemon_running()
        if daemon_running:
            all_offline = False
        else:
            all_online = False

        if self.ograc_in_container == "0":
            timers_ready = self._check_systemd_timers_ready()
            if timers_ready:
                all_offline = False
            else:
                all_online = False

        if all_online:
            LOG.info("All processes are online")
            return 0
        if all_offline:
            LOG.error("All processes are offline")
            return 1
        LOG.info("Partial online")
        return 2

    def backup(self):
        LOG.info("Begin backup")
        backup_root = self.paths.backup_dir
        timestamp = time.strftime("%Y%m%d%H%M%S")
        current_backup = os.path.join(backup_root, timestamp)
        link_path = os.path.join(backup_root, "files")

        ensure_dir(current_backup, mode=0o750)
        chown_recursive(backup_root, self.ograc_user, self.ograc_group)

        if os.path.islink(link_path) or os.path.exists(link_path):
            os.remove(link_path)
        os.symlink(current_backup, link_path)
        LOG.info("Backup dir: %s, symlink: files -> %s", current_backup, timestamp)

        deploy_param = os.path.join(self.paths.config_dir, "deploy_param.json")
        if os.path.isfile(deploy_param):
            shutil.copy2(deploy_param, current_backup)
            LOG.info("Backed up deploy_param.json")

        for module in BACKUP_ORDER:
            ret = self._call_module(module, "backup")
            if ret != 0:
                LOG.error("Backup %s failed", module)
                return 1

        self._cleanup_old_backups(backup_root, max_keep=5)
        LOG.info("backup completed successfully")
        return 0

    def _cleanup_old_backups(self, backup_root, max_keep=5):
        if not os.path.isdir(backup_root):
            return
        dirs = sorted([
            d for d in os.listdir(backup_root)
            if os.path.isdir(os.path.join(backup_root, d)) and d.isdigit()
        ])
        while len(dirs) > max_keep:
            oldest = dirs.pop(0)
            target = os.path.join(backup_root, oldest)
            LOG.info("Cleaning old backup: %s", target)
            shutil.rmtree(target, ignore_errors=True)

    def restore(self):
        LOG.info("Begin restore")
        backup_root = self.paths.backup_dir
        link_path = os.path.join(backup_root, "files")

        if not os.path.exists(link_path):
            LOG.error("No backup found at %s", link_path)
            return 1

        LOG.info("Restoring from %s", os.path.realpath(link_path))

        deploy_param_bak = os.path.join(link_path, "deploy_param.json")
        if os.path.isfile(deploy_param_bak):
            dst = os.path.join(self.paths.config_dir, "deploy_param.json")
            ensure_dir(self.paths.config_dir, mode=0o750)
            shutil.copy2(deploy_param_bak, dst)
            LOG.info("Restored deploy_param.json")

        for module in RESTORE_ORDER:
            ret = self._call_module(module, "restore")
            if ret != 0:
                LOG.error("Restore %s failed", module)
                return 1

        LOG.info("restore completed successfully")
        return 0

    def init_container(self):
        LOG.info("Begin init_container")
        for module in INIT_CONTAINER_ORDER:
            LOG.info("Init %s", module)
            ret = self._call_module(module, "init_container")
            if ret != 0:
                LOG.error("Init %s failed", module)
                return 1
            LOG.info("Init %s success", module)
        LOG.info("init_container completed successfully")
        return 0

    def certificate(self, *args):
        LOG.info("Begin certificate operations")
        cert_script = os.path.join(
            CUR_DIR, "implement", "certificate_update_and_revocation.py")
        cmd = f"python3 -B {cert_script} " + " ".join(args)
        ret, _, stderr = exec_popen(cmd)
        if ret != 0:
            LOG.error("Certificate operation failed: %s", stderr)
        return ret

    def config_opt(self, *args):
        LOG.info("Begin config_opt")
        script = os.path.join(CUR_DIR, "implement", "config_opt.py")
        cmd = f"python3 -B {script} " + " ".join(args)
        ret, _, stderr = exec_popen(cmd)
        if ret != 0:
            LOG.error("config_opt failed: %s", stderr)
        return ret

    def clear_upgrade_backup(self):
        LOG.info("Begin clear_upgrade_backup")
        script = os.path.join(CUR_DIR, "upgrade", "clear_upgrade_backup.py")
        ret, _, stderr = exec_popen(f"python3 {script}")
        if ret != 0:
            LOG.error("clear_upgrade_backup failed: %s", stderr)
            return 1
        LOG.info("clear_upgrade_backup success")
        return 0


    def _reload_config(self):
        from config import reset_config, get_config
        reset_config()
        self.cfg = get_config()
        self.deploy = self.cfg.deploy
        self.paths = self.cfg.paths
        self._sync_deploy_attrs()

    def _init_user_and_group(self):
        LOG.info("Initializing users and groups")
        svc_user = self.ograc_user
        svc_group = self.ograc_group
        common_group = self.ograc_common_group
        ogmgr = self.ogmgr_user

        created_groups = [g for g in (svc_group, common_group) if self._ensure_group(g)]
        created_users = [
            u for u, home in ((svc_user, f"/home/{svc_user}"), (ogmgr, f"/home/{ogmgr}"))
            if self._ensure_user(u, svc_group, home)
        ]
        # Remembered so that a failed-install rollback only deletes what we created.
        record = self._load_created_accounts()
        record["users"] = sorted(set(record["users"]) | set(created_users))
        record["groups"] = sorted(set(record["groups"]) | set(created_groups))
        self._save_created_accounts(record)

        exec_popen(f"usermod -a -G {common_group} {svc_user}")
        exec_popen(f"usermod -a -G {common_group} {ogmgr}")
        self._append_user_to_existing_group(svc_user, "ubsmd")
        
        import pwd
        for u in (svc_user, ogmgr):
            try:
                home = pwd.getpwnam(u).pw_dir
            except KeyError:
                continue
            if os.path.isdir(home):
                exec_popen(f"chown {u}:{svc_group} {home}")
                os.chmod(home, 0o700)

    @staticmethod
    def _ensure_group(name):
        """Create the group if missing; return True when it was created here."""
        ret, _, _ = exec_popen(f"getent group {name}")
        if ret == 0:
            return False
        ret, stdout, stderr = exec_popen(f"groupadd {name}")
        if ret != 0:
            LOG.error("groupadd %s failed: %s %s", name, stdout, stderr)
            raise RuntimeError(f"groupadd {name} failed: {stderr}")
        return True

    @staticmethod
    def _ensure_user(name, group, home):
        """Create the user if missing; return True when it was created here."""
        ret, _, _ = exec_popen(f"id {name}")
        if ret == 0:
            return False
        ret, stdout, stderr = exec_popen(
            f"useradd {name} -g {group} -m -d {home} -s /sbin/nologin")
        if ret != 0:
            LOG.error("useradd %s failed: %s %s", name, stdout, stderr)
            raise RuntimeError(f"useradd {name} failed: {stderr}")
        return True

    @staticmethod
    def _append_user_to_existing_group(user, group):
        ret, _, _ = exec_popen(f"getent group {group}")
        if ret != 0:
            LOG.info("Skip adding %s to optional group %s: group not found", user, group)
            return
        ret, stdout, stderr = exec_popen(f"usermod -a -G {group} {user}")
        if ret != 0:
            LOG.warning("Failed to add %s to group %s: %s %s", user, group, stdout, stderr)

    def _correct_files_mod(self):
        LOG.info("Correcting file permissions")
        pkg_dir = os.path.dirname(CUR_DIR)
        batch_400 = [
            (CUR_DIR, 1), (os.path.join(pkg_dir, "config"), 1),
            (os.path.join(pkg_dir, "common"), None),
            (os.path.join(CUR_DIR, "implement"), None),
            (os.path.join(CUR_DIR, "logic"), None),
            (os.path.join(CUR_DIR, "storage_operate"), None),
            (os.path.join(CUR_DIR, "inspection"), None),
            (os.path.join(CUR_DIR, "wsr"), None),
            (os.path.join(CUR_DIR, "wsr_report"), None),
        ]
        for d, depth in batch_400:
            if not os.path.isdir(d):
                continue
            cmd = f'find "{d}"/'
            if depth:
                cmd += f' -maxdepth {depth}'
            cmd += ' -type f -print0 | xargs -0 chmod 400'
            exec_popen(cmd)

        exec_popen(f'find "{CUR_DIR}"/ -maxdepth 1 -type f -name "*.py" -exec chmod 644 {{}} +')
        exec_popen(f'find "{CUR_DIR}"/ -maxdepth 1 -type f -name "*.sh" -exec chmod 755 {{}} +')

        sub_dirs = [d for d in os.listdir(CUR_DIR)
                     if os.path.isdir(os.path.join(CUR_DIR, d)) and not d.startswith('.')]
        for d in sub_dirs:
            full = os.path.join(CUR_DIR, d)
            exec_popen(f'find "{full}" -type d -exec chmod 755 {{}} +')
            exec_popen(f'find "{full}" -type f -name "*.py" -exec chmod 644 {{}} +')
            exec_popen(f'find "{full}" -type f -name "*.sh" -exec chmod 755 {{}} +')
            exec_popen(f'find "{full}" -type f -name "*.json" -exec chmod 644 {{}} +')

        for d in (CUR_DIR, os.path.join(CUR_DIR, "logic")):
            if os.path.isdir(d):
                exec_popen(f'find "{d}"/ -maxdepth 1 -type d -print0 | xargs -0 chmod 755')

        special = {
            os.path.join(pkg_dir, "common"): 0o755,
            CUR_DIR: 0o755,
            os.path.join(pkg_dir, "config"): 0o755,
            os.path.join(CUR_DIR, "config_params_lun.json"): 0o755,
            os.path.join(pkg_dir, "config", "deploy_param.json"): 0o644,
            os.path.join(pkg_dir, "config", "dr_deploy_param.json"): 0o644,
            os.path.join(pkg_dir, "versions.yml"): 0o644,
            os.path.join(CUR_DIR, "inspection"): 0o750,
        }
        for path, mode in special.items():
            if os.path.exists(path):
                try:
                    os.chmod(path, mode)
                except OSError:
                    pass

    def _create_common_dirs(self):
        LOG.info("Creating common directories")
        user_group = f"{self.ograc_user}:{self.ograc_group}"

        ensure_dir(os.path.join(self.paths.ograc_home, "image"), mode=0o755)
        ensure_dir(os.path.join(self.paths.common_dir, "data"), mode=0o750)
        ensure_dir(os.path.join(self.paths.common_dir, "socket"), mode=0o755)
        ensure_dir(self.paths.common_config_dir, mode=0o755)

        data_root = self.paths.data_root
        data_local = self.paths.data_local
        ensure_dir(data_root, mode=0o755)
        ensure_dir(data_local, mode=0o755)

        ograc_data_base = os.path.join(data_local, "ograc")
        for sub in ("", "tmp", os.path.join("tmp", "data")):
            d = os.path.join(ograc_data_base, sub) if sub else ograc_data_base
            ensure_dir(d, mode=0o750)

        exec_popen(f"chown -R {user_group} {ograc_data_base}")
        exec_popen(f"chown {user_group} {self.paths.ograc_home}")
        exec_popen(f"chown {user_group} {data_local}")

    def _install_ograc_package(self):
        """Install oGRAC package."""
        LOG.info("Installing oGRAC package")
        # rpm 安装的包内不含 repo tar（文件已由 rpm 释放），直接跳过
        if os.path.isfile(self.paths.rpm_flag):
            LOG.info("installed by rpm, skip ograc tar extraction")
            return 0
        tar_pattern = os.path.join(os.path.dirname(CUR_DIR), "repo", "ograc-*.tar.gz")
        import glob
        tar_files = glob.glob(tar_pattern)
        if not tar_files:
            LOG.error("oGRAC tar.gz not found")
            return 1

        install_base = os.path.join(self.paths.ograc_home, "image")
        ensure_dir(install_base, mode=0o755, user=self.ograc_user, group=self.ograc_group)
        run_cmd(f"tar -zxf {tar_files[0]} -C {install_base}", "failed to extract ograc package")
        run_cmd(f"chmod 755 {install_base}", "failed to chmod install_base")

        unpack_path = os.path.join(
            install_base, "ograc_connector", "ogracKernel",
            "oGRAC-DATABASE-LINUX-64bit", "oGRAC-RUN-LINUX-64bit.tar.gz")
        if os.path.exists(unpack_path):
            run_cmd(f"tar -zxf {unpack_path} -C {install_base}", "failed to extract oGRAC-RUN package")

        rpm_path = os.path.join(install_base, "oGRAC-RUN-LINUX-64bit")
        if os.path.isdir(rpm_path):
            run_cmd(
                f"chown {self.ograc_user}:{self.ograc_group} -hR {rpm_path}",
                "failed to chown oGRAC-RUN package")
            run_cmd(f'find "{rpm_path}" -type d -exec chmod 750 {{}} +',
                    "failed to chmod oGRAC-RUN dirs")
            run_cmd(f'find "{rpm_path}" -type f -exec chmod 640 {{}} +',
                    "failed to chmod oGRAC-RUN files")
            run_cmd(f"chmod 755 {install_base}", "failed to chmod image dir")

        return 0

    def _copy_resources(self):
        """Copy action/ directory to install path (shared modules, component subdirs, config/, common/)."""
        LOG.info("Copying resources to install path")
        if os.path.isfile(self.paths.rpm_flag):
            return

        action_dst = self.paths.action_dir
        ensure_dir(action_dst, mode=0o755)

        _SKIP = {"__pycache__"}

        for item in os.listdir(CUR_DIR):
            if item in _SKIP:
                continue
            src = os.path.join(CUR_DIR, item)
            dst = os.path.join(action_dst, item)
            copy_tree(src, dst, skip_names=_SKIP)

        pkg_dir = os.path.dirname(CUR_DIR)
        for extra in ("config", "common"):
            src = os.path.join(pkg_dir, extra)
            dst = os.path.join(self.paths.ograc_home, extra)
            if os.path.isdir(src):
                copy_tree(src, dst)

        versions_src = os.path.join(pkg_dir, "versions.yml")
        if os.path.isfile(versions_src):
            shutil.copy2(versions_src, os.path.join(self.paths.ograc_home, "versions.yml"))

        repo_src = os.path.join(pkg_dir, "repo")
        if os.path.isdir(repo_src):
            copy_tree(repo_src, os.path.join(self.paths.ograc_home, "repo"))

        pkg_marker = os.path.join(action_dst, ".deploy_pkg_dir")
        with open(pkg_marker, "w") as f:
            f.write(os.path.dirname(CUR_DIR))

        self._fix_action_permissions(action_dst)

    def _fix_action_permissions(self, action_dst):
        """Set ownership and permissions for action scripts (ograc_user for dirs/py, root for appctl.sh)."""
        user_group = f"{self.ograc_user}:{self.ograc_group}"

        exec_popen(f'find "{action_dst}" -type d -exec chmod 755 {{}} +')
        exec_popen(f'find "{action_dst}" -type f -name "*.py" -exec chmod 644 {{}} +')
        exec_popen(f'find "{action_dst}" -type f -name "*.sh" -exec chmod 755 {{}} +')
        exec_popen(f'find "{action_dst}" -type f -name "*.json" -exec chmod 644 {{}} +')

        exec_popen(f'chown -R {user_group} "{action_dst}"')

        for module in ("cms", "dss", "ograc", "og_om", "ograc_exporter",
                        "logicrep", "docker"):
            appctl = os.path.join(action_dst, module, "appctl.sh")
            if os.path.isfile(appctl):
                exec_popen(f"chown root:root {appctl}")

    def _fix_common_permissions(self):
        """Align common/script permissions with the legacy deploy flow."""
        common_script_dir = self.paths.common_script_dir
        logs_handler_dir = os.path.join(common_script_dir, "logs_handler")
        logs_tool_dir = os.path.join(logs_handler_dir, "logs_tool")
        compress_script = os.path.join(logs_handler_dir, "do_compress_and_archive.py")

        if os.path.isdir(common_script_dir):
            os.chmod(common_script_dir, 0o755)
        if os.path.isdir(logs_handler_dir):
            os.chmod(logs_handler_dir, 0o755)
        if os.path.isdir(logs_tool_dir):
            os.chmod(logs_tool_dir, 0o700)

        if os.path.isfile(compress_script):
            try:
                uid = pwd.getpwnam(self.ograc_user).pw_uid
                gid = grp.getgrnam(self.ograc_group).gr_gid
                os.chown(compress_script, uid, gid)
                os.chmod(compress_script, 0o440)
            except (KeyError, OSError) as err:
                raise RuntimeError(
                    f"failed to fix logs handler permissions for {compress_script}: {err}"
                ) from err

    def _mount_fs(self):
        """Mount file systems."""
        if self.ograc_in_container != "0":
            return
        if self.deploy_mode in ("dbstor", "dss"):
            return

        LOG.info("Mounting file systems")
        storage_share_fs = self.deploy.storage_share_fs
        storage_archive_fs = self.deploy.storage_archive_fs
        storage_metadata_fs = self.deploy.storage_metadata_fs

        if storage_metadata_fs:
            metadata_dir = self.paths.metadata_path(storage_metadata_fs)
            ensure_dir(metadata_dir, mode=0o755)
            metadata_ip = self.deploy.get("metadata_logic_ip")
            if metadata_ip:
                exec_popen(
                    f"mount -t nfs -o timeo=50,nosuid,nodev "
                    f"{metadata_ip}:/{storage_metadata_fs} {metadata_dir}")

        if storage_archive_fs:
            archive_dir = self.paths.archive_path(storage_archive_fs)
            ensure_dir(archive_dir, mode=0o750)
            archive_ip = self.deploy.get("archive_logic_ip")
            if archive_ip:
                exec_popen(
                    f"mount -t nfs -o timeo=50,nosuid,nodev "
                    f"{archive_ip}:/{storage_archive_fs} {archive_dir}")

        if self.deploy_mode == "file" and storage_share_fs:
            share_dir = self.paths.share_path(storage_share_fs)
            ensure_dir(share_dir, mode=0o750)
            share_ip = self.deploy.get("share_logic_ip")
            if share_ip:
                exec_popen(
                    f"mount -t nfs -o vers=4.0,timeo=50,nosuid,nodev "
                    f"{share_ip}:/{storage_share_fs} {share_dir}")

    def _umount_fs(self):
        """Unmount file systems."""
        if self.ograc_in_container != "0":
            return
        LOG.info("Unmounting file systems")
        for fs_type in ("share", "archive", "metadata", "storage"):
            fs_name = self.deploy.get(f"storage_{fs_type}_fs", "")
            if fs_name:
                mount_point = os.path.join(
                    self.paths.data_remote, f"{fs_type}_{fs_name}")
                exec_popen(f"umount -f -l {mount_point} > /dev/null 2>&1")
                safe_remove(mount_point)

    def _copy_certificate(self):
        """Copy certificate files."""
        if self.ograc_in_container != "0":
            return
        LOG.info("Copying certificates")
        cert_dir = self.paths.certificates_dir
        safe_remove(cert_dir)
        ensure_dir(cert_dir, mode=0o700)

        for key, name in [("ca_path", "ca.crt"), ("crt_path", "mes.crt"),
                          ("key_path", "mes.key")]:
            src = self.deploy.get(key)
            if src and os.path.exists(src):
                copy_tree(src, os.path.join(cert_dir, name))

        chown_recursive(cert_dir, self.ograc_user, self.ograc_group)

    def _config_security_limits(self):
        """Configure /etc/security/limits.conf."""
        LOG.info("Configuring security limits")
        limits_file = "/etc/security/limits.conf"
        if not os.path.exists(limits_file):
            return
        entries = [
            f"{self.ograc_user} hard nice -20",
            f"{self.ograc_user} soft nice -20",
            "* soft memlock unlimited",
            "* hard memlock unlimited",
        ]
        try:
            with open(limits_file, "r") as f:
                content = f.read()
            for entry in entries:
                if entry not in content:
                    with open(limits_file, "a") as f:
                        f.write(f"\n{entry}")
        except OSError as e:
            LOG.warning("Failed to configure limits: %s", e)

    def _clear_security_limits(self):
        """Clear limits entries written by this instance."""
        LOG.info("Clearing security limits")
        limits_file = "/etc/security/limits.conf"
        if not os.path.exists(limits_file):
            return
        patterns = [
            f"/^{self.ograc_user} hard nice -20$/d",
            f"/^{self.ograc_user} soft nice -20$/d",
            f"/^{self.ograc_user} hard nofile /d",
            f"/^{self.ograc_user} soft nofile /d",
        ]
        for pattern in patterns:
            exec_popen(f"sed -i '{pattern}' {limits_file}")

    def _show_version(self):
        """Write version info to /usr/local/bin/show."""
        LOG.info("Writing version info")
        versions_file = self.paths.versions_yml
        version = read_version(versions_file)
        show_script = "/usr/local/bin/show"
        try:
            with open(show_script, "w") as f:
                f.write(f"""#!/bin/bash
sn=$(dmidecode -s system-uuid)
name=$(cat /etc/hostname)
echo "SN : ${{sn}}"
echo "System Name : ${{name}}"
echo "Product Model : ograc"
echo "Product Version : {version}"
""")
            os.chmod(show_script, 0o550)
        except OSError:
            pass

    def _start_daemon(self):
        """Start daemon."""
        LOG.info("Starting daemon")
        cms_reg = os.path.join(self.paths.action_dir, "cms", "cms_reg.sh")
        run_as_user(f"bash {cms_reg} enable", self.ograc_user)
        daemon_script = self.paths.ograc_service_script
        if os.path.exists(daemon_script):
            exec_popen(f"bash {daemon_script} start")

    def _stop_daemon(self):
        """Stop daemon."""
        LOG.info("Stopping daemon")
        daemon_script = self.paths.ograc_service_script
        # 兼容匹配 sh/bash 两种方式启动的进程："bash ..." 中包含子串 "sh ..."
        self._kill_user_processes(f"sh {daemon_script} start")
        if os.path.exists(daemon_script):
            exec_popen(f"bash {daemon_script} stop")

    def _expand_rbps_conf_value(self, value, server_home, data_path):
        expanded = value.strip().strip('"').strip("'")
        replacements = {
            "$OGDB_HOME": server_home,
            "${OGDB_HOME}": server_home,
            "$OGDB_DATA": data_path,
            "${OGDB_DATA}": data_path,
        }
        for token, replacement in replacements.items():
            expanded = expanded.replace(token, replacement)
        return expanded

    def _collect_rbps_pid_files(self, server_home, cms_service_home, data_path):
        pid_files = {
            os.path.join(server_home, "run", "rbps.pid"),
            os.path.join(cms_service_home, "run", "rbps.pid"),
            os.path.join(data_path, "run", "rbps.pid"),
        }
        conf_files = [
            os.path.join(data_path, "cfg", "rbps.conf"),
            os.path.join(server_home, "cfg", "rbps.conf"),
            os.path.join(cms_service_home, "cfg", "rbps.conf"),
        ]
        for conf_file in conf_files:
            if not os.path.isfile(conf_file):
                continue
            try:
                with open(conf_file, "r", encoding="utf-8") as fp:
                    for line in fp:
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#") or "=" not in stripped:
                            continue
                        key, _, value = stripped.partition("=")
                        if key.strip().upper() == "PID_FILE":
                            pid_files.add(self._expand_rbps_conf_value(value, server_home, data_path))
                            break
            except OSError as err:
                LOG.warning("Failed to read RBPS config %s: %s", conf_file, err)
        return sorted(pid for pid in pid_files if pid)

    def _kill_rbps_pid_files(self, pid_files):
        for pid_file in pid_files:
            if not os.path.isfile(pid_file):
                continue
            try:
                with open(pid_file, "r", encoding="utf-8") as fp:
                    pid = fp.read().strip()
            except OSError as err:
                LOG.warning("Failed to read RBPS pid file %s: %s", pid_file, err)
                continue
            if pid.isdigit():
                LOG.info("Force killing RBPS pid %s from %s", pid, pid_file)
                exec_popen(f"kill -9 {pid} >/dev/null 2>&1 || true", timeout=10)
            self._remove_rbps_pid_file(pid_file)

    def _remove_rbps_pid_file(self, pid_file):
        if os.path.isfile(pid_file) or os.path.islink(pid_file):
            safe_remove(pid_file)

    def _list_rbps_pids(self, server_home, cms_service_home, data_path):
        ret, stdout, stderr = exec_popen("ps -eo pid=,user=,comm=,args=", timeout=10)
        if ret != 0:
            LOG.warning("Failed to list RBPS process: %s%s", stdout, stderr)
            return []

        pids = []
        instance_markers = (server_home, cms_service_home, data_path)
        for line in stdout.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) < 3:
                continue
            pid, user, comm = parts[:3]
            args = parts[3] if len(parts) > 3 else ""
            if not pid.isdigit() or comm != "rbps":
                continue
            if any(marker and marker in args for marker in instance_markers):
                pids.append(pid)
        return pids

    def _kill_rbps_processes(self, server_home, cms_service_home, data_path):
        pids = self._list_rbps_pids(server_home, cms_service_home, data_path)
        if not pids:
            return
        LOG.info("Force killing RBPS processes: %s", " ".join(pids))
        exec_popen(f"kill -9 {' '.join(pids)} >/dev/null 2>&1 || true", timeout=10)

    def _stop_rbps_for_uninstall(self):
        """Force RBPS down before appctl uninstall removes packages."""
        server_home = os.path.join(self.paths.ograc_app_home, "server")
        cms_service_home = os.path.join(self.paths.cms_home, "service")
        data_path = os.path.dirname(os.path.dirname(self.paths.ogracd_ini))
        bin_paths = [
            os.path.join(server_home, "bin"),
            os.path.join(cms_service_home, "bin"),
        ]
        lib_paths = [
            os.path.join(server_home, "lib"),
            os.path.join(server_home, "add-ons"),
            os.path.join(cms_service_home, "lib"),
            os.path.join(cms_service_home, "add-ons"),
        ]
        env_prefix = (
            f"export OGDB_HOME={shlex.quote(server_home)}; "
            f"export OGDB_DATA={shlex.quote(data_path)}; "
            f"export PATH={shlex.quote(':'.join(bin_paths))}:$PATH; "
            f"export LD_LIBRARY_PATH={shlex.quote(':'.join(lib_paths))}:$LD_LIBRARY_PATH; "
        )
        candidates = [
            (os.path.join(server_home, "bin", "rbps_ctl"), "stop_force"),
            (os.path.join(cms_service_home, "bin", "rbps_ctl"), "stop_force"),
            (os.path.join(server_home, "bin", "rbps_contrl.sh"), f"-stop_force {shlex.quote(str(self.node_id))}"),
            (os.path.join(cms_service_home, "bin", "rbps_contrl.sh"), f"-stop_force {shlex.quote(str(self.node_id))}"),
        ]

        found_control = False
        for path, args in candidates:
            if not os.path.isfile(path):
                continue
            found_control = True
            LOG.info("Stopping RBPS before appctl uninstall: %s", path)
            cmd = f"{env_prefix}bash {shlex.quote(path)} {args}"
            ret, stdout, stderr = exec_popen(cmd, timeout=60)
            if ret == 0:
                LOG.info("Stop RBPS before appctl uninstall success: %s", stdout)
                break
            LOG.warning("Stop RBPS before appctl uninstall failed: %s%s", stdout, stderr)

        if not found_control:
            LOG.info("Skip RBPS stop before appctl uninstall: control script not found")

        pid_files = self._collect_rbps_pid_files(server_home, cms_service_home, data_path)
        self._kill_rbps_pid_files(pid_files)
        self._kill_rbps_processes(server_home, cms_service_home, data_path)

        for _ in range(10):
            alive_pids = self._list_rbps_pids(server_home, cms_service_home, data_path)
            if not alive_pids:
                for pid_file in pid_files:
                    self._remove_rbps_pid_file(pid_file)
                LOG.info("RBPS is force cleaned before appctl uninstall")
                return True
            time.sleep(0.5)
            self._kill_rbps_processes(server_home, cms_service_home, data_path)

        LOG.error("Failed to force clean RBPS before appctl uninstall, alive pids: %s", " ".join(alive_pids))
        return False

    def _kill_user_processes(self, pattern, user=None):
        target_user = user or self.ograc_user
        cmd = (
            f"ps -u {target_user} -o pid=,args= | grep '{pattern}' | "
            "grep -v grep | awk '{print $1}'"
        )
        ret, stdout, _ = exec_popen(cmd)
        if ret != 0 or not stdout.strip():
            return
        for pid in stdout.strip().splitlines():
            exec_popen(f"kill -9 {pid}")

    def _is_daemon_running(self):
        cmd = (
            f"ps -u {self.ograc_user} -o pid=,args= | "
            f"grep '{self.paths.ograc_daemon_script}' | grep -v grep"
        )
        ret, stdout, _ = exec_popen(cmd)
        return ret == 0 and bool(stdout.strip())

    def _install_systemd_units(self):
        """Generate systemd unit files from cfg.paths."""
        service_script = self.paths.ograc_service_script
        logs_script = os.path.join(self.paths.common_script_dir, "logs_handler", "execute.py")
        env_lines = self._build_systemd_env_lines()
        units = {
            self.paths.daemon_service_unit: (
                "[Unit]\n"
                f"Description=ograc daemon service ({self.paths.instance_tag})\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                "KillMode=process\n"
                f"WorkingDirectory={self.paths.ograc_home}\n"
                f"{env_lines}"
                f"ExecStart=/bin/bash {service_script} start\n"
            ),
            self.paths.daemon_timer_unit: (
                "[Unit]\n"
                f"Description=Run daemon guard every 60s ({self.paths.instance_tag})\n\n"
                "[Timer]\n"
                f"Unit={self.paths.daemon_service_unit}\n"
                "OnBootSec=2min\n"
                "OnUnitActiveSec=60s\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            ),
            self.paths.logs_service_unit: (
                "[Unit]\n"
                f"Description=regularly clean up ograc logs ({self.paths.instance_tag})\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                "KillMode=process\n"
                f"WorkingDirectory={self.paths.ograc_home}\n"
                f"{env_lines}"
                f"ExecStart=/usr/bin/python3 {logs_script}\n"
            ),
            self.paths.logs_timer_unit: (
                "[Unit]\n"
                f"Description=Run logs handler every 60min ({self.paths.instance_tag})\n\n"
                "[Timer]\n"
                f"Unit={self.paths.logs_service_unit}\n"
                "OnBootSec=2min\n"
                "OnUnitActiveSec=60min\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            ),
        }
        for name, content in units.items():
            path = os.path.join("/etc/systemd/system", name)
            try:
                with open(path, "w") as f:
                    f.write(content)
                os.chmod(path, 0o644)
            except OSError as e:
                LOG.warning("Failed to write %s: %s", path, e)

    def _build_systemd_env_lines(self):
        env_map = {
            "OGRAC_HOME": self.paths.ograc_home,
            "OGRAC_DATA_ROOT": self.paths.data_root,
            "OGRAC_ACTION_DIR": self.paths.action_dir,
            "COMMON_SCRIPT_DIR": self.paths.common_script_dir,
            "OGRAC_USER": self.ograc_user,
            "OGRAC_GROUP": self.ograc_group,
            "OGRAC_INSTANCE_TAG": self.paths.instance_tag,
            "OGRAC_DAEMON_SERVICE": self.paths.daemon_service_unit,
            "OGRAC_DAEMON_TIMER": self.paths.daemon_timer_unit,
            "OGRAC_LOGS_SERVICE": self.paths.logs_service_unit,
            "OGRAC_LOGS_TIMER": self.paths.logs_timer_unit,
            "DEPLOY_DAEMON_LOG": self.paths.deploy_daemon_log,
            "NFS_PORT": str(self.deploy.nfs_port),
        }
        lines = []
        for key, value in env_map.items():
            escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'Environment="{key}={escaped}"\n')
        return "".join(lines)

    def _cleanup_legacy_systemd_units(self):
        legacy_pairs = (
            ("ograc.service", "ograc.timer"),
            ("ograc_logs_handler.service", "ograc_logs_handler.timer"),
        )
        for service_name, timer_name in legacy_pairs:
            service_path = os.path.join("/etc/systemd/system", service_name)
            if not os.path.isfile(service_path):
                continue
            try:
                with open(service_path, encoding="utf-8") as f:
                    content = f.read()
            except OSError:
                continue
            if self.paths.ograc_home not in content:
                continue
            exec_popen(f"systemctl stop {timer_name}")
            exec_popen(f"systemctl disable {timer_name}")
            safe_remove(os.path.join("/etc/systemd/system", timer_name))
            safe_remove(service_path)

    @staticmethod
    def _run_systemctl(command, unit_name, allow_fail=False):
        ret, stdout, stderr = exec_popen(f"systemctl {command} {unit_name}")
        if ret == 0:
            return True

        message = stderr or stdout or "unknown error"
        if allow_fail:
            LOG.warning("systemctl %s %s failed: %s", command, unit_name, message)
            return False

        raise RuntimeError(f"systemctl {command} {unit_name} failed: {message}")

    def _check_systemd_timers_ready(self):
        ready = True
        for timer in (self.paths.daemon_timer_unit, self.paths.logs_timer_unit):
            active_ok = self._run_systemctl("is-active", timer, allow_fail=True)
            enabled_ok = self._run_systemctl("is-enabled", timer, allow_fail=True)
            if not active_ok:
                LOG.error("%s is not active", timer)
            if not enabled_ok:
                LOG.error("%s is not enabled", timer)
            ready = ready and active_ok and enabled_ok
        return ready

    def _start_systemd_timers(self):
        if self.ograc_in_container != "0":
            return
        LOG.info("Installing and starting systemd timers")
        self._cleanup_legacy_systemd_units()
        self._install_systemd_units()
        ret, stdout, stderr = exec_popen("systemctl daemon-reload")
        if ret != 0:
            raise RuntimeError(f"systemctl daemon-reload failed: {stderr or stdout}")
        for timer in (self.paths.daemon_timer_unit, self.paths.logs_timer_unit):
            self._run_systemctl("start", timer)
            self._run_systemctl("enable", timer)

    def _stop_systemd_timers(self):
        LOG.info("Stopping systemd timers")
        ret, stdout, stderr = exec_popen("systemctl daemon-reload")
        if ret != 0:
            LOG.warning("systemctl daemon-reload failed while stopping timers: %s", stderr or stdout)
        for timer in (self.paths.daemon_timer_unit, self.paths.logs_timer_unit):
            self._run_systemctl("stop", timer, allow_fail=True)
            self._run_systemctl("disable", timer, allow_fail=True)

    def _init_limits_config(self):
        """Configure openfile limits."""
        limits_file = "/etc/security/limits.conf"
        open_file_num = 102400
        update_limits_conf_user_nofile(
            limits_file, self.ograc_user, open_file_num
        )

    def _clear_residual_files(self):
        """Clear residual files."""
        LOG.info("Clearing residual files")
        storage_metadata_fs = self.deploy.storage_metadata_fs
        if storage_metadata_fs:
            metadata_dir = self.paths.metadata_path(storage_metadata_fs)
            safe_remove(os.path.join(metadata_dir, "upgrade"))
            safe_remove(os.path.join(metadata_dir, "upgrade.lock"))
            if str(self.node_id) == "0":
                safe_remove(os.path.join(metadata_dir, "deploy_param.json"))
                safe_remove(os.path.join(metadata_dir, "dr_deploy_param.json"))
                safe_remove(os.path.join(metadata_dir, "versions.yml"))
        safe_remove("/opt/backup_note")

    @staticmethod
    def _cleanup_sysv_ipc_for_user(user, force=False):
        ipc_types = [
            ("-m", "ipcrm -m", "shm", 5),
            ("-s", "ipcrm -s", "sem", -1),
            ("-q", "ipcrm -q", "msg", -1),
        ]
        for list_flag, rm_prefix, label, nattch_col in ipc_types:
            ret, stdout, stderr = exec_popen(f"ipcs {list_flag}")
            if ret != 0:
                LOG.warning("Failed to list %s: %s%s", label, stdout, stderr)
                continue
            for line in stdout.splitlines():
                parts = line.split()
                if len(parts) < 3 or parts[0] == "key" or parts[0].startswith("------"):
                    continue
                owner = parts[2]
                ipc_id = parts[1]
                if owner != user:
                    continue
                if nattch_col >= 0 and len(parts) > nattch_col:
                    nattch = parts[nattch_col]
                    if nattch != "0" and not force:
                        LOG.info("Skip attached %s %s owned by %s", label, ipc_id, user)
                        continue
                    if nattch != "0":
                        LOG.info("Force removing attached %s %s owned by %s (nattch=%s)",
                                 label, ipc_id, user, nattch)
                ret, _, err = exec_popen(f"{rm_prefix} {ipc_id}")
                if ret != 0:
                    LOG.warning("Failed to remove %s %s for %s: %s", label, ipc_id, user, err)
                else:
                    LOG.info("Removed %s %s for %s", label, ipc_id, user)

    @staticmethod
    def _kill_all_user_processes(user):
        ret, _, _ = exec_popen(f"id -u {user}")
        if ret != 0:
            return
        exec_popen(f"pkill -9 -u {user}")
        for _ in range(10):
            ret, stdout, _ = exec_popen(f"ps -u {user} -o pid= 2>/dev/null")
            if ret != 0 or not stdout.strip():
                return
            time.sleep(0.5)
        LOG.warning("Some processes of user %s are still alive after kill", user)

    def _cleanup_instance_ipc(self, force=False):
        if force:
            for user in (self.ograc_user, self.ogmgr_user):
                self._kill_all_user_processes(user)
        for user in (self.ograc_user, self.ogmgr_user):
            self._cleanup_sysv_ipc_for_user(user, force=force)
            safe_remove(os.path.join("/dev/shm", user))

    def _cleanup_override(self):
        """Cleanup for override mode."""
        LOG.info("Cleaning up override resources")
        if self.ograc_in_container == "0":
            self._stop_systemd_timers()
        safe_remove(os.path.join(self.paths.common_dir, "data"))
        safe_remove(os.path.join(self.paths.common_dir, "socket"))
        safe_remove(self.paths.common_config_dir)
        self._cleanup_instance_ipc(force=True)

        for user in (self.ograc_user, self.ogmgr_user):
            exec_popen(f"id -u {user} > /dev/null 2>&1 && userdel -rf {user}")

        exec_popen(f"groupdel -f {self.ograc_common_group} > /dev/null 2>&1")

        safe_remove(os.path.join("/etc/systemd/system", self.paths.daemon_timer_unit))
        safe_remove(os.path.join("/etc/systemd/system", self.paths.daemon_service_unit))
        safe_remove(os.path.join("/etc/systemd/system", self.paths.logs_timer_unit))
        safe_remove(os.path.join("/etc/systemd/system", self.paths.logs_service_unit))
        safe_remove("/usr/local/bin/show")
        exec_popen("systemctl daemon-reload")
        self._remove_instance_home()

    def _remove_instance_home(self, sync=False):
        """Remove ograc_home.

        Removal is scheduled in a detached process by default because uninstall
        usually runs from scripts living inside ograc_home. With sync=True (used by
        the failed-install rollback, which runs from the install package) the
        directory is removed immediately unless this code itself lives inside it.
        """
        real_home = os.path.realpath(self.paths.ograc_home)
        if not os.path.isdir(real_home):
            return

        protected_paths = {
            "/", "/opt", "/home", "/usr", "/var", "/tmp", "/mnt", "/mnt/dbdata",
        }
        if real_home in protected_paths:
            LOG.warning("Skip removing protected ograc_home: %s", real_home)
            return

        if len([part for part in real_home.split(os.sep) if part]) < 2:
            LOG.warning("Skip removing shallow ograc_home: %s", real_home)
            return

        action_dir = os.path.realpath(self.paths.action_dir)
        if not action_dir.startswith(real_home + os.sep):
            LOG.warning("Skip removing unexpected ograc_home: %s", real_home)
            return

        quoted_home = shlex.quote(real_home)
        running_inside = os.path.realpath(CUR_DIR).startswith(real_home + os.sep)
        if sync and not running_inside:
            ret, stdout, stderr = exec_popen(f"rm -rf -- {quoted_home}")
            if ret != 0:
                raise RuntimeError(f"failed to remove {real_home}: {stderr or stdout}")
            LOG.info("Removed current instance ograc_home: %s", real_home)
            return

        remover_cmd = f"sleep 1; rm -rf -- {quoted_home}"
        try:
            with open(os.devnull, "wb") as devnull:
                subprocess.Popen(
                    ["/bin/bash", "-c", remover_cmd],
                    cwd="/",
                    stdin=devnull,
                    stdout=devnull,
                    stderr=devnull,
                    start_new_session=True,
                )
        except OSError as err:
            LOG.warning("Failed to schedule ograc_home removal %s: %s", real_home, err)
            return
        LOG.info("Scheduled removal of current instance ograc_home: %s", real_home)


_KNOWN_INSTALL_TYPES = {"override", "reserve"}


def _parse_install_args(args):
    """Parse (install_type, config_file) from various appctl.sh call conventions."""
    if len(args) >= 2:
        return args[0], args[1]
    if len(args) == 1:
        if args[0] in _KNOWN_INSTALL_TYPES:
            return args[0], ""
        return "override", args[0]
    return "override", ""


def _parse_uninstall_args(args):
    """Parse (uninstall_type, force_type) from various appctl.sh call conventions."""
    if len(args) >= 2:
        return args[0], args[1]
    if len(args) == 1:
        if args[0] in _KNOWN_INSTALL_TYPES:
            return args[0], ""
        return "override", args[0]
    return "override", ""


def main():
    if len(sys.argv) < 2:
        print("Usage: ograc_deploy.py <action> [args...]")
        sys.exit(1)

    action = sys.argv[1]
    args = sys.argv[2:]

    deployer = OgracDeploy()

    action_map = {
        "pre_install": lambda: deployer.pre_install(*_parse_install_args(args)),
        "install": lambda: deployer.install(*_parse_install_args(args)),
        "start": lambda: deployer.start(args[0] if args else ""),
        "stop": lambda: deployer.stop(),
        "uninstall": lambda: deployer.uninstall(*_parse_uninstall_args(args)),
        "check_status": lambda: deployer.check_status(),
        "backup": lambda: deployer.backup(),
        "restore": lambda: deployer.restore(),
        "init_container": lambda: deployer.init_container(),
        "certificate": lambda: deployer.certificate(*args),
        "config_opt": lambda: deployer.config_opt(*args),
        "clear_upgrade_backup": lambda: deployer.clear_upgrade_backup(),
        "pre_upgrade": lambda: _run_upgrade_action("pre_upgrade", args),
        "upgrade": lambda: _run_upgrade_action("upgrade", args),
        "upgrade_commit": lambda: _run_upgrade_action("upgrade_commit", args),
        "rollback": lambda: _run_upgrade_action("rollback", args),
        "check_point": lambda: _run_upgrade_action("check_point", args),
    }

    handler = action_map.get(action)
    if handler is None:
        print(f"Unknown action: {action}")
        sys.exit(1)

    try:
        ret = handler()
        sys.exit(ret or 0)
    except Exception as e:
        LOG.error("Action %s failed: %s", action, str(e))
        sys.exit(1)


def _run_upgrade_action(action, args):
    """Delegate upgrade actions to ograc_upgrade.py."""
    upgrade_script = os.path.join(CUR_DIR, "upgrade", "ograc_upgrade.py")
    cmd = f"python3 {upgrade_script} {action} " + " ".join(args)
    ret, _, stderr = exec_popen(cmd, timeout=7200)
    if ret != 0:
        LOG.error("%s failed: %s", action, stderr)
    return ret


if __name__ == "__main__":
    main()

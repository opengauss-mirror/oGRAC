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

"""CMS-side VIP/SCAN P0/P1 tool: check|sync|dns|listener|deps|network.

Invoked by: cms vip|scan -check|-sync|-dns|-listener|-deps
"""

import argparse
import os
import sys

# Allow import from ograc_common when installed beside deploy tree, or flat in bin.
_HERE = os.path.dirname(os.path.abspath(__file__))
_CANDS = [
    os.path.join(_HERE, "..", "ograc_common"),
    os.path.join(_HERE, "ograc_common"),
    "/data/ograc_install/ograc/cms/service/bin",
]
for _p in _CANDS:
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, os.path.abspath(_p))

try:
    import vip_conf_ops as ops
except ImportError:
    # flat copy next to this script
    sys.path.insert(0, _HERE)
    import vip_conf_ops as ops  # type: ignore


def _print(msgs):
    for m in msgs:
        print(m)


def main():
    parser = argparse.ArgumentParser(description="oGRAC VIP/SCAN conf ops (P0/P1)")
    parser.add_argument(
        "action",
        choices=[
            "check", "sync", "heal", "dns", "dns-hint", "listener", "deps", "network",
            "metrics", "all",
        ],
    )
    parser.add_argument("--cms-home", default=os.environ.get("CMS_HOME", ""))
    parser.add_argument("--ssh-user", default="")
    args = parser.parse_args()
    cms_home = args.cms_home or os.environ.get("CMS_HOME", "")
    if not cms_home:
        print("CMS_HOME not set", file=sys.stderr)
        return 1

    rc = 0
    actions = (
        ["heal", "check", "listener", "dns", "deps", "network"]
        if args.action == "all"
        else [args.action]
    )
    if args.action == "sync":
        actions = ["sync", "listener", "check"]

    for act in actions:
        print(f"=== {act} ===")
        if act == "check":
            r, msgs = ops.check_conf_consistency(cms_home)
        elif act == "heal":
            r, msgs = ops.heal_local_conf(cms_home)
        elif act == "sync":
            r, msgs = ops.sync_conf_to_peers(cms_home, ssh_user=args.ssh_user)
        elif act == "dns":
            r, msgs = ops.check_scan_dns(cms_home)
        elif act == "dns-hint":
            r, msgs = 0, ops.dns_records_hint(cms_home)
        elif act == "listener":
            r1, m1 = ops.write_listener_conf(cms_home)
            r2, m2 = ops.check_listener_conf(cms_home)
            r, msgs = max(r1, r2), m1 + m2
        elif act == "deps":
            r, msgs = ops.check_deps(cms_home)
        elif act == "network":
            r, msgs = ops.check_network(cms_home)
        elif act == "metrics":
            path = os.path.join(cms_home, "log", "vip_metrics.json")
            if not os.path.isfile(path):
                r, msgs = 1, [f"ERROR: metrics not found: {path}",
                              "HINT: start vip_failoverd to populate"]
            else:
                with open(path, encoding="utf-8") as fp:
                    print(fp.read())
                r, msgs = 0, []
        else:
            print(f"unknown action {act}", file=sys.stderr)
            return 1
        _print(msgs)
        if r != 0:
            rc = r
    return rc


if __name__ == "__main__":
    sys.exit(main())

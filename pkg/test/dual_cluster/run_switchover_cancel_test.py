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

"""Exercise production cluster switch orchestration with controlled peer decisions."""
import argparse
from pathlib import Path
import re
import resource
import shlex
import subprocess
import tempfile


def extract(source, name):
    match = re.search(r"^(?:static )?(?:status_t|bool32|void) " + name + r"\([^;]*?\)\s*\{", source, re.M)
    if match is None:
        raise ValueError(f"Missing production function: {name}")
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", type=Path, default=Path("build"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    build = args.build_dir.resolve()
    source = (root / "pkg/src/cluster/dtc_switchover.c").read_text()
    names = (
        "dtc_switch_task_stopping", "dtc_switch_reset_locked", "dtc_switch_reset", "dtc_switch_init",
        "dtc_switch_close", "dtc_switch_try_begin", "dtc_switch_wait_drained", "dtc_switch_promote",
        "dtc_switch_coordinate", "dtc_switch_cancel_on_coordinator", "dtc_switch_cancel_primary_demote",
        "dtc_switch_demote_aborted", "dtc_switch_release_peers", "dtc_switch_response_matches",
        "dtc_switch_get_cancel", "dtc_switch_complete_finals", "dtc_switch_set_resp", "dtc_switch_run",
        "dtc_switch_task_proc", "dtc_switch_start_task", "dtc_alter_switchover",
    )
    flags = []
    for line in (build / "pkg/src/cluster/CMakeFiles/ogcluster.dir/flags.make").read_text().splitlines():
        if line.startswith(("C_FLAGS =", "C_DEFINES =", "C_INCLUDES =")):
            flags += shlex.split(line.split("=", 1)[1])
    includes = [f"-I{root / directory}" for directory in
                ("pkg/src/cluster", "pkg/src/kernel/replication", "pkg/src/mec")]
    headers = ["cm_defs.h", str(root / "pkg/src/mec/mes_type.h"),
               str(root / "pkg/src/kernel/replication/repl_msg.h"),
               str(root / "pkg/src/kernel/replication/repl_log_send.h")]
    preinclude = [arg for header in headers for arg in ("-include", header)]
    libraries = (build.parent / "output/lib", build.parent / "library/huawei_security/lib")
    link = [arg for path in libraries for arg in (f"-L{path}", f"-Wl,-rpath,{path}")]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory(prefix="ograc-switch-cancel-") as folder:
        out = Path(folder)
        begin = source.index('#include "knl_cluster_module.h"')
        end = source.index("/* --------------------------------------------------------------------- */", begin)
        (out / "switch_headers.inc").write_text(source[begin:end])
        types = re.findall(r"typedef struct st_(?:msg_dtc_switch|dtc_switch_task)[^{]*\{[^}]*\}[^;]*;", source)
        globals_ = re.findall(r"^static (?:dtc_switch_ctrl_t|dtc_switch_task_t|uint64) g_dtc_switch[^;]*;", source, re.M)
        (out / "switch_functions.inc").write_text("\n\n".join(
            types + globals_ + [extract(source, name) for name in names]))
        executable = out / "test_switchover_cancel"
        subprocess.run(["gcc", *includes, *flags, *preinclude, "-Werror", "-UNDEBUG",
                        "-ffunction-sections", "-fdata-sections", f"-I{out}",
                        str(root / "pkg/test/dual_cluster/test_switchover_cancel.c"), "-Wl,--gc-sections",
                        *link, "-logcommon", "-lsecurec", "-lpthread", "-ldl", "-lm", "-lrt",
                        "-o", str(executable)], cwd=out, check=True)
        subprocess.run([str(executable)], cwd=out, check=True, timeout=60)


if __name__ == "__main__":
    main()

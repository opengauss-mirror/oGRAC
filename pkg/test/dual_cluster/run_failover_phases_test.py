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

"""Check integration ordering; optionally compile and run the real phase helpers on Linux."""
import argparse
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


def function(source, name):
    match = re.search(r"^(?:static )?(?:status_t|bool32|void) " + name + r"\([^;]*?\)\s*\{", source, re.M)
    assert match is not None, name
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    switch = (root / "pkg/src/cluster/dtc_switchover.c").read_text(encoding="utf-8")
    database = (root / "pkg/src/kernel/knl_database.c").read_text(encoding="utf-8")
    entry = function(switch, "dtc_alter_failover")
    assert "cluster_epoch++" not in entry and "db_save_core_ctrl" not in entry
    promote = function(switch, "dtc_switch_promote")
    assert promote.index("lrpl_close(session)") < promote.index("dtc_switch_broadcast_promote(session)")
    assert promote.index("lsnd_init(session)") < promote.index("dtc_failover_done(session)")
    engine = function(database, "db_promote_cluster_role_impl")
    explicit = function(database, "db_promote_explicit_failover")
    assert engine.index("if (dtc_failover_active())") < engine.index("db_promote_explicit_failover(session)")
    assert explicit.index("lrcv_close(session)") < explicit.index("db_adopt_promote_redo(session)")
    assert explicit.index("db_adopt_promote_redo(session)") < explicit.index("dtc_failover_prepared(session)")
    assert explicit.index("dtc_failover_prepared(session)") < explicit.index("db_promote_undo_rollback(session)")
    assert explicit.index("dtc_failover_commit_epoch(session)") < explicit.index("db_save_failover_core_ctrl(session)")
    assert explicit.index("db_save_failover_core_ctrl(session)") < explicit.index("dtc_failover_publish_commit(session)")
    assert explicit.index("lsnd_init(session)") < explicit.index("dtc_failover_done(session)")
    follower = function(database, "db_promote_cluster_role_follower")
    assert follower.index("dtc_failover_commit_epoch(session)") < follower.index("lsnd_init(session)")
    assert follower.index("lsnd_init(session)") < follower.index("dtc_failover_done(session)")
    print("PASS: production integration ordering (old history, replay freeze, prepare/commit/done)")
    if args.build_dir is None:
        print("C execution skipped: supply --build-dir for a configured Linux build")
        return
    flags = []
    for line in (args.build_dir.resolve() / "pkg/src/cluster/CMakeFiles/ogcluster.dir/flags.make").read_text().splitlines():
        if line.startswith(("C_FLAGS =", "C_DEFINES =", "C_INCLUDES =")):
            flags += shlex.split(line.split("=", 1)[1])
    libraries = (root / "output/lib", root / "library/huawei_security/lib")
    link = [arg for path in libraries for arg in (f"-L{path}", f"-Wl,-rpath,{path}")]
    with tempfile.TemporaryDirectory(prefix="ograc-failover-test-") as folder:
        executable = Path(folder) / "test_failover_phases"
        subprocess.run(["gcc", *flags, f"-I{root / 'pkg/src/cluster'}", "-Werror", "-UNDEBUG",
                        "-ffunction-sections", "-fdata-sections", str(root / "pkg/test/dual_cluster/test_failover_phases.c"),
                        "-Wl,--gc-sections", *link, "-logcommon", "-lsecurec", "-lpthread", "-ldl", "-lm", "-lrt",
                        "-o", str(executable)], check=True)
        subprocess.run([str(executable)], check=True, timeout=30)


if __name__ == "__main__":
    main()

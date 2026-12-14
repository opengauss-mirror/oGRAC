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

"""Run focused tests using the configured kernel flags and built common library."""
import argparse
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", type=Path, default=Path("build"))
    parser.add_argument("--cc", default="gcc")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    build = args.build_dir.resolve()
    flags = {}
    for line in (build / "pkg/src/kernel/CMakeFiles/ogkernel.dir/flags.make").read_text().splitlines():
        if line.startswith(("C_FLAGS =", "C_DEFINES =", "C_INCLUDES =")):
            key, value = line.split("=", 1)
            flags[key.strip()] = shlex.split(value)
    common = root / "output/lib"
    secure = root / "library/huawei_security/lib"
    options = flags["C_FLAGS"] + flags["C_DEFINES"] + flags["C_INCLUDES"]
    # Assert checks are part of this regression executable in release builds too.
    options += ["-UNDEBUG", "-ffunction-sections", "-fdata-sections"]
    with tempfile.TemporaryDirectory(prefix="ograc-redo-test-") as directory:
        output = Path(directory)
        objects = []
        # Link the actual deployment predicates without unrelated database entry points.
        database_source = (root / "pkg/src/kernel/knl_database.c").read_text()
        predicates = []
        for name in ("db_dual_cluster_enabled", "db_dual_cluster_primary", "db_dual_cluster_standby"):
            match = re.search(r"^bool32 " + name + r"\(knl_session_t \*session\)\s*\{.*?^\}",
                              database_source, re.M | re.S)
            if match is None:
                raise ValueError(f"Missing production predicate: {name}")
            predicates.append(match.group())
        predicate_source = output / "dual_cluster_predicates.c"
        predicate_source.write_text('#include "knl_database.h"\n#include "knl_context.h"\n' +
                                    "\n\n".join(predicates))
        predicate_object = output / "dual_cluster_predicates.o"
        subprocess.run([args.cc, *options, "-c", str(predicate_source), "-o", str(predicate_object)], check=True)
        objects.append(str(predicate_object))
        for source in ("pkg/src/kernel/persist/knl_redo_source.c",
                       "pkg/src/kernel/replication/repl_log_replay_point.c",
                       "pkg/src/kernel/persist/redo_mailbox.c", "pkg/src/kernel/persist/knl_redo_mailbox.c",
                       "pkg/src/kernel/buffer/knl_page.c", "pkg/src/kernel/persist/knl_log.c",
                       "pkg/src/kernel/persist/knl_recovery.c"):
            obj = output / (Path(source).stem + ".o")
            subprocess.run([args.cc, *options, "-c", str(root / source), "-o", str(obj)], check=True)
            objects.append(str(obj))
        for name in ("test_redo_source", "test_replay_files", "test_recovery_source", "test_switchover_frontier",
                     "test_redo_mailbox", "test_receive_files", "test_receive_fast_path", "test_recovery_pcn",
                     "test_build_redo_layout", "test_redo_writer_lock", "test_mailbox_promote_barrier"):
            obj = output / f"{name}.o"
            subprocess.run([args.cc, *options, "-c", str(root / "pkg/test/dual_cluster" / f"{name}.c"),
                            "-o", str(obj)], check=True)
            executable = output / name
            dependencies = [] if name == "test_switchover_frontier" else objects
            if name not in ("test_receive_files", "test_receive_fast_path", "test_recovery_pcn", "test_build_redo_layout"):
                dependencies = [obj for obj in dependencies if Path(obj).stem != "knl_recovery"]
            extra_link = ["-Wl,--wrap=cm_read_device"] if name == "test_mailbox_promote_barrier" else []
            subprocess.run([args.cc, *dependencies, str(obj), *extra_link, "-Wl,--gc-sections", f"-L{common}", f"-L{secure}",
                            f"-Wl,-rpath,{common}", f"-Wl,-rpath,{secure}", "-logcommon", "-lsecurec",
                            "-lpthread", "-ldl", "-lm", "-lrt", "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True, timeout=60)


if __name__ == "__main__":
    main()

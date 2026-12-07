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

"""Compile production archive lifecycle functions with controlled I/O callbacks."""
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
    # These lifecycle functions contain no braces in literals or comments.
    depth = 1
    end = match.end()
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", type=Path, default=Path("build"))
    parser.add_argument("--cc", default="gcc")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    source = (root / "pkg/src/kernel/persist/knl_archive.c").read_text()
    names = ("arch_proc", "arch_create_proc", "arch_pause_primary", "arch_resume_primary",
             "arch_start_file_procs_primary", "arch_start_proc_primary")
    options = []
    flags_file = args.build_dir.resolve() / "pkg/src/kernel/CMakeFiles/ogkernel.dir/flags.make"
    for line in flags_file.read_text().splitlines():
        if line.startswith(("C_FLAGS =", "C_DEFINES =", "C_INCLUDES =")):
            options += shlex.split(line.split("=", 1)[1])
    options += ["-Werror", "-UNDEBUG", "-ffunction-sections", "-fdata-sections"]
    libraries = (root / "output/lib", root / "library/huawei_security/lib")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory(prefix="ograc-archive-role-") as directory:
        out = Path(directory)
        database = (root / "pkg/src/kernel/knl_database.c").read_text()
        predicates = "\n\n".join(extract(database, name) for name in
                                   ("db_dual_cluster_enabled",))
        (out / "archive_role_functions.inc").write_text(
            predicates + "\n\n" + "\n\n".join(extract(source, name) for name in names))
        link = [arg for path in libraries for arg in (f"-L{path}", f"-Wl,-rpath,{path}")]
        executable = out / "test_archive_role_reuse"
        subprocess.run([args.cc, *options, f"-I{out}", str(root / "pkg/test/dual_cluster/test_archive_role_reuse.c"),
                        "-Wl,--gc-sections", *link, "-logcommon", "-lsecurec", "-lpthread", "-ldl",
                        "-lm", "-lrt", "-o", str(executable)], cwd=out, check=True)
        subprocess.run([str(executable)], cwd=out, check=True, timeout=30)


if __name__ == "__main__":
    main()

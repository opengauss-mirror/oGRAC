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

"""Run promote regressions with the existing kernel build flags and libraries."""
import argparse
from pathlib import Path
import resource
import shlex
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", type=Path, default=Path("build"))
    parser.add_argument("--cc", default="gcc")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    flags_file = args.build_dir.resolve() / "pkg/src/kernel/CMakeFiles/ogkernel.dir/flags.make"
    options = []
    for line in flags_file.read_text().splitlines():
        if line.startswith(("C_FLAGS =", "C_DEFINES =", "C_INCLUDES =")):
            options += shlex.split(line.split("=", 1)[1])
    options += ["-Werror", "-UNDEBUG", "-ffunction-sections", "-fdata-sections"]
    libraries = [root / "output/lib", root / "library/huawei_security/lib"]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory(prefix="ograc-promote-test-") as directory:
        out = Path(directory)
        for name in ("test_promote_redo_layout", "test_promote_redo_wait"):
            executable = out / name
            link = [arg for path in libraries for arg in (f"-L{path}", f"-Wl,-rpath,{path}")]
            subprocess.run([args.cc, *options, str(root / "pkg/test/dual_cluster" / f"{name}.c"),
                            "-Wl,--gc-sections", *link, "-logcommon", "-lsecurec", "-lpthread",
                            "-ldl", "-lm", "-lrt", "-o", str(executable)], cwd=out, check=True)
            subprocess.run([str(executable)], cwd=out, check=True, timeout=30)


if __name__ == "__main__":
    main()

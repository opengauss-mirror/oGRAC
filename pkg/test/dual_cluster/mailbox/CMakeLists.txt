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

cmake_minimum_required(VERSION 3.10)
project(ograc_redo_mailbox C)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
get_filename_component(OGRAC_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
set(MAILBOX_SOURCE "${OGRAC_ROOT}/pkg/src/kernel/persist")
set(CHECKSUM_SOURCE "${OGRAC_ROOT}/pkg/src/common/cm_checksum.c")
add_library(redo_mailbox STATIC "${MAILBOX_SOURCE}/redo_mailbox.c" "${CHECKSUM_SOURCE}")
if (CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    # The common checksum source also defines an unused SSE4.2 entry point on ARM.
    set_source_files_properties("${CHECKSUM_SOURCE}" PROPERTIES
        COMPILE_FLAGS "-march=armv8-a+crc -Wno-unused-parameter")
elseif (CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|i[3-6]86)$")
    set_source_files_properties("${CHECKSUM_SOURCE}" PROPERTIES COMPILE_FLAGS "-msse4.2")
endif()
target_include_directories(redo_mailbox PUBLIC
    "${MAILBOX_SOURCE}"
    "${OGRAC_ROOT}/pkg/src/common"
    "${OGRAC_ROOT}/pkg/src/upgrade_check")
target_compile_options(redo_mailbox PRIVATE -Wall -Wextra -Werror)
add_executable(test_redo_mailbox "${CMAKE_CURRENT_LIST_DIR}/../test_redo_mailbox.c")
target_compile_options(test_redo_mailbox PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(test_redo_mailbox PRIVATE redo_mailbox)
enable_testing()
add_test(NAME redo_mailbox_protocol COMMAND test_redo_mailbox)

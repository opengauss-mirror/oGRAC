/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) Huawei Technologies Co., Ltd. 2024. All rights reserved.
 *
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * rbp_log.h
 *
 *
 * IDENTIFICATION
 * src/rbp/rbp_log.h
 *
 * -------------------------------------------------------------------------
 */

#ifndef RBP_LOG_H
#define RBP_LOG_H

#include "rbp_wire.h"

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>
#if defined(_WIN32)
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#endif

namespace rbp {

inline constexpr int RBP_LOG_DIR_MODE = 0755;
inline constexpr size_t RBP_WINDOWS_DRIVE_PREFIX_LEN = 2;
inline constexpr size_t RBP_WINDOWS_DRIVE_COLON_INDEX = 1;
inline constexpr size_t RBP_PAGE_LSN_OFFSET = 16;
inline constexpr size_t RBP_PAGE_LSN_SIZE = sizeof(uint64_t);
inline constexpr size_t RBP_PAGE_PCN_OFFSET = 24;
inline constexpr size_t RBP_PAGE_PCN_SIZE = sizeof(uint32_t);
inline constexpr size_t RBP_PAGE_CHECKSUM_TAIL_OFFSET = sizeof(uint64_t);
inline constexpr size_t RBP_PAGE_CHECKSUM_SIZE = sizeof(uint16_t);

inline std::FILE* g_rbp_log_file = stderr;
inline std::mutex g_rbp_log_lock;

inline std::string RbpErrnoErrorDetail(int code)
{
    if (code == 0) {
        return "unknown error (errno=0)";
    }
    return std::string(std::strerror(code)) + " (errno=" + std::to_string(code) + ")";
}

inline bool rbp_mkdir_one(const std::string& path)
{
    if (path.empty()) {
        return true;
    }
#if defined(_WIN32)
    if (_mkdir(path.c_str()) == 0 || errno == EEXIST) {
        return true;
    }
#else
    if (mkdir(path.c_str(), RBP_LOG_DIR_MODE) == 0 || errno == EEXIST) {
        return true;
    }
#endif
    return false;
}

inline bool rbp_mkdirs_for_file(const std::string& file, std::string& err)
{
    size_t pos = file.find_last_of("/\\");
    if (pos == std::string::npos) {
        return true;
    }
    std::string dir = file.substr(0, pos);
    if (dir.empty()) {
        return true;
    }
    size_t start = 0;
    if (dir.size() >= RBP_WINDOWS_DRIVE_PREFIX_LEN && dir[RBP_WINDOWS_DRIVE_COLON_INDEX] == ':') {
        start = RBP_WINDOWS_DRIVE_PREFIX_LEN;
    }
    while (start < dir.size() && (dir[start] == '/' || dir[start] == '\\')) {
        start++;
    }
    for (size_t i = start; i <= dir.size(); ++i) {
        if (i != dir.size() && dir[i] != '/' && dir[i] != '\\') {
            continue;
        }
        std::string part = dir.substr(0, i);
        if (part.empty()) {
            continue;
        }
        if (!rbp_mkdir_one(part)) {
            const int code = errno;
            err = "failed to create log directory: " + part + ": " + RbpErrnoErrorDetail(code);
            return false;
        }
    }
    return true;
}

inline bool rbp_init_log_file(const std::string& file, std::string& err)
{
    if (file.empty()) {
        return true;
    }
    if (!rbp_mkdirs_for_file(file, err)) {
        return false;
    }
    std::FILE* fp = std::fopen(file.c_str(), "a");
    if (fp == nullptr) {
        const int code = errno;
        err = "failed to open log file: " + file + ": " + RbpErrnoErrorDetail(code);
        return false;
    }
    std::lock_guard<std::mutex> guard(g_rbp_log_lock);
    g_rbp_log_file = fp;
    return true;
}

inline int RbpLastSocketError()
{
#if defined(_WIN32)
    return WSAGetLastError();
#else
    return errno;
#endif
}

inline std::string RbpSocketErrorDetail(int code)
{
#if defined(_WIN32)
    std::string detail = "socket_error=" + std::to_string(code);
    if (code == WSAEADDRINUSE) {
        return "port conflict: port is already in use (socket_error=" + std::to_string(code) + ")";
    }
    return detail;
#else
    if (code == EADDRINUSE) {
        return "port conflict: port is already in use (errno=" + std::to_string(code) + ")";
    }
    return RbpErrnoErrorDetail(code);
#endif
}

inline void rbp_run_log(const std::string& msg)
{
    using clock = std::chrono::system_clock;
    const auto now = clock::now();
    const std::time_t t = clock::to_time_t(now);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    std::tm tm_buf{};
#if defined(_WIN32)
    if (localtime_s(&tm_buf, &t) != 0) {
        return;
    }
#else
    if (localtime_r(&t, &tm_buf) == nullptr) {
        return;
    }
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm_buf);
    std::lock_guard<std::mutex> guard(g_rbp_log_lock);
    std::fprintf(g_rbp_log_file, "%s.%03d [RBP] %s\n", buf, static_cast<int>(ms.count()), msg.c_str());
    std::fflush(g_rbp_log_file);
}

inline bool log_point_is_zero(const log_point_t& lp)
{
    return lp.asn == 0 && lp.block_id == 0 && lp.rst_id == 0 && lp.lfn == 0 && lp.lsn == 0;
}

inline uint64_t log_point_lfn(const log_point_t& lp)
{
    return lp.lfn;
}

inline void parse_log_point_fields(const log_point_t& lp, uint32_t& asn, uint32_t& blk, uint32_t& rst,
                                   uint64_t& lfn, uint64_t& lsn)
{
    asn = lp.asn;
    blk = lp.block_id;
    rst = static_cast<uint32_t>(lp.rst_id);
    lfn = lp.lfn;
    lsn = lp.lsn;
}

inline int log_point_lfn_cmp(const log_point_t& a, const log_point_t& b)
{
    const uint64_t al = log_point_lfn(a);
    const uint64_t bl = log_point_lfn(b);
    if (al > bl) {
        return 1;
    }
    if (al < bl) {
        return -1;
    }
    return 0;
}

inline int log_point_cmp(const log_point_t& left, const log_point_t& right, bool lsn_only)
{
    if (lsn_only) {
        if (left.lsn > right.lsn) {
            return 1;
        }
        if (left.lsn < right.lsn) {
            return -1;
        }
        return 0;
    }
    if (left.rst_id > right.rst_id) {
        return 1;
    }
    if (left.rst_id < right.rst_id) {
        return -1;
    }
    if (left.asn > right.asn) {
        return 1;
    }
    if (left.asn < right.asn) {
        return -1;
    }
    if (left.block_id > right.block_id) {
        return 1;
    }
    if (left.block_id < right.block_id) {
        return -1;
    }
    /*
     * Parallel points are all asn 0 / block 0, with curr_lsn stored in lfn.
     * Serial points keep the file-position order above.
     */
    if (left.asn == 0 && right.asn == 0 && left.block_id == 0) {
        return log_point_lfn_cmp(left, right);
    }
    return 0;
}

inline log_point_t log_point_min(const log_point_t& a, const log_point_t& b, bool lsn_only)
{
    return log_point_cmp(a, b, lsn_only) <= 0 ? a : b;
}

inline log_point_t log_point_max(const log_point_t& a, const log_point_t& b, bool lsn_only)
{
    return log_point_cmp(a, b, lsn_only) >= 0 ? a : b;
}

inline log_point_t zero_log_point()
{
    return log_point_t{};
}

inline std::string format_log_point_short(const log_point_t& lp)
{
    std::ostringstream os;
    os << "rst=" << lp.rst_id << " asn=" << lp.asn << " blk=" << lp.block_id
       << " lfn=" << lp.lfn << " lsn=" << lp.lsn;
    return os.str();
}

inline std::string format_page_id(uint16_t file, uint32_t page, uint16_t aligned = 0)
{
    if (aligned) {
        return "file=" + std::to_string(file) + " page=" + std::to_string(page) +
               " align=" + std::to_string(aligned);
    }
    return "file=" + std::to_string(file) + " page=" + std::to_string(page);
}

inline uint32_t page_queue_id(uint32_t page_no)
{
    return page_no % OG_RBP_SESSION_COUNT;
}

inline void page_diag_from_block(const char* blk, uint64_t& lsn, uint32_t& pcn, uint16_t& cks)
{
    lsn = 0;
    pcn = 0;
    cks = 0;
    if (!blk) {
        return;
    }
    std::memcpy(&lsn, blk + RBP_PAGE_LSN_OFFSET, RBP_PAGE_LSN_SIZE);
    std::memcpy(&pcn, blk + RBP_PAGE_PCN_OFFSET, RBP_PAGE_PCN_SIZE);
    std::memcpy(&cks, blk + RBP_PAGE_SIZE - RBP_PAGE_CHECKSUM_TAIL_OFFSET, RBP_PAGE_CHECKSUM_SIZE);
}

struct SmbDecision {
    bool replace;
    const char* reason;
};

inline SmbDecision smb_should_replace(uint32_t stored_inst, uint64_t stored_seq,
                                      uint32_t incoming_inst, uint64_t incoming_seq)
{
    if (incoming_seq > stored_seq) {
        return {true, "newer_seq"};
    }
    if (incoming_seq < stored_seq) {
        return {false, "stale_seq"};
    }
    if (incoming_inst == stored_inst) {
        return {true, "idem_same_writer"};
    }
    return {false, "same_seq_diff_writer"};
}

inline void check_little_endian()
{
    const uint16_t one = 1;
    if (*reinterpret_cast<const uint8_t*>(&one) != 1) {
        rbp_run_log("FATAL: little-endian required");
        std::exit(1);
    }
}

inline int64_t us_since(const std::chrono::steady_clock::time_point& start)
{
    return std::chrono::duration_cast<std::chrono::microseconds>(
               std::chrono::steady_clock::now() - start)
        .count();
}

}  // namespace rbp

#endif  // RBP_LOG_H

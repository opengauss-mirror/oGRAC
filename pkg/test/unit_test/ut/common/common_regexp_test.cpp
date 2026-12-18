/*
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

#include <string>
#include "gtest/gtest.h"

extern "C" {
#include "cm_regexp.h"
}

TEST(CMRegexpTest, GbkTrailByteIsNotAnEscape)
{
    char source[] = "A";
    // GBK 81 5C followed by a digit, then the same character followed by a backreference.
    char replacement[] = "\x81\x5c" "1\x81\x5c" "\\1";
    const char expected[] = "\x81\x5c" "1\x81\x5c" "A";
    char buffer[OG_MAX_COLUMN_SIZE];
    text_t result = {buffer, 0};
    text_t replace = {replacement, sizeof(replacement) - 1};
    void *code = nullptr;
    ASSERT_EQ(OG_SUCCESS, cm_regexp_compile(&code, "(A)", nullptr, CHARSET_GBK));
    regexp_substr_assist_t assist = {code, {source, 1}, 0, 0, 0, CHARSET_GBK};
    status_t status = cm_regexp_replace(&result, &assist, &replace);
    cm_regexp_free(code);
    ASSERT_EQ(OG_SUCCESS, status);
    EXPECT_EQ(std::string(expected, sizeof(expected) - 1), std::string(result.str, result.len));
}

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
#include "cm_regexp.h"

#define PCRE_STATIC
#define PCRE2_CODE_UNIT_WIDTH 8
#define MAX_PCRE2_ERRMSG_LEN 256
#include "pcre2.h"

regexp_arg_type_t g_instr_arg_types[] = {
    REGEXP_ARG_SOURCE,
    REGEXP_ARG_PATTERN,
    REGEXP_ARG_POSITION,
    REGEXP_ARG_OCCUR,
    REGEXP_ARG_RETURN_OPT,
    REGEXP_ARG_MATCH_PARAM,
    REGEXP_ARG_SUBEXPR,
    REGEXP_ARG_DUMB,
};

regexp_arg_type_t g_substr_arg_types[] = {
    REGEXP_ARG_SOURCE,
    REGEXP_ARG_PATTERN,
    REGEXP_ARG_POSITION,
    REGEXP_ARG_OCCUR,
    REGEXP_ARG_MATCH_PARAM,
    REGEXP_ARG_SUBEXPR,
    REGEXP_ARG_DUMB,
};

regexp_arg_type_t g_count_arg_types[] = {
    REGEXP_ARG_SOURCE,
    REGEXP_ARG_PATTERN,
    REGEXP_ARG_POSITION,
    REGEXP_ARG_MATCH_PARAM,
    REGEXP_ARG_DUMB,
};

regexp_arg_type_t g_replace_arg_types[] = {
    REGEXP_ARG_SOURCE,
    REGEXP_ARG_PATTERN,
    REGEXP_ARG_REPLACE,
    REGEXP_ARG_POSITION,
    REGEXP_ARG_OCCUR,
    REGEXP_ARG_MATCH_PARAM,
    REGEXP_ARG_DUMB,
};

void cm_regexp_args_init(regexp_args_t *args)
{
    // default offset and occur begin with 1, default subexpr begin with 0
    args->offset = args->occur = 1;
    args->subexpr = 0;
    args->match_param = NULL;
    args->retopt = OG_FALSE;
    args->var_replace_str.is_null = OG_TRUE;
    args->var_pos.is_null = OG_TRUE;
    args->var_occur.is_null = OG_TRUE;
    args->var_subexpr.is_null = OG_TRUE;
    args->var_retopt.is_null = OG_TRUE;
}

static inline status_t cm_extract_options(int *options, text_t *match_param)
{
    uint32 loop;
    *options = 0;
    if (match_param == NULL) {
        return OG_SUCCESS;
    }
    for (loop = 0; loop < match_param->len; ++loop) {
        switch (match_param->str[loop]) {
            case 'c':
                *options &= ~PCRE2_CASELESS;
                break;
            case 'i':
                *options |= PCRE2_CASELESS;
                break;
            case 'n':
                *options |= PCRE2_DOTALL;
                break;
            case 'm':
                *options |= PCRE2_MULTILINE;
                break;
            case 'x':
                *options |= PCRE2_EXTENDED;
                break;
            default:
                OG_THROW_ERROR_EX(ERR_INVALID_FUNC_PARAMS, "Invalid match parameter '%c'", match_param->str[loop]);
                return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

status_t cm_regexp_compile(void **code, const char *regexp, text_t *match_param, charset_type_t charset)
{
    int options;
    int errcode;
    PCRE2_SIZE errloc;
    PCRE2_UCHAR errmsg[MAX_PCRE2_ERRMSG_LEN];

    OG_RETURN_IFERR(cm_extract_options(&options, match_param));
    
    if (charset == CHARSET_UTF8) {
        options |= PCRE2_UTF;
    } else {
        // not set PCRE_UTF8, for GBK support;
        options |= PCRE2_NO_UTF_CHECK;
    }
    
    *code = (void *)pcre2_compile((PCRE2_SPTR)regexp, PCRE2_ZERO_TERMINATED, options, &errcode, &errloc, NULL);
    if (*code == NULL) {
        (void)pcre2_get_error_message(errcode, errmsg, sizeof(errmsg));
        OG_THROW_ERROR(ERR_REGEXP_COMPILE, errloc, errmsg);
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t cm_regexp_match(bool32 *matched, const void *code, const text_t *subject)
{
    text_t substr;
    regexp_substr_assist_t assist = {
        .code = code, .subject = *subject, .offset = 0, .occur = 1, .subexpr = 0, .charset = CHARSET_UTF8
    };

    if (OG_SUCCESS != cm_regexp_substr(&substr, &assist)) {
        return OG_ERROR;
    }

    *matched = substr.str != NULL;
    return OG_SUCCESS;
}

status_t cm_regexp_instr(int32 *pos, regexp_substr_assist_t *assist, bool32 end)
{
    text_t substr;

    if (OG_SUCCESS != cm_regexp_substr(&substr, assist)) {
        return OG_ERROR;
    }
    if (substr.str == NULL) {
        *pos = 0;
        return OG_SUCCESS;
    }
    *pos = (int32)(substr.str - assist->subject.str) + 1;
    if (end) {
        *pos += (int32)substr.len;
    }
    return OG_SUCCESS;
}

#define OG_SIZE_PER_SUBEXPR           3
#define OG_SIZE_OF_OFFSET_PER_SUBEXPR (OG_SIZE_PER_SUBEXPR - 1)
#define OG_MAX_SUBEXPR_COUNT          9
static inline status_t cm_regexp_skip_occurs(const void *code, const text_t *subject,
                                             int32 *offset, int32 occur_input)
{
    // only fetch the entire substring
    int ret;
    int32 occur = occur_input;
    PCRE2_SIZE *ovector = NULL;
    pcre2_match_data *md = NULL;

    if (occur <= 1) {
        return OG_SUCCESS;
    }

    md = pcre2_match_data_create_from_pattern((const pcre2_code *)code, NULL);
    if (md == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, 0, "alloc pcre2 match data");
        return OG_ERROR;
    }

    while (occur > 1) {
        ret = pcre2_match((const pcre2_code *)code, (PCRE2_SPTR)subject->str, (PCRE2_SIZE)subject->len,
            (PCRE2_SIZE)*offset, 0, md, NULL);
        if (ret < 0) {
            *offset = -1;
            return OG_SUCCESS;
        }

        ovector = pcre2_get_ovector_pointer(md);

        --occur;
        if (*offset != ovector[1]) {
            *offset = ovector[1];
            continue;
        }
        ++(*offset);
        if (subject->str[*offset - 1] == '\r' && (uint32)*offset < subject->len &&
            subject->str[*offset] == '\n') {
            ++(*offset);
            continue;
        }

        // skip a complete utf8 character
        while ((uint32)*offset < subject->len) {
            if ((subject->str[*offset] & 0xc0) != 0x80) {
                break;
            }
            ++(*offset);
        }
    }
    return OG_SUCCESS;
}

/*
subexpr: 0   return entire string that matched
         1~9 return substring according to the sub patterns in the matched string
         >9  return NULL
offset begin with 0
occur  begin with 1
*/
status_t cm_regexp_substr(text_t *substr, regexp_substr_assist_t *assist)
{
    int ret;
    int capture_count;
    int32 byte_offset = 0;
    PCRE2_SIZE *ovector = NULL;
    pcre2_match_data *md = NULL;

    substr->str = NULL;
    substr->len = 0;

    if (assist->subexpr > OG_MAX_SUBEXPR_COUNT) {
        return OG_SUCCESS;
    }

    // find out how many sub patterns there are
    capture_count = 0;
    (void)pcre2_pattern_info((const pcre2_code *)assist->code, PCRE2_INFO_CAPTURECOUNT, &capture_count);

    // input sub pattern number exceed the count appeared in compiled pattern
    if (assist->subexpr > capture_count) {
        return OG_SUCCESS;
    }

    if (CM_CHARSET_FUNC(assist->charset).get_start_byte_pos(&assist->subject, (uint32)assist->offset,
        (uint32*)&byte_offset) !=
        OG_SUCCESS) {
        cm_reset_error();
        return OG_SUCCESS;
    }

    OG_RETURN_IFERR(cm_regexp_skip_occurs(assist->code, &assist->subject, &byte_offset, assist->occur));
    if (byte_offset == -1) {
        return OG_SUCCESS;
    }

    md = pcre2_match_data_create_from_pattern((const pcre2_code *)assist->code, NULL);
    if (md == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, 0, "alloc pcre2 match data");
        return OG_ERROR;
    }

    ret = pcre2_match((const pcre2_code *)assist->code, (PCRE2_SPTR)assist->subject.str, (int)assist->subject.len,
        (PCRE2_SIZE)byte_offset, 0, md, NULL);
    if (ret <= 0) {
        pcre2_match_data_free(md);
        return OG_SUCCESS;
    }

    ovector = pcre2_get_ovector_pointer(md);
    if (ovector[assist->subexpr * OG_SIZE_OF_OFFSET_PER_SUBEXPR] == (PCRE2_SIZE)-1) {
        pcre2_match_data_free(md);
        return OG_SUCCESS;
    }

    substr->str = assist->subject.str + ovector[assist->subexpr * OG_SIZE_OF_OFFSET_PER_SUBEXPR];
    substr->len = (uint32)(ovector[assist->subexpr * OG_SIZE_OF_OFFSET_PER_SUBEXPR + 1] -
                           ovector[assist->subexpr * OG_SIZE_OF_OFFSET_PER_SUBEXPR]);
    pcre2_match_data_free(md);
    return OG_SUCCESS;
}

static status_t cm_regexp_append(text_t *result, const char *str, uint32 len)
{
    if (len > OG_MAX_COLUMN_SIZE - result->len) {
        OG_THROW_ERROR(ERR_VALUE_ERROR, "result string length is too long, beyond the max");
        return OG_ERROR;
    }
    return cm_concat_n_string(result, OG_MAX_COLUMN_SIZE, str, len);
}

static status_t cm_regexp_expand(text_t *result, const text_t *replace, const regexp_substr_assist_t *assist,
    pcre2_match_data *md)
{
    const text_t *src = &assist->subject;
    PCRE2_SIZE *offsets = pcre2_get_ovector_pointer(md);
    uint32 count = pcre2_get_ovector_count(md);
    uint32 start = 0;
    uint32 bytes;

    if (replace == NULL || replace->len == 0) {
        return OG_SUCCESS;
    }
    for (uint32 i = 0; i + 1 < replace->len; i += bytes) {
        /* A GBK trail byte can be 0x5c. Only recognize escapes at character boundaries. */
        if (!CM_IS_ASCII((int8)replace->str[i])) {
            OG_RETURN_IFERR(CM_CHARSET_FUNC(assist->charset).str_bytes(replace->str + i, replace->len - i, &bytes));
            continue;
        }
        bytes = 1;
        if (replace->str[i] != '\\') {
            continue;
        }
        char next = replace->str[i + 1];
        /* Without capturing parentheses, numeric escapes remain literal. */
        if (next != '\\' && (count == 1 || next < '1' || next > '9')) {
            continue;
        }
        OG_RETURN_IFERR(cm_regexp_append(result, replace->str + start, i - start));
        if (next == '\\') {
            OG_RETURN_IFERR(cm_regexp_append(result, replace->str + i, 1));
        } else {
            uint32 group = (uint32)(next - '0');
            if (group < count && offsets[2 * group] != PCRE2_UNSET) {
                PCRE2_SIZE begin = offsets[2 * group];
                OG_RETURN_IFERR(cm_regexp_append(result, src->str + begin, (uint32)(offsets[2 * group + 1] - begin)));
            }
        }
        bytes = 2;
        start = i + bytes;
    }
    return cm_regexp_append(result, replace->str + start, replace->len - start);
}

static status_t cm_regexp_replace_core(text_t *result, const regexp_substr_assist_t *assist, const text_t *replace,
    pcre2_match_data *md)
{
    const text_t *src = &assist->subject;
    uint32 offset;
    uint32 copied = 0;
    uint32 occurrence = 0;

    if (CM_CHARSET_FUNC(assist->charset).get_start_byte_pos(src, (uint32)assist->offset, &offset) != OG_SUCCESS) {
        cm_reset_error();
        return cm_regexp_append(result, src->str, src->len);
    }
    /* Keep the original subject for anchors, lookbehind and all capture offsets. */
    while (offset <= src->len) {
        int ret = pcre2_match((const pcre2_code *)assist->code, (PCRE2_SPTR)src->str, src->len, offset, 0, md, NULL);
        if (ret == PCRE2_ERROR_NOMATCH) {
            break;
        }
        if (ret <= 0) {
            OG_THROW_ERROR_EX(ERR_REGEXP_EXEC, "Regular expression matching failed: %d", ret);
            return OG_ERROR;
        }
        PCRE2_SIZE *match = pcre2_get_ovector_pointer(md);
        if (match[0] < copied || match[0] > match[1] || match[1] > src->len) {
            OG_THROW_ERROR_EX(ERR_REGEXP_EXEC, "Invalid regular expression match range");
            return OG_ERROR;
        }
        occurrence++;
        if (assist->occur == 0 || occurrence == (uint32)assist->occur) {
            OG_RETURN_IFERR(cm_regexp_append(result, src->str + copied, (uint32)match[0] - copied));
            OG_RETURN_IFERR(cm_regexp_expand(result, replace, assist, md));
            copied = (uint32)match[1];
            OG_BREAK_IF_TRUE(assist->occur > 0);
        }
        offset = (uint32)match[1];
        if (match[0] == match[1]) {
            /* Advance the search by one character without discarding it from the result. */
            uint32 bytes;
            OG_BREAK_IF_TRUE(offset == src->len);
            OG_RETURN_IFERR(CM_CHARSET_FUNC(assist->charset).str_bytes(src->str + offset, src->len - offset, &bytes));
            offset += bytes;
        }
    }
    return cm_regexp_append(result, src->str + copied, src->len - copied);
}

status_t cm_regexp_replace(text_t *result, const regexp_substr_assist_t *assist, const text_t *replace)
{
    pcre2_match_data *md = pcre2_match_data_create_from_pattern((const pcre2_code *)assist->code, NULL);
    if (md == NULL) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, 0, "alloc pcre2 match data");
        return OG_ERROR;
    }
    status_t ret = cm_regexp_replace_core(result, assist, replace, md);
    pcre2_match_data_free(md);
    return ret;
}

void cm_regexp_free(void *code)
{
    pcre2_code_free((pcre2_code *)code);
}

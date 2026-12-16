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
#include "gramparse.h"
#include "cm_buddy.h"
#include "cm_hash.h"
#include "ogsql_context.h"
#include "srv_instance.h"
#include "ogsql_parser.h"
#include "ogsql_transform.h"
#include "ogsql_plan.h"
#include "pl_common.h"
#include "pl_executor.h"
#include "pl_context.h"
#include "ogsql_dependency.h"
#include "plan_rbo.h"
#include "ogsql_serial.h"
#include "pl_compiler.h"
#include "ogsql_privilege.h"
#include "ogsql_json_table.h"
#include "pl_anonymous.h"
#include "pl_memory.h"
#include "base_compiler.h"
#include "ogsql_select_parser.h"
#include "ogsql_insert_parser.h"
#include "ogsql_update_parser.h"
#include "ogsql_delete_parser.h"
#include "ogsql_replace_parser.h"
#include "ogsql_merge_parser.h"
#include "ogsql_cache.h"
#include "ddl_parser.h"
#include "expl_executor.h"
#include "dml_parser.h"

#ifdef __cplusplus
extern "C" {
#endif

static __thread bison_source_scope_t *g_bison_source_scope = NULL;
static __thread core_yyscan_t g_bison_alloc_scanner = NULL;
static __thread sql_stmt_t *g_bison_stored_error_owner = NULL;

core_yyscan_t bison_parser_set_alloc_scanner(core_yyscan_t scanner)
{
    core_yyscan_t previous = g_bison_alloc_scanner;
    g_bison_alloc_scanner = scanner;
    return previous;
}

#define BISON_BUDDY_MEM_MAGIC_NUMBER 0xb1505ac0

typedef struct st_bison_buddy_mem_header {
    void *raw;
    flex_mem_header flex;
} bison_buddy_mem_header_t;

static void *bison_parser_alloc_large(size_t bytes)
{
    const size_t header_size = OFFSET_OF(bison_buddy_mem_header_t, flex) + FLEX_MEM_HEADER_SIZE;
    const size_t overhead = header_size + 15;
    void *raw = NULL;
    if (bytes > OG_MAX_UINT32 - overhead) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)bytes, "Bison parser stack");
        return NULL;
    }
    if (buddy_alloc_mem(&g_instance->sga.buddy_pool, (uint32)(bytes + overhead), &raw) != OG_SUCCESS) {
        return NULL;
    }

    /* The Buddy payload does not guarantee the alignment of the Bison stack. */
    void *ptr = (void *)CM_ALIGN16((uintptr_t)raw + header_size);
    bison_buddy_mem_header_t *header = (bison_buddy_mem_header_t *)((char *)ptr - header_size);
    header->raw = raw;
    header->flex.magic_number = BISON_BUDDY_MEM_MAGIC_NUMBER;
    header->flex.bytes = bytes;
    return ptr;
}

void *bison_parser_alloc(size_t bytes)
{
    CM_ASSERT(g_bison_alloc_scanner != NULL);
    sql_context_t *context = og_yyget_extra(g_bison_alloc_scanner)->core_yy_extra.stmt->context;
    size_t page_size = context->ctrl.memory->pool->page_size;
    if (bytes > page_size || CM_ALIGN8(bytes + FLEX_MEM_HEADER_SIZE) > page_size) {
        return bison_parser_alloc_large(bytes);
    }

    void *ptr = core_yyalloc(bytes, g_bison_alloc_scanner);
    if (ptr == NULL && cm_get_error_code() == 0) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)bytes, "Bison parser stack");
    }
    return ptr;
}

void bison_parser_free(void *ptr)
{
    if (ptr == NULL) {
        return;
    }
    flex_mem_header *header = FLEX_MEM_GET_HEADER(ptr);
    if (header->magic_number == BISON_BUDDY_MEM_MAGIC_NUMBER) {
        bison_buddy_mem_header_t *buddy_header =
            (bison_buddy_mem_header_t *)((char *)header - OFFSET_OF(bison_buddy_mem_header_t, flex));
        gfree(buddy_header->raw);
    } else {
        core_yyfree(ptr, g_bison_alloc_scanner);
    }
}

void bison_source_map_init(bison_source_map_t *map, sql_stmt_t *stmt, const text_t *source,
    source_location_t fallback)
{
    text_t original = *source;
    *map = (bison_source_map_t){ 0 };
    map->source = original;
    map->origin.line = fallback.line == 0 ? 1 : fallback.line;
    map->origin.column = fallback.column == 0 ? 1 : fallback.column;
    map->body_len = original.len;
    map->cached_line = map->origin.line;
    map->cached_column = map->origin.column;
    cm_galist_init(&map->edits, stmt, sql_stack_alloc);

    for (bison_source_scope_t *scope = g_bison_source_scope; scope != NULL; scope = scope->previous) {
        uintptr_t start = (uintptr_t)scope->text.str;
        uintptr_t source_start = (uintptr_t)original.str;
        if (scope->stmt != stmt || scope->map == map || original.str == NULL || source_start < start ||
            source_start - start > scope->text.len || original.len > scope->text.len - (source_start - start)) {
            continue;
        }
        map->parent = scope->map;
        map->parent_offset = (uint32)(source_start - start);
        return;
    }
    map->multi_line = original.str != NULL && (memchr(original.str, '\n', original.len) != NULL ||
        memchr(original.str, '\r', original.len) != NULL);
}

void bison_source_scope_enter(bison_source_scope_t *scope, sql_stmt_t *stmt, const text_t *generated,
    bison_source_map_t *map)
{
    scope->previous = g_bison_source_scope;
    scope->stmt = stmt;
    scope->text = *generated;
    scope->map = map;
    g_bison_source_scope = scope;
}

void bison_source_scope_leave(bison_source_scope_t *scope)
{
    CM_ASSERT(g_bison_source_scope == scope);
    g_bison_source_scope = scope->previous;
}

static uint32 bison_source_original_offset(bison_source_map_t *map, uint32 generated_offset)
{
    uint32 offset = generated_offset <= map->prefix_len ? 0 : generated_offset - map->prefix_len;
    offset = MIN(offset, map->body_len);
    if (offset < map->last_generated_offset) {
        while (map->edit_index > 0) {
            bison_source_edit_t *edit = (bison_source_edit_t *)cm_galist_get(&map->edits, map->edit_index - 1);
            if (edit->generated_end <= offset) {
                break;
            }
            map->edit_index--;
        }
        map->edit_generated_offset = 0;
        map->edit_source_offset = 0;
        if (map->edit_index > 0) {
            bison_source_edit_t *edit = (bison_source_edit_t *)cm_galist_get(&map->edits, map->edit_index - 1);
            map->edit_generated_offset = edit->generated_end;
            map->edit_source_offset = edit->source_end;
        }
    }
    map->last_generated_offset = offset;

    for (; map->edit_index < map->edits.count; map->edit_index++) {
        bison_source_edit_t *edit = (bison_source_edit_t *)cm_galist_get(&map->edits, map->edit_index);
        if (edit == NULL || edit->generated_start < map->edit_generated_offset ||
            edit->generated_end < edit->generated_start || edit->generated_end > map->body_len ||
            edit->source_start < map->edit_source_offset || edit->source_end < edit->source_start ||
            edit->source_end > map->source.len || offset < edit->generated_start) {
            break;
        }
        if (offset < edit->generated_end) {
            return edit->source_start;
        }
        map->edit_generated_offset = edit->generated_end;
        map->edit_source_offset = edit->source_end;
    }
    uint64 source_offset = (uint64)map->edit_source_offset + offset - map->edit_generated_offset;
    return (uint32)MIN(source_offset, map->source.len);
}

/* Count CRLF at LF, and a standalone CR at CR. This also preserves offsets inside CRLF. */
static inline bool32 bison_source_is_newline(const text_t *source, uint32 offset)
{
    return source->str[offset] == '\n' || (source->str[offset] == '\r' &&
        (offset + 1 == source->len || source->str[offset + 1] != '\n'));
}

static void bison_source_rewind(bison_source_map_t *map, uint32 offset)
{
    bool32 crossed_line = OG_FALSE;
    for (uint32 pos = map->cached_offset; pos > offset; pos--) {
        if (bison_source_is_newline(&map->source, pos - 1)) {
            map->cached_line--;
            crossed_line = OG_TRUE;
        }
    }
    if (!crossed_line) {
        map->cached_column -= map->cached_offset - offset;
    } else {
        uint32 line_start = offset;
        while (line_start > 0 && !bison_source_is_newline(&map->source, line_start - 1)) {
            line_start--;
        }
        map->cached_column = (uint64)(offset - line_start) + (line_start == 0 ? map->origin.column : 1);
    }
    map->cached_offset = offset;
}

source_location_t bison_source_map_location(bison_source_map_t *map, uint32 generated_offset)
{
    uint32 offset = bison_source_original_offset(map, generated_offset);
    if (map->parent != NULL) {
        return bison_source_map_location(map->parent, map->parent_offset + offset);
    }

    if (!map->multi_line) {
        map->cached_line = map->origin.line;
        map->cached_column = (uint64)map->origin.column + offset;
    } else {
        if (offset < map->cached_offset) {
            bison_source_rewind(map, offset);
        }
        for (; map->cached_offset < offset; map->cached_offset++) {
            if (bison_source_is_newline(&map->source, map->cached_offset)) {
                map->cached_line++;
                map->cached_column = 1;
            } else {
                map->cached_column++;
            }
        }
    }
    source_location_t loc;
    loc.line = (uint16)MIN(map->cached_line, OG_MAX_UINT16);
    loc.column = (uint16)MIN(map->cached_column, OG_MAX_UINT16);
    return loc;
}

status_t sql_create_list(sql_stmt_t *stmt, galist_t **list)
{
    if (sql_alloc_mem(stmt->context, sizeof(galist_t), (void **)list) != OG_SUCCESS) {
        return OG_ERROR;
    }

    cm_galist_init((*list), stmt->context, sql_alloc_mem);
    return OG_SUCCESS;
}

status_t sql_create_temp_list(sql_stmt_t *stmt, galist_t **list)
{
    if (sql_stack_alloc(stmt, sizeof(galist_t), (void **)list) != OG_SUCCESS) {
        return OG_ERROR;
    }

    cm_galist_init((*list), stmt, sql_stack_alloc);
    return OG_SUCCESS;
}

static inline void get_next_token_without_yy(int *lookahead_len, struct base_yy_lookahead *lookaheads,
    int *next_token, int *next_yyleng, YYSTYPE *lvalp, YYLTYPE *llocp, yyscan_t yyscanner, char *scanbuf,
    core_yylex_func yylex_func_hook)
{
    if (*lookahead_len) {
        struct base_yy_lookahead lookahead = lookaheads[(*lookahead_len) - 1];
        *next_token = lookahead.token;
        *next_yyleng = lookahead.yyleng;
        lvalp->core_yystype = lookahead.yylval;
        *llocp = lookahead.yylloc;
        scanbuf[lookahead.prev_hold_char_loc] = lookahead.prev_hold_char;
        scanbuf[lookahead.yylloc.offset + lookahead.yyleng] = '\0';
        (*lookahead_len)--;
    } else {
        core_yylex_func yylex_func = yylex_func_hook == NULL ? core_yylex : yylex_func_hook;
        *next_token = yylex_func(&(lvalp->core_yystype), llocp, yyscanner);
        *next_yyleng = ct_yyget_leng(yyscanner);
    }
}

static inline void get_next_token(int *lookahead_len, struct base_yy_lookahead *lookaheads, int *next_token,
    int *next_yyleng, YYSTYPE *lvalp, YYLTYPE *llocp, yyscan_t yyscanner, char *scanbuf, core_YYSTYPE *cur_yylval,
    YYLTYPE *cur_yylloc, core_yylex_func yylex_func)
{
    *cur_yylval = lvalp->core_yystype;
    *cur_yylloc = *llocp;
    get_next_token_without_yy(lookahead_len, lookaheads, next_token, next_yyleng, lvalp, llocp, yyscanner,
                              scanbuf, yylex_func);
}

static int classify_window_keyword(base_yy_extra_type *yyextra, YYSTYPE *lvalp, YYLTYPE *llocp,
    core_yyscan_t yyscanner, core_yylex_func yylex_func, int cur_token, int cur_yyleng)
{
    struct base_yy_lookahead pending[2];
    core_YYSTYPE cur_yylval = lvalp->core_yystype;
    YYLTYPE cur_yylloc = *llocp;
    char *scanbuf = yyextra->core_yy_extra.scanbuf;
    int prev_end = cur_yylloc.offset + cur_yyleng;
    int count = 0;

    do {
        struct base_yy_lookahead *next = &pending[count];
        get_next_token_without_yy(&yyextra->lookahead_len, yyextra->lookaheads, &next->token,
            &next->yyleng, lvalp, llocp, yyscanner, scanbuf, yylex_func);
        if (next->token == LEX_ERROR_TOKEN || cm_get_error_code() != 0) {
            return LEX_ERROR_TOKEN;
        }
        next->yylval = lvalp->core_yystype;
        next->yylloc = *llocp;
        next->prev_hold_char_loc = prev_end;
        next->prev_hold_char = scanbuf[prev_end];
        prev_end = next->yylloc.offset + next->yyleng;
        count++;
    } while (cur_token == WITHIN && count == 1 && pending[0].token == GROUP_P);

    bool32 is_clause = (cur_token == OVER && pending[0].token == '(') ||
        (cur_token == WITHIN && count == 2 && pending[1].token == '(');

    /* Push back in reverse order, retaining any tokens that were already queued. */
    for (int i = count - 1; i >= 0; i--) {
        yyextra->lookaheads[yyextra->lookahead_len++] = pending[i];
    }
    lvalp->core_yystype = cur_yylval;
    *llocp = cur_yylloc;
    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
    return is_clause ? cur_token : (cur_token == OVER ? OVER_ALIAS : WITHIN_ALIAS);
}

static inline void set_lookahead_token(int *lookahead_len, struct base_yy_lookahead *lookaheads, int *next_token,
    YYSTYPE *lvalp, YYLTYPE *llocp, int *next_yyleng, YYLTYPE *cur_yylloc, char *scanbuf, int cur_yyleng)
{
    *lookahead_len = 1;
    struct base_yy_lookahead* lookahead = &lookaheads[0];
    lookahead->token = *next_token;
    lookahead->yylval = lvalp->core_yystype;
    lookahead->yylloc = *llocp;
    lookahead->yyleng = *next_yyleng;
    lookahead->prev_hold_char_loc = cur_yylloc->offset + cur_yyleng;
    lookahead->prev_hold_char = scanbuf[cur_yylloc->offset + cur_yyleng];
}

static void set_lookahead_two_token(int *lookahead_len, struct base_yy_lookahead *lookaheads, YYSTYPE *lvalp,
    YYLTYPE *llocp, int next_token_1, int next_token_2, core_YYSTYPE core_yystype_1, core_YYSTYPE core_yystype_2,
    int next_yyleng_1, int next_yyleng_2, YYLTYPE cur_yylloc_1, YYLTYPE cur_yylloc_2, char *scanbuf, int cur_yyleng_1)
{
    int i = 0;
    lookaheads[i].token = next_token_2;
    lookaheads[i].yylval = lvalp->core_yystype;
    lookaheads[i].yylloc = *llocp;
    lookaheads[i].yyleng = next_yyleng_2;
    lookaheads[i].prev_hold_char_loc = cur_yylloc_2.offset + next_yyleng_1;
    lookaheads[i].prev_hold_char = scanbuf[cur_yylloc_2.offset + next_yyleng_1];
    i++;
    lookaheads[i].token = next_token_1;
    lookaheads[i].yylval = core_yystype_2;
    lookaheads[i].yylloc = cur_yylloc_2;
    lookaheads[i].yyleng = next_yyleng_1;
    lookaheads[i].prev_hold_char_loc = cur_yylloc_1.offset + cur_yyleng_1;
    lookaheads[i].prev_hold_char = scanbuf[cur_yylloc_1.offset + cur_yyleng_1];
    i++;
    *lookahead_len = i;
    lvalp->core_yystype = core_yystype_1;
    *llocp = cur_yylloc_1;
    scanbuf[cur_yylloc_1.offset + cur_yyleng_1] = '\0';
}

static void set_lookahead_three_token(int *lookahead_len, struct base_yy_lookahead *lookaheads, YYSTYPE *lvalp,
    YYLTYPE *llocp, int next_token_1, int next_token_2, int next_token_3, YYLTYPE cur_yylloc_1, YYLTYPE cur_yylloc_2,
    YYLTYPE cur_yylloc_3, core_YYSTYPE core_yystype_1, core_YYSTYPE core_yystype_2, core_YYSTYPE core_yystype_3)
{
    int i = 0;
    lookaheads[i].token = next_token_3;
    lookaheads[i].yylval = lvalp->core_yystype;
    lookaheads[i].yylloc = *llocp;
    i++;
    lookaheads[i].token = next_token_1;
    lookaheads[i].yylval = core_yystype_2;
    lookaheads[i].yylloc = cur_yylloc_2;
    i++;
    lookaheads[i].token = next_token_2;
    lookaheads[i].yylval = core_yystype_3;
    lookaheads[i].yylloc = cur_yylloc_3;
    i++;
    *lookahead_len = i;
    lvalp->core_yystype = core_yystype_1;
    *llocp = cur_yylloc_1;
}

static inline bool32 is_alter_system_value_end(int token, base_yy_alter_system_value_mode_t mode,
    bool32 has_value)
{
    if (token == ';' || token == 0) {
        return OG_TRUE;
    }
    if (!has_value || mode == ALTER_SYSTEM_VALUE_CAPTURE_TO_END) {
        return OG_FALSE;
    }
    return token == SCOPE || (mode == ALTER_SYSTEM_VALUE_CAPTURE_ARCH && (token == GLOBAL || token == LOCAL));
}

static int capture_alter_system_value(base_yy_extra_type *yyextra, YYSTYPE *lvalp, YYLTYPE *llocp,
    core_yyscan_t yyscanner, core_yylex_func yylex_func, int cur_token, int cur_raw_token_end)
{
    base_yy_raw_parse_state_t *state = &yyextra->raw_parse;
    struct base_yy_lookahead *lookahead = &yyextra->lookaheads[0];
    bool32 is_string;
    char *decoded_string;
    int next_token;
    int next_yyleng;
    int next_raw_token_end;
    int value_start;
    int value_end;
    YYLTYPE value_loc;
    source_location_t extra_token_loc;
    uint32 token_count = 1;
    char *scanbuf = yyextra->core_yy_extra.scanbuf;
    bison_sys_param_value_t *value = NULL;

    if (cur_token == LEX_ERROR_TOKEN ||
        is_alter_system_value_end(cur_token, state->alter_system_value_mode, OG_FALSE)) {
        state->alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NONE;
        return cur_token;
    }

    value_start = llocp->offset;
    value_loc = *llocp;
    extra_token_loc = value_loc.loc;
    value_end = cur_raw_token_end;
    is_string = (cur_token == SCONST && lvalp->str != NULL);
    decoded_string = is_string ? lvalp->str : NULL;

    for (;;) {
        if (yyextra->lookahead_len != 0) {
            state->alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NONE;
            OG_SRC_THROW_ERROR_EX(llocp->loc, ERR_SQL_SYNTAX_ERROR,
                "invalid alter system parameter lookahead state");
            return LEX_ERROR_TOKEN;
        }
        next_token = yylex_func(&(lvalp->core_yystype), llocp, yyscanner);
        next_yyleng = ct_yyget_leng(yyscanner);
        next_raw_token_end = ct_yyget_raw_token_end(yyscanner);
        if (next_token == LEX_ERROR_TOKEN) {
            state->alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NONE;
            return next_token;
        }
        if (next_raw_token_end < llocp->offset) {
            state->alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NONE;
            OG_SRC_THROW_ERROR_EX(llocp->loc, ERR_SQL_SYNTAX_ERROR,
                "invalid alter system parameter token location");
            return LEX_ERROR_TOKEN;
        }
        if (is_alter_system_value_end(next_token, state->alter_system_value_mode, OG_TRUE)) {
            state->alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NONE;

            if (next_token != 0) {
                yyextra->lookahead_len = 1;
                lookahead->token = next_token;
                lookahead->yylval = lvalp->core_yystype;
                lookahead->yylloc = *llocp;
                lookahead->yyleng = next_yyleng;
                lookahead->prev_hold_char_loc = value_end;
                lookahead->prev_hold_char = scanbuf[value_end];
            }

            if (value_start < 0 || value_end <= value_start || state->sourcebuf == NULL ||
                (size_t)value_end > state->sourcebuflen) {
                OG_SRC_THROW_ERROR_EX(value_loc.loc, ERR_SQL_SYNTAX_ERROR,
                    "invalid alter system parameter value location");
                return LEX_ERROR_TOKEN;
            }
            if (sql_bison_make_sys_param_value(yyextra->core_yy_extra.stmt, state->sourcebuf,
                (uint32)value_start, (uint32)value_end, decoded_string, is_string, value_loc.loc,
                extra_token_loc, token_count, &value) != OG_SUCCESS) {
                return LEX_ERROR_TOKEN;
            }
            lvalp->sys_param_value = value;
            *llocp = value_loc;
            return ALTER_SYSTEM_VALUE;
        }
        if (token_count == 1) {
            extra_token_loc = llocp->loc;
        }
        token_count++;
        value_end = next_raw_token_end;
        is_string = OG_FALSE;
        decoded_string = NULL;
    }
}

static int base_yylex_filtered(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner,
    core_yylex_func yylex_func_hook)
{
    base_yy_extra_type* yyextra = og_yyget_extra(yyscanner);
    base_yy_raw_parse_state_t *state = &yyextra->raw_parse;
    char* scanbuf = yyextra->core_yy_extra.scanbuf;
    struct base_yy_lookahead* lookaheads = yyextra->lookaheads;
    int* lookahead_len = &yyextra->lookahead_len;
    int cur_token;
    int cur_yyleng = 0;
    int cur_raw_token_end = -1;
    bool32 cur_from_lookahead = OG_FALSE;
    int next_token;
    int next_yyleng = 0;
    core_YYSTYPE cur_yylval;
    YYLTYPE cur_yylloc = {{0, 0}, 0};
    int next_token_1 = 0;
    int next_yyleng_1 = 0;
    core_YYSTYPE core_yystype_1;
    YYLTYPE cur_yylloc_1 = {{0, 0}, 0};
    int cur_yyleng_1 = 0;
    int next_token_2 = 0;
    int next_yyleng_2 = 0;
    core_YYSTYPE core_yystype_2;
    YYLTYPE cur_yylloc_2 = {{0, 0}, 0};
    int next_token_3 = 0;
    core_YYSTYPE core_yystype_3;
    YYLTYPE cur_yylloc_3 = {{0, 0}, 0};

    core_yylex_func yylex_func = yylex_func_hook == NULL ? core_yylex : yylex_func_hook;

    if (state->pending_pl_source) {
        state->pending_pl_source = OG_FALSE;
        llocp->loc = yyextra->core_yy_extra.stmt->parser_text.loc;
        llocp->offset = 0;
        return BISON_PL_SOURCE;
    }
        
    if (state->pl_object_name_suffix == PL_NAME_SUFFIX_AFTER_FORCE) {
        /* FORCE closes TYPE's name/options without requiring another token.
         * Prepare CREATE before even a lexical failure in the body/header. */
        state->pl_object_name_mode = OG_FALSE;
        state->pl_object_name_part_complete = OG_FALSE;
        state->pl_object_name_suffix = PL_NAME_SUFFIX_NONE;
        llocp->offset += (int)(sizeof("FORCE") - 1);
        llocp->loc = bison_source_map_location(&yyextra->core_yy_extra.source_map, (uint32)llocp->offset);
        return BISON_PL_NAME_END;
    }

    /* Get next token --- we might already have it */
    if (yyextra->lookahead_len != 0) {
        cur_from_lookahead = OG_TRUE;
        const struct base_yy_lookahead lookahead = lookaheads[yyextra->lookahead_len - 1];
        cur_token = lookahead.token;
        cur_yyleng = lookahead.yyleng;
        lvalp->core_yystype = lookahead.yylval;
        *llocp = lookahead.yylloc;
        scanbuf[lookahead.prev_hold_char_loc] = lookahead.prev_hold_char;
        scanbuf[lookahead.yylloc.offset + lookahead.yyleng] = '\0';
        yyextra->lookahead_len--;
    } else {
        cur_token = yylex_func(&(lvalp->core_yystype), llocp, yyscanner);
        cur_yyleng = ct_yyget_leng(yyscanner);
        cur_raw_token_end = ct_yyget_raw_token_end(yyscanner);
    }
    if (state->alter_system_value_mode != ALTER_SYSTEM_VALUE_CAPTURE_NONE) {
        if (cur_token == LEX_ERROR_TOKEN) {
            state->alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NONE;
            return cur_token;
        }
        if (cur_from_lookahead || cur_raw_token_end < llocp->offset) {
            state->alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NONE;
            OG_SRC_THROW_ERROR_EX(llocp->loc, ERR_SQL_SYNTAX_ERROR,
                "invalid alter system parameter lookahead state");
            return LEX_ERROR_TOKEN;
        }
        return capture_alter_system_value(yyextra, lvalp, llocp, yyscanner, yylex_func, cur_token,
            cur_raw_token_end);
    }
    if (state->pl_object_name_mode) {
        if (cur_token == LEX_ERROR_TOKEN || yyextra->core_yy_extra.lex_failed) {
            bool32 name_complete = state->pl_object_name_part_complete;
            yyextra->core_yy_extra.lex_failed = OG_TRUE;
            state->pl_object_name_mode = OG_FALSE;
            state->pl_object_name_part_complete = OG_FALSE;
            state->pl_object_name_suffix = PL_NAME_SUFFIX_NONE;
            /* Keep the lexer failure sticky, but let an already complete name
             * prepare the INVALID-object path before the next request fails. */
            return name_complete ? BISON_PL_NAME_END : cur_token;
        }
        if (state->pl_object_name_part_complete) {
            if (cur_token == FOR && (state->pl_object_name_suffix == PL_NAME_SUFFIX_TRIGGER_FOR ||
                state->pl_object_name_suffix == PL_NAME_SUFFIX_TRIGGER_HEADER)) {
                /* FOR EACH ROW has a fixed end; an incomplete clause must fail
                 * before a trigger descriptor can be prepared. */
                state->pl_object_name_mode = OG_FALSE;
                state->pl_object_name_part_complete = OG_FALSE;
                state->pl_object_name_suffix = PL_NAME_SUFFIX_NONE;
                return cur_token;
            }
            if (cur_token == FORCE && state->pl_object_name_suffix == PL_NAME_SUFFIX_FORCE) {
                /* TYPE's optional FORCE belongs before the CREATE boundary. */
                state->pl_object_name_suffix = PL_NAME_SUFFIX_AFTER_FORCE;
                return cur_token;
            }
            state->pl_object_name_part_complete = OG_FALSE;
            if (cur_token != '.' || state->pl_object_name_suffix == PL_NAME_SUFFIX_TRIGGER_HEADER) {
                /* A zero-width boundary lets CREATE preparation reduce before
                 * LAC examines the header. Replay its untouched token through
                 * the usual filter after leaving this mode. */
                CM_ASSERT(*lookahead_len < MAX_LOOKAHEAD_LEN);
                struct base_yy_lookahead *pending = &lookaheads[(*lookahead_len)++];
                pending->token = cur_token;
                pending->yylval = lvalp->core_yystype;
                pending->yylloc = *llocp;
                pending->yyleng = cur_token == 0 ? 0 :
                    (!cur_from_lookahead && cur_raw_token_end >= llocp->offset ?
                        cur_raw_token_end - llocp->offset : cur_yyleng);
                pending->prev_hold_char_loc = llocp->offset + pending->yyleng;
                pending->prev_hold_char = scanbuf[pending->prev_hold_char_loc];
                state->pl_object_name_mode = OG_FALSE;
                state->pl_object_name_suffix = PL_NAME_SUFFIX_NONE;
                return BISON_PL_NAME_END;
            }
        }
        return cur_token;
    }

    /* Folded tokens start at their first word, even though lookahead advances
     * the core scanner. Keep the token's byte offset and mapped location together. */
    int first_token = cur_token;
    YYLTYPE first_token_loc = *llocp;

    /* Do we need to look ahead for a possible multiword token? */
    switch (cur_token) {
        case OVER:
        case WITHIN:
            return classify_window_keyword(yyextra, lvalp, llocp, yyscanner, yylex_func, cur_token, cur_yyleng);
        case ABSENT:
            /*
             * ABSENT ON must be reduced to one token
             */
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case ON:
                    cur_token = ABSENT_ON;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case NULLS_P:
            /*
             * NULLS FIRST and NULLS LAST must be reduced to one token
             */
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case FIRST_P:
                    cur_token = NULLS_FIRST;
                    break;
                case LAST_P:
                    cur_token = NULLS_LAST;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case WITH:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case TIME:
                    cur_token = WITH_TIME;
                    break;
                case LOCAL:
                    cur_token = WITH_LOCAL;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case WITHOUT:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case TIME:
                    cur_token = WITHOUT_TIME;
                    break;
                case LOCAL:
                    cur_token = WITHOUT_LOCAL;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case PIVOT:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case '(':
                    cur_token = PIVOT_TOK;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case UNPIVOT:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case '(':
                    cur_token = UNPIVOT_TOK;
                    break;
                case INCLUDE:
                    cur_token = UNPIVOT_INC;
                    break;
                case EXCLUDE:
                    cur_token = UNPIVOT_EXC;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case CONNECT:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case BY:
                    cur_token = CONNECT_BY;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case START:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case WITH:
                    cur_token = START_WITH;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case PARTITION:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case FOR:
                    cur_token = PARTITION_FOR;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case SUBPARTITION:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case FOR:
                    cur_token = SUBPARTITION_FOR;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case ORDER:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case SIBLINGS:
                    cur_token = ORDER_SIBLINGS;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case ERROR_P:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            core_yystype_1 = cur_yylval;
            cur_yylloc_1 = cur_yylloc;
            cur_yyleng_1 = cur_yyleng;
            next_token_1 = next_token;
            next_yyleng_1 = next_yyleng;
            switch (next_token) {
                case ON:
                    get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner,
                        scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                    core_yystype_2 = cur_yylval;
                    cur_yylloc_2 = cur_yylloc;
                    next_token_2 = next_token;
                    next_yyleng_2 = next_yyleng;
                    switch (next_token) {
                        case ERROR_P:
                            cur_token = ERROR_ON_ERROR_P;
                            break;
                        case EMPTY:
                            cur_token = ERROR_ON_EMPTY;
                            break;
                        default:
                            set_lookahead_two_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                next_token_2, core_yystype_1, core_yystype_2, next_yyleng_1, next_yyleng_2,
                                cur_yylloc_1, cur_yylloc_2, scanbuf, cur_yyleng_1);
                            break;
                    }
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case NULL_P:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            core_yystype_1 = cur_yylval;
            cur_yylloc_1 = cur_yylloc;
            cur_yyleng_1 = cur_yyleng;
            next_token_1 = next_token;
            next_yyleng_1 = next_yyleng;
            switch (next_token) {
                case ON:
                    get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner,
                        scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                    core_yystype_2 = cur_yylval;
                    cur_yylloc_2 = cur_yylloc;
                    next_token_2 = next_token;
                    next_yyleng_2 = next_yyleng;
                    switch (next_token) {
                        case ERROR_P:
                            cur_token = NULL_ON_ERROR_P;
                            break;
                        case EMPTY:
                            cur_token = NULL_ON_EMPTY;
                            break;
                        default:
                            set_lookahead_two_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                next_token_2, core_yystype_1, core_yystype_2, next_yyleng_1, next_yyleng_2,
                                cur_yylloc_1, cur_yylloc_2, scanbuf, cur_yyleng_1);
                            break;
                    }
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case EMPTY:
            /*
             * EMPTY ON ERROR, EMPTY ON EMPTY, EMPTY ARRAY ON ERROR, etc.
             * must be reduced to single tokens to avoid shift/reduce conflicts
             * in JSON function parsing
             */
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner,
                        scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
            core_yystype_1 = cur_yylval;
            cur_yylloc_1 = cur_yylloc;
            cur_yyleng_1 = cur_yyleng;
            next_token_1 = next_token;
            next_yyleng_1 = next_yyleng;
            switch (next_token) {
                case ON:
                    get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner,
                        scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                    core_yystype_2 = cur_yylval;
                    cur_yylloc_2 = cur_yylloc;
                    next_token_2 = next_token;
                    next_yyleng_2 = next_yyleng;
                    switch (next_token) {
                        case ERROR_P:
                            cur_token = EMPTY_ON_ERROR_P;
                            break;
                        case EMPTY:
                            cur_token = EMPTY_ON_EMPTY;
                            break;
                        default:
                            set_lookahead_two_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                next_token_2, core_yystype_1, core_yystype_2, next_yyleng_1, next_yyleng_2,
                                cur_yylloc_1, cur_yylloc_2, scanbuf, cur_yyleng_1);
                            break;
                    }
                    break;
                case ARRAY:
                    get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner,
                        scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                    core_yystype_2 = cur_yylval;
                    cur_yylloc_2 = cur_yylloc;
                    next_token_2 = next_token;
                    next_yyleng_2 = next_yyleng;
                    switch (next_token) {
                        case ON:
                            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp,
                                yyscanner, scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                            core_yystype_3 = cur_yylval;
                            cur_yylloc_3 = cur_yylloc;
                            next_token_3 = next_token;
                            switch (next_token) {
                                case ERROR_P:
                                    cur_token = EMPTY_ARRAY_ON_ERROR_P;
                                    break;
                                case EMPTY:
                                    cur_token = EMPTY_ARRAY_ON_EMPTY;
                                    break;
                                default:
                                    set_lookahead_three_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                        next_token_2, next_token_3, cur_yylloc_1, cur_yylloc_2, cur_yylloc_3,
                                        core_yystype_1, core_yystype_2, core_yystype_3);
                                    break;
                            }
                            break;
                        default:
                            set_lookahead_two_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                next_token_2, core_yystype_1, core_yystype_2, next_yyleng_1, next_yyleng_2,
                                cur_yylloc_1, cur_yylloc_2, scanbuf, cur_yyleng_1);
                            break;
                    }
                    break;
                case OBJECT_P:
                    get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner,
                        scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                    core_yystype_2 = cur_yylval;
                    cur_yylloc_2 = cur_yylloc;
                    next_token_2 = next_token;
                    next_yyleng_2 = next_yyleng;
                    switch (next_token) {
                        case ON:
                            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp,
                                yyscanner, scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                            core_yystype_3 = cur_yylval;
                            cur_yylloc_3 = cur_yylloc;
                            next_token_3 = next_token;
                            switch (next_token) {
                                case ERROR_P:
                                    cur_token = EMPTY_OBJECT_P_ON_ERROR_P;
                                    break;
                                case EMPTY:
                                    cur_token = EMPTY_OBJECT_P_ON_EMPTY;
                                    break;
                                default:
                                    set_lookahead_three_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                        next_token_2, next_token_3, cur_yylloc_1, cur_yylloc_2, cur_yylloc_3,
                                        core_yystype_1, core_yystype_2, core_yystype_3);
                                    break;
                            }
                            break;
                        default:
                            set_lookahead_two_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                next_token_2, core_yystype_1, core_yystype_2, next_yyleng_1, next_yyleng_2,
                                cur_yylloc_1, cur_yylloc_2, scanbuf, cur_yyleng_1);
                            break;
                    }
                    break;
                default:
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case CROSS:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case JOIN:
                    cur_token = CROSS_JOIN;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case INNER_P:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case JOIN:
                    cur_token = INNER_JOIN;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case JOIN:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case JOIN:
                case '.':
                case '(':
                case ')':
                    break;
                default:
                    cur_token = JOIN_KEY;
                    break;
            }
            /* save the lookahead token for next time */
            set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                &cur_yylloc, scanbuf, cur_yyleng);
            /* and back up the output info to cur_token */
            lvalp->core_yystype = cur_yylval;
            *llocp = cur_yylloc;
            scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
            break;
        case LEFT:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case JOIN:
                case OUTER_P:
                    cur_token = LEFT_KEY;
                    break;
                default:
                    break;
            }
            /* save the lookahead token for next time */
            set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                &cur_yylloc, scanbuf, cur_yyleng);
            /* and back up the output info to cur_token */
            lvalp->core_yystype = cur_yylval;
            *llocp = cur_yylloc;
            scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
            break;
        case RIGHT:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case JOIN:
                case OUTER_P:
                    cur_token = RIGHT_KEY;
                    break;
                default:
                    break;
            }
            /* save the lookahead token for next time */
            set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                &cur_yylloc, scanbuf, cur_yyleng);
            /* and back up the output info to cur_token */
            lvalp->core_yystype = cur_yylval;
            *llocp = cur_yylloc;
            scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
            break;
        case FULL:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case JOIN:
                case OUTER_P:
                    cur_token = FULL_KEY;
                    break;
                default:
                    break;
            }
            /* save the lookahead token for next time */
            set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                &cur_yylloc, scanbuf, cur_yyleng);
            /* and back up the output info to cur_token */
            lvalp->core_yystype = cur_yylval;
            *llocp = cur_yylloc;
            scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
            break;
        case PRIMARY:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case KEY:
                    cur_token = PRIMARY_KEY;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case FOREIGN:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            switch (next_token) {
                case KEY:
                    cur_token = FOREIGN_KEY;
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case EXECUTE:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            core_yystype_1 = cur_yylval;
            cur_yylloc_1 = cur_yylloc;
            cur_yyleng_1 = cur_yyleng;
            next_token_1 = next_token;
            next_yyleng_1 = next_yyleng;
            switch (next_token) {
                case ON:
                    get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner,
                        scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                    core_yystype_2 = cur_yylval;
                    cur_yylloc_2 = cur_yylloc;
                    next_token_2 = next_token;
                    next_yyleng_2 = next_yyleng;
                    switch (next_token) {
                        case DIRECTORY:
                            cur_token = EXECUTE_ON_DIRECTORY;
                            break;
                        default:
                            cur_token = EXECUTE_KEY;
                            set_lookahead_two_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                next_token_2, core_yystype_1, core_yystype_2, next_yyleng_1, next_yyleng_2,
                                cur_yylloc_1, cur_yylloc_2, scanbuf, cur_yyleng_1);
                            break;
                    }
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        case READ:
            get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner, scanbuf,
                &cur_yylval, &cur_yylloc, yylex_func);
            core_yystype_1 = cur_yylval;
            cur_yylloc_1 = cur_yylloc;
            cur_yyleng_1 = cur_yyleng;
            next_token_1 = next_token;
            next_yyleng_1 = next_yyleng;
            switch (next_token) {
                case ON:
                    get_next_token(lookahead_len, lookaheads, &next_token, &next_yyleng, lvalp, llocp, yyscanner,
                        scanbuf, &cur_yylval, &cur_yylloc, yylex_func);
                    core_yystype_2 = cur_yylval;
                    cur_yylloc_2 = cur_yylloc;
                    next_token_2 = next_token;
                    next_yyleng_2 = next_yyleng;
                    switch (next_token) {
                        case DIRECTORY:
                            cur_token = READ_ON_DIRECTORY;
                            break;
                        default:
                            cur_token = READ_KEY;
                            set_lookahead_two_token(lookahead_len, lookaheads, lvalp, llocp, next_token_1,
                                next_token_2, core_yystype_1, core_yystype_2, next_yyleng_1, next_yyleng_2,
                                cur_yylloc_1, cur_yylloc_2, scanbuf, cur_yyleng_1);
                            break;
                    }
                    break;
                case ',':
                    if (og_yyget_extra(yyscanner)->raw_parse.statement_lead_token == GRANT ||
                        og_yyget_extra(yyscanner)->raw_parse.statement_lead_token == REVOKE) {
                        cur_token = READ_KEY;
                    }
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
                default:
                    /* save the lookahead token for next time */
                    set_lookahead_token(lookahead_len, lookaheads, &next_token, lvalp, llocp, &next_yyleng,
                        &cur_yylloc, scanbuf, cur_yyleng);
                    /* and back up the output info to cur_token */
                    lvalp->core_yystype = cur_yylval;
                    *llocp = cur_yylloc;
                    scanbuf[cur_yylloc.offset + cur_yyleng] = '\0';
                    break;
            }
            break;
        default:
            break;
    }
    if (cur_token != first_token) {
        *llocp = first_token_loc;
    }
    return cur_token;
}

int base_yylex_common(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner, core_yylex_func yylex_func_hook)
{
    core_yy_extra_type *core_extra = &og_yyget_extra(yyscanner)->core_yy_extra;
    if (core_extra->lex_failed) {
        return LEX_ERROR_TOKEN;
    }
    int token = base_yylex_filtered(lvalp, llocp, yyscanner, yylex_func_hook);
    /* A completed PL name boundary preserves CREATE preparation; it neither
     * clears nor consumes the sticky lexical error returned on the next call. */
    if (token == LEX_ERROR_TOKEN || (core_extra->lex_failed && token != BISON_PL_NAME_END)) {
        core_extra->lex_failed = OG_TRUE;
        return LEX_ERROR_TOKEN;
    }
    if (token > 0 && token != BISON_PL_NAME_END) {
        base_yy_raw_parse_state_t *state = &og_yyget_extra(yyscanner)->raw_parse;
        if (state->statement_lead_token == 0 || state->statement_lead_token == ';') {
            state->statement_lead_token = token;
        } else if (token == ';') {
            state->statement_lead_token = ';';
        }
        state->prev_returned_token_offset = state->last_returned_token_offset;
        state->last_returned_token_offset = llocp->offset;
    }
    return token;
}

int base_yylex(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner)
{
    return base_yylex_common(lvalp, llocp, yyscanner, core_yylex);
}

int a_base_yylex(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner)
{
    return base_yylex_common(lvalp, llocp, yyscanner, core_yylex);
}

int b_base_yylex(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner)
{
    return base_yylex_common(lvalp, llocp, yyscanner, b_core_yylex);
}

int c_base_yylex(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner)
{
    return base_yylex_common(lvalp, llocp, yyscanner, c_core_yylex);
}

static inline void raw_parser_init_extra(base_yy_extra_type *yyextra, const sql_text_t *sql, bool32 pl_source)
{
    base_yy_raw_parse_state_t *state = &yyextra->raw_parse;

    state->sourcebuf = sql->str;
    state->sourcebuflen = sql->len;
    state->pending_pl_source = pl_source;
    state->in_view_query = OG_FALSE;
    state->pl_object_name_end = -1;
    state->pl_object_name_mode = OG_FALSE;
    state->pl_object_name_part_complete = OG_FALSE;
    state->pl_object_name_suffix = PL_NAME_SUFFIX_NONE;
    state->pl_object_name_sensitive = OG_FALSE;
    state->alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NONE;
    state->last_grouped_expr_close_offset = -1;
    state->last_returned_token_offset = -1;
    state->prev_returned_token_offset = -1;
    state->statement_lead_token = 0;
}

static status_t a_format_raw_parser(sql_stmt_t *stmt, sql_text_t *sql, void **context, bool32 pl_source,
    bool32 in_view_query)
{
    core_yyscan_t yyscanner;
    base_yy_extra_type yyextra;
    int yyresult;
    sql_text_t parser_text_bak = stmt->parser_text;
    bool32 parser_text_valid_bak = stmt->parser_text_valid;

    CM_SAVE_STACK(stmt->session->stack);
    raw_parser_init_extra(&yyextra, sql, pl_source);
    yyextra.raw_parse.in_view_query = in_view_query;

    /* initialize the flex scanner */
    yyscanner = a_scanner_init(sql, &yyextra.core_yy_extra, &dialect_a_ScanKeywords, a_format_ScanKeywordTokens, stmt);
    if (SECUREC_UNLIKELY(yyscanner == NULL)) {
        stmt->parser_text = parser_text_bak;
        stmt->parser_text_valid = parser_text_valid_bak;
        CM_RESTORE_STACK(stmt->session->stack);
        return OG_ERROR;
    }

    yyextra.lookahead_len = 0;

    /* initialize the bison parser */
    a_parser_init(&yyextra);

    /* Parse! */
    core_yyscan_t previous_scanner = bison_parser_set_alloc_scanner(yyscanner);
    yyresult = a_base_yyparse(yyscanner);
    (void)bison_parser_set_alloc_scanner(previous_scanner);

    /* Clean up (release memory) */
    a_scanner_finish(yyscanner);
    stmt->parser_text = parser_text_bak;
    stmt->parser_text_valid = parser_text_valid_bak;

    if (SECUREC_UNLIKELY(yyresult || yyextra.core_yy_extra.lex_failed)) { /* error */
        CM_RESTORE_STACK(stmt->session->stack);
        return OG_ERROR;
    }

    CM_RESTORE_STACK(stmt->session->stack);

    *context = yyextra.parsetree;
    return OG_SUCCESS;
}

static status_t b_format_raw_parser(sql_stmt_t *stmt, sql_text_t *sql, void **context, bool32 pl_source)
{
    core_yyscan_t yyscanner;
    base_yy_extra_type yyextra;
    int yyresult;
    sql_text_t parser_text_bak = stmt->parser_text;
    bool32 parser_text_valid_bak = stmt->parser_text_valid;

    CM_SAVE_STACK(stmt->session->stack);
    raw_parser_init_extra(&yyextra, sql, pl_source);

    /* initialize the flex scanner */
    yyscanner = b_scanner_init(sql, &yyextra.core_yy_extra, &dialect_b_ScanKeywords, b_format_ScanKeywordTokens, stmt);
    if (SECUREC_UNLIKELY(yyscanner == NULL)) {
        stmt->parser_text = parser_text_bak;
        stmt->parser_text_valid = parser_text_valid_bak;
        CM_RESTORE_STACK(stmt->session->stack);
        return OG_ERROR;
    }

    yyextra.lookahead_len = 0;

    /* initialize the bison parser */
    b_parser_init(&yyextra);

    /* Parse! */
    core_yyscan_t previous_scanner = bison_parser_set_alloc_scanner(yyscanner);
    yyresult = b_base_yyparse(yyscanner);
    (void)bison_parser_set_alloc_scanner(previous_scanner);

    /* Clean up (release memory) */
    b_scanner_finish(yyscanner);
    stmt->parser_text = parser_text_bak;
    stmt->parser_text_valid = parser_text_valid_bak;

    if (SECUREC_UNLIKELY(yyresult || yyextra.core_yy_extra.lex_failed)) { /* error */
        CM_RESTORE_STACK(stmt->session->stack);
        return OG_ERROR;
    }

    CM_RESTORE_STACK(stmt->session->stack);

    *context = yyextra.parsetree;
    return OG_SUCCESS;
}

static status_t c_format_raw_parser(sql_stmt_t *stmt, sql_text_t *sql, void **context, bool32 pl_source)
{
    core_yyscan_t yyscanner;
    base_yy_extra_type yyextra;
    int yyresult;
    sql_text_t parser_text_bak = stmt->parser_text;
    bool32 parser_text_valid_bak = stmt->parser_text_valid;

    CM_SAVE_STACK(stmt->session->stack);
    raw_parser_init_extra(&yyextra, sql, pl_source);

    /* initialize the flex scanner */
    yyscanner = c_scanner_init(sql, &yyextra.core_yy_extra, &dialect_c_ScanKeywords, c_format_ScanKeywordTokens, stmt);
    if (SECUREC_UNLIKELY(yyscanner == NULL)) {
        stmt->parser_text = parser_text_bak;
        stmt->parser_text_valid = parser_text_valid_bak;
        CM_RESTORE_STACK(stmt->session->stack);
        return OG_ERROR;
    }

    yyextra.lookahead_len = 0;

    /* initialize the bison parser */
    c_parser_init(&yyextra);

    /* Parse! */
    core_yyscan_t previous_scanner = bison_parser_set_alloc_scanner(yyscanner);
    yyresult = c_base_yyparse(yyscanner);
    (void)bison_parser_set_alloc_scanner(previous_scanner);

    /* Clean up (release memory) */
    c_scanner_finish(yyscanner);
    stmt->parser_text = parser_text_bak;
    stmt->parser_text_valid = parser_text_valid_bak;

    if (SECUREC_UNLIKELY(yyresult || yyextra.core_yy_extra.lex_failed)) { /* error */
        CM_RESTORE_STACK(stmt->session->stack);
        return OG_ERROR;
    }

    CM_RESTORE_STACK(stmt->session->stack);

    *context = yyextra.parsetree;
    return OG_SUCCESS;
}

static status_t raw_parser_internal(sql_stmt_t *stmt, sql_text_t *sql, void **context, bool32 pl_source,
    bool32 in_view_query)
{
    sql_text_t parser_text_bak = stmt->parser_text;
    bool32 parser_text_valid_bak = stmt->parser_text_valid;
    bison_source_map_t source_map;
    bison_source_scope_t source_scope;
    status_t status;

    /* PL object source is also sliced from the immutable input, not scanbuf. */
    bison_source_map_init(&source_map, stmt, &sql->value, sql->loc);
    bison_source_scope_enter(&source_scope, stmt, &sql->value, &source_map);
    stmt->parser_text = *sql;
    stmt->parser_text_valid = OG_TRUE;

    if (stmt->session->dbcompatibility == 'A') {
        status = a_format_raw_parser(stmt, sql, context, pl_source, in_view_query);
    } else if (stmt->session->dbcompatibility == 'B') {
        status = b_format_raw_parser(stmt, sql, context, pl_source);
    } else if (stmt->session->dbcompatibility == 'C') {
        status = c_format_raw_parser(stmt, sql, context, pl_source);
    } else {
        status = a_format_raw_parser(stmt, sql, context, pl_source, OG_FALSE);
    }

    bison_source_scope_leave(&source_scope);
    stmt->parser_text = parser_text_bak;
    stmt->parser_text_valid = parser_text_valid_bak;
    return status;
}

status_t raw_parser(sql_stmt_t *stmt, sql_text_t *sql, void **context)
{
    return raw_parser_internal(stmt, sql, context, OG_FALSE, OG_FALSE);
}

bool32 pl_bison_take_stored_error_frame(sql_stmt_t *stmt)
{
    if (g_bison_stored_error_owner != stmt) {
        return OG_FALSE;
    }
    g_bison_stored_error_owner = NULL;
    return OG_TRUE;
}

status_t raw_parser_pl_source(sql_stmt_t *stmt, sql_text_t *sql, void **context)
{
    pl_entity_t *entity = (pl_entity_t *)stmt->pl_context;
    sql_stmt_t *outer_owner = g_bison_stored_error_owner;
    status_t status;

    if (entity == NULL) {
        OG_SRC_THROW_ERROR(sql->loc, ERR_SQL_SYNTAX_ERROR, "PL compilation context expected");
        return OG_ERROR;
    }
    /* The outer grammar can fail before the body compiler takes this object's frame. */
    g_bison_stored_error_owner = stmt;
    set_inter_plc_cnt();
    plc_set_tls_plc_error();
    status = raw_parser_internal(stmt, sql, context, OG_TRUE, OG_FALSE);
    if (g_bison_stored_error_owner == stmt) {
        if (status != OG_SUCCESS) {
            plc_set_compiling_errors(stmt, &entity->def);
        }
        reset_inter_plc_cnt();
        plc_reset_tls_plc_error();
    }
    g_bison_stored_error_owner = outer_owner;
    return status;
}

static status_t sql_create_dml_context(sql_stmt_t *stmt, sql_text_t *sql, key_wid_t key_wid)
{
    sql_context_t *ogx = stmt->context;

    // write dml sql into context
    OG_RETURN_IFERR(ogx_write_text(&ogx->ctrl, (text_t *)sql));

    OG_RETURN_IFERR(sql_create_list(stmt, &ogx->params));
    OG_RETURN_IFERR(sql_create_list(stmt, &ogx->csr_params));
    OG_RETURN_IFERR(sql_create_list(stmt, &ogx->ref_objects));
    OG_RETURN_IFERR(sql_create_list(stmt, &ogx->outlines));

    if (!g_instance->sql.use_bison_parser && stmt->session->lex != NULL) {
        stmt->session->lex->flags = LEX_WITH_OWNER | LEX_WITH_ARG;
    }

    switch (key_wid) {
        case KEY_WORD_SELECT:
        case KEY_WORD_WITH:
            stmt->context->type = OGSQL_TYPE_SELECT;
            if (!g_instance->sql.use_bison_parser) {
                return sql_create_select_context(stmt, sql, SELECT_AS_RESULT, (sql_select_t **)&ogx->entry);
            } else {
                return raw_parser(stmt, sql, &ogx->entry);
            }

        case KEY_WORD_UPDATE:
            stmt->context->type = OGSQL_TYPE_UPDATE;
            if (!g_instance->sql.use_bison_parser) {
                return sql_create_update_context(stmt, sql, (sql_update_t **)&ogx->entry);
            } else {
                return raw_parser(stmt, sql, &ogx->entry);
            }

        case KEY_WORD_INSERT:
            stmt->context->type = OGSQL_TYPE_INSERT;
            if (!g_instance->sql.use_bison_parser) {
                return sql_create_insert_context(stmt, sql, (sql_insert_t **)&ogx->entry);
            } else {
                return raw_parser(stmt, sql, &ogx->entry);
            }

        case KEY_WORD_DELETE:
            stmt->context->type = OGSQL_TYPE_DELETE;
            if (!g_instance->sql.use_bison_parser) {
                return sql_create_delete_context(stmt, sql, (sql_delete_t **)&ogx->entry);
            } else {
                return raw_parser(stmt, sql, &ogx->entry);
            }

        case KEY_WORD_MERGE:
            stmt->context->type = OGSQL_TYPE_MERGE;
            if (!g_instance->sql.use_bison_parser) {
                return sql_create_merge_context(stmt, sql, (sql_merge_t **)&ogx->entry);
            } else {
                return raw_parser(stmt, sql, &ogx->entry);
            }

        case KEY_WORD_REPLACE:
            stmt->context->type = OGSQL_TYPE_REPLACE;
            if (!g_instance->sql.use_bison_parser) {
                return sql_create_replace_context(stmt, sql, (sql_replace_t **)&ogx->entry);
            } else {
                return raw_parser(stmt, sql, &ogx->entry);
            }

        default:
            OG_SRC_THROW_ERROR(sql->loc, ERR_SQL_SYNTAX_ERROR, "missing keyword");
            return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t sql_create_dml(sql_stmt_t *stmt, sql_text_t *sql, key_wid_t key_wid)
{
    OG_RETURN_IFERR(sql_create_dml_context(stmt, sql, key_wid));
    OG_RETURN_IFERR(sql_verify(stmt));
    check_table_stats(stmt);
    OG_RETURN_IFERR(ogsql_optimize_logically(stmt));
    return sql_create_dml_plan(stmt);
}

status_t sql_create_dml_currently(sql_stmt_t *stmt, sql_text_t *sql_text, key_wid_t key_wid)
{
    cm_spin_lock(&stmt->session->sess_lock, NULL);
    stmt->session->current_sql = sql_text->value;
    stmt->session->sql_id = stmt->context->ctrl.hash_value;
    cm_spin_unlock(&stmt->session->sess_lock);

    status_t ret = sql_create_dml(stmt, sql_text, key_wid);

    cm_spin_lock(&stmt->session->sess_lock, NULL);
    stmt->session->current_sql = CM_NULL_TEXT;
    stmt->session->sql_id = 0;
    cm_spin_unlock(&stmt->session->sess_lock);
    return ret;
}

bool32 sql_has_ltt(sql_stmt_t *stmt, text_t *sql_text)
{
    // simple scan sql_text to find name starts with `#`
    bool32 quote = OG_FALSE;
    for (uint32 i = 0; i < sql_text->len; i++) {
        if (sql_text->str[i] == '\'') {
            quote = !quote;
        }

        if (quote) {
            continue;
        }

        if (knl_is_llt_by_name2(sql_text->str[i]) && i > 0) {
            char c = sql_text->str[i - 1];
            if (c == '`' || c == '"' || is_splitter(c)) {
                return OG_TRUE;
            }
        }
    }
    return OG_FALSE;
}

uint32 sql_has_special_word(sql_stmt_t *stmt, text_t *sql_text)
{
    // simple scan sql to find name starts with `#`
    bool32 quote = OG_FALSE;
    uint32 result = SQL_HAS_NONE;
    for (uint32 i = 0; i < sql_text->len; i++) {
        if (sql_text->str[i] == '\'') {
            quote = !quote;
        }

        if (quote) {
            continue;
        }

        // dblink
        if (sql_text->str[i] == '@') {
            result |= SQL_HAS_DBLINK;
        }

        // local temporary table
        if (knl_is_llt_by_name2(sql_text->str[i]) && i > 0) {
            char c = sql_text->str[i - 1];
            if (c == '`' || c == '"' || is_splitter(c)) {
                result |= SQL_HAS_LTT;
            }
        }
    }
    return result;
}

/* check ref function/procedures is valid or not */
bool32 sql_check_procedures(sql_stmt_t *stmt, galist_t *dc_lst)
{
    pl_dc_t *pl_dc = NULL;

    if (dc_lst != NULL) {
        for (uint32 i = 0; i < dc_lst->count; i++) {
            pl_dc = (pl_dc_t *)cm_galist_get(dc_lst, i);
            if (!pl_check_dc(pl_dc)) {
                return OG_FALSE;
            }
        }
    }

    return OG_TRUE;
}

static inline void sql_init_plan_count(sql_stmt_t *stmt)
{
    stmt->context->clause_info.union_all_count = 0;
}

void sql_parse_set_context_procinfo(sql_stmt_t *stmt)
{
    CM_POINTER2(stmt, stmt->context);
    /* for the ANONYMOUS BLOCK or CALL statement, there is no procedure oid */
    if ((stmt->pl_compiler != NULL) && ((pl_compiler_t *)stmt->pl_compiler)->proc_oid != 0) {
        stmt->context->stat.proc_oid = ((pl_compiler_t *)stmt->pl_compiler)->proc_oid;
        stmt->context->stat.proc_line = ((pl_compiler_t *)stmt->pl_compiler)->line_loc.line;
    }
}

/* Prepare Bison SQL bindings without opening DML tables or building an execution plan. */
status_t sql_parse_dml_syntax(sql_stmt_t *stmt, key_wid_t key_wid, sql_text_t *sql_text)
{
    OG_RETURN_IFERR(sql_alloc_context(stmt));
    sql_context_uncacheable(stmt->context);
    stmt->context->ctrl.uid = stmt->session->knl_session.uid;
    sql_init_plan_count(stmt);
    return sql_create_dml_context(stmt, sql_text, key_wid);
}

status_t sql_parse_dml_directly(sql_stmt_t *stmt, key_wid_t key_wid, sql_text_t *sql_text)
{
    OG_RETURN_IFERR(sql_alloc_context(stmt));

    sql_context_uncacheable(stmt->context);
    ((context_ctrl_t *)stmt->context)->uid = stmt->session->knl_session.uid;
    sql_init_plan_count(stmt);

    timeval_t timeval_begin;
    (void)cm_gettimeofday(&timeval_begin);

    OG_RETURN_IFERR(sql_create_dml_currently(stmt, sql_text, key_wid));

    og_update_context_stat_uncached(stmt, &timeval_begin);
    return OG_SUCCESS;
}

void sql_prepare_context_ctrl(sql_stmt_t *stmt, uint32 hash_value, context_bucket_t *bucket)
{
    stmt->context->ctrl.uid = stmt->session->curr_schema_id;
    stmt->context->ctrl.hash_value = hash_value;
    stmt->context->ctrl.bucket = bucket;
    sql_init_plan_count(stmt);
}

static void sql_prepare_plc_desc(sql_stmt_t *stmt, uint32 type, plc_desc_t *desc)
{
    desc->proc_oid = 0;
    desc->type = type;
    desc->obj = NULL;
    desc->source_pages.curr_page_id = OG_INVALID_ID32;
    desc->source_pages.curr_page_pos = 0;
    desc->entity = (pl_entity_t *)stmt->pl_context;
}

static status_t sql_parse_anonymous_prepare(sql_stmt_t *stmt)
{
    pl_entity_t *pl_entity = NULL;

    if (sql_alloc_context(stmt) != OG_SUCCESS) {
        return OG_ERROR;
    }
    sql_context_uncacheable(stmt->context);
    stmt->context->type = OGSQL_TYPE_ANONYMOUS_BLOCK;
    if (sql_create_list(stmt, &stmt->context->params) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (pl_alloc_context(&pl_entity, stmt->context) != OG_SUCCESS) {
        return OG_ERROR;
    }
    SET_STMT_PL_CONTEXT(stmt, pl_entity);

    if (pl_alloc_mem((void *)pl_entity, sizeof(anonymous_t), (void **)&pl_entity->anonymous) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t sql_parse_bison_anonymous_prepare(sql_stmt_t *stmt)
{
    pl_entity_t *pl_entity = NULL;

    if (stmt->context == NULL) {
        OG_THROW_ERROR(ERR_PLSQL_ILLEGAL_LINE_FMT, "missing bison anonymous block context");
        return OG_ERROR;
    }
    sql_context_uncacheable(stmt->context);
    stmt->context->type = OGSQL_TYPE_ANONYMOUS_BLOCK;
    if (sql_create_list(stmt, &stmt->context->params) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (pl_alloc_context(&pl_entity, stmt->context) != OG_SUCCESS) {
        return OG_ERROR;
    }
    SET_STMT_PL_CONTEXT(stmt, pl_entity);

    if (pl_alloc_mem((void *)pl_entity, sizeof(anonymous_t), (void **)&pl_entity->anonymous) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

status_t sql_parse_anonymous_directly(sql_stmt_t *stmt, word_t *leader, sql_text_t *sql_text)
{
    timeval_t timeval_begin;
    timeval_t timeval_end;
    plc_desc_t desc;
    status_t status = OG_ERROR;

    do {
        OG_BREAK_IF_ERROR(sql_parse_anonymous_prepare(stmt));
        pl_entity_uncacheable(stmt->pl_context);
        sql_init_plan_count(stmt);
        (void)cm_gettimeofday(&timeval_begin);
        sql_prepare_plc_desc(stmt, PL_ANONYMOUS_BLOCK, &desc);
        OG_BREAK_IF_ERROR(pl_write_anony_desc(stmt, &sql_text->value, 0));
        OG_BREAK_IF_ERROR(plc_compile(stmt, &desc, leader));
        pl_set_entity_valid((pl_entity_t *)stmt->pl_context, OG_TRUE);
        status = OG_SUCCESS;
    } while (OG_FALSE);
    if (status != OG_SUCCESS) {
        return OG_ERROR;
    }
    sql_init_context_stat(&stmt->context->stat);
    stmt->context->stat.parse_calls = 1;
    stmt->session->stat.hard_parses++;
    stmt->context->stat.last_load_time = g_timer()->now;
    (void)cm_gettimeofday(&timeval_end);
    stmt->context->stat.parse_time = (uint64)TIMEVAL_DIFF_US(&timeval_begin, &timeval_end);
    stmt->context->stat.last_active_time = stmt->context->stat.last_load_time;
    stmt->context->module_kind = SESSION_CLIENT_KIND(stmt->session);
    stmt->context->ctrl.ref_count = 0;
    if (stmt->context->ctrl.memory != NULL) {
        cm_atomic_add(&g_instance->library_cache_info[stmt->lang_type].pins,
                      (int64)stmt->context->ctrl.memory->pages.count);
        cm_atomic_inc(&g_instance->library_cache_info[stmt->lang_type].reloads);
    }
    return OG_SUCCESS;
}

status_t sql_parse_bison_anonymous_directly(sql_stmt_t *stmt, sql_text_t *sql_text)
{
    timeval_t timeval_begin;
    timeval_t timeval_end;
    plc_desc_t desc;
    status_t status = OG_ERROR;

    do {
        OG_BREAK_IF_ERROR(sql_parse_bison_anonymous_prepare(stmt));
        pl_entity_uncacheable(stmt->pl_context);
        sql_init_plan_count(stmt);
        (void)cm_gettimeofday(&timeval_begin);
        sql_prepare_plc_desc(stmt, PL_ANONYMOUS_BLOCK, &desc);
        OG_BREAK_IF_ERROR(pl_write_anony_desc(stmt, &sql_text->value, 0));
        OG_BREAK_IF_ERROR(plc_bison_compile_anonymous(stmt, &desc, &sql_text->value));
        pl_set_entity_valid((pl_entity_t *)stmt->pl_context, OG_TRUE);
        status = OG_SUCCESS;
    } while (OG_FALSE);

    if (status != OG_SUCCESS) {
        return OG_ERROR;
    }

    sql_init_context_stat(&stmt->context->stat);
    stmt->context->stat.parse_calls = 1;
    stmt->session->stat.hard_parses++;
    stmt->context->stat.last_load_time = g_timer()->now;
    (void)cm_gettimeofday(&timeval_end);
    stmt->context->stat.parse_time = (uint64)TIMEVAL_DIFF_US(&timeval_begin, &timeval_end);
    stmt->context->stat.last_active_time = stmt->context->stat.last_load_time;
    stmt->context->module_kind = SESSION_CLIENT_KIND(stmt->session);
    stmt->context->ctrl.ref_count = 0;
    if (stmt->context->ctrl.memory != NULL) {
        cm_atomic_add(&g_instance->library_cache_info[stmt->lang_type].pins,
                      (int64)stmt->context->ctrl.memory->pages.count);
        cm_atomic_inc(&g_instance->library_cache_info[stmt->lang_type].reloads);
    }
    return OG_SUCCESS;
}


static status_t sql_fetch_expl_plan_for_tokens(lex_t *lex)
{
    bool32 is_plan_for = OG_FALSE;
    if (lex_try_fetch(lex, "PLAN", &is_plan_for) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (is_plan_for && lex_expected_fetch_word(lex, "FOR") != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static bool32 sql_explain_is_dml_type(uint32 type)
{
    switch (type) {
        case OGSQL_TYPE_SELECT:
        case OGSQL_TYPE_INSERT:
        case OGSQL_TYPE_UPDATE:
        case OGSQL_TYPE_DELETE:
        case OGSQL_TYPE_MERGE:
        case OGSQL_TYPE_REPLACE:
            return OG_TRUE;
        default:
            return OG_FALSE;
    }
}

static status_t sql_prepare_bison_explain_context(sql_stmt_t *stmt)
{
    if (stmt->context == NULL) {
        OG_RETURN_IFERR(sql_alloc_context(stmt));
    }

    sql_context_uncacheable(stmt->context);
    ((context_ctrl_t *)stmt->context)->uid = stmt->session->knl_session.uid;
    sql_init_plan_count(stmt);
    stmt->context->ctrl.hash_value = cm_hash_text(&stmt->parser_text.value, INFINITE_HASH_RANGE);
    OG_RETURN_IFERR(ogx_write_text(&stmt->context->ctrl, &stmt->parser_text.value));
    OG_RETURN_IFERR(sql_create_list(stmt, &stmt->context->params));
    OG_RETURN_IFERR(sql_create_list(stmt, &stmt->context->csr_params));
    OG_RETURN_IFERR(sql_create_list(stmt, &stmt->context->ref_objects));
    return sql_create_list(stmt, &stmt->context->outlines);
}

static status_t sql_create_explain_dml_plan(sql_stmt_t *stmt)
{
    status_t status;
    timeval_t timeval_begin;

    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
    stmt->context->has_ltt = (sql_has_special_word(stmt, &stmt->parser_text.value) & SQL_HAS_LTT) != 0;
    (void)cm_gettimeofday(&timeval_begin);

    cm_spin_lock(&stmt->session->sess_lock, NULL);
    stmt->session->current_sql = stmt->parser_text.value;
    stmt->session->sql_id = stmt->context->ctrl.hash_value;
    cm_spin_unlock(&stmt->session->sess_lock);

    status = sql_verify(stmt);
    if (status == OG_SUCCESS) {
        check_table_stats(stmt);
        status = ogsql_optimize_logically(stmt);
    }
    if (status == OG_SUCCESS) {
        status = sql_create_dml_plan(stmt);
    }

    cm_spin_lock(&stmt->session->sess_lock, NULL);
    stmt->session->current_sql = CM_NULL_TEXT;
    stmt->session->sql_id = 0;
    cm_spin_unlock(&stmt->session->sess_lock);

    if (status == OG_SUCCESS) {
        og_update_context_stat_uncached(stmt, &timeval_begin);
    }
    return status;
}

static status_t sql_parse_explain_sql_bison(sql_stmt_t *stmt)
{
    OG_RETURN_IFERR(sql_prepare_bison_explain_context(stmt));
    OG_RETURN_IFERR(raw_parser(stmt, &stmt->parser_text, &stmt->context->entry));

    if (sql_explain_is_dml_type(SQL_TYPE(stmt))) {
        return sql_create_explain_dml_plan(stmt);
    }
    if (is_explain_create_type(stmt)) {
        stmt->session->sql_audit.audit_type = SQL_AUDIT_DDL;
        return OG_SUCCESS;
    }

    OG_LOG_DEBUG_ERR("the type: %u can not explain", (uint32)SQL_TYPE(stmt));
    OG_SRC_THROW_ERROR(stmt->parser_text.loc, ERR_SQL_SYNTAX_ERROR, "missing keyword");
    return OG_ERROR;
}

status_t ogsql_parse_explain_sql(sql_stmt_t *stmt, word_t *leader_word)
{
    lex_t *lex = stmt->session->lex;
    sql_text_t *sql = lex->curr_text;
    lang_type_t lang_type = LANG_INVALID;
    sql_text_t parser_text_bak = stmt->parser_text;
    bool32 parser_text_valid_bak = stmt->parser_text_valid;
    status_t status = OG_SUCCESS;

    if (g_instance->sql.use_bison_parser && stmt->parser_text_valid) {
        return sql_parse_explain_sql_bison(stmt);
    }

    if (sql_fetch_expl_plan_for_tokens(lex) != OG_SUCCESS) {
        return OG_ERROR;
    }

    OG_RETURN_IFERR(lex_skip_comments(lex, NULL));

    sql = lex->curr_text;
    source_location_t loc = sql->loc;
    lang_type = sql_diag_lang_type(stmt, sql, leader_word);
    if (g_instance->sql.use_bison_parser) {
        stmt->parser_text = *sql;
        stmt->parser_text_valid = OG_TRUE;
    }

    if (lang_type == LANG_DML) {
        status = sql_parse_dml(stmt, leader_word);
    } else if (lang_type == LANG_DDL && leader_word->id == KEY_WORD_CREATE) {
        loc = lex->loc;
        status = sql_parse_ddl(stmt, leader_word);
        if (status == OG_SUCCESS && is_explain_create_type(stmt) == OG_FALSE) {
            OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, "missing keyword");
            status = OG_ERROR;
        }
    } else {
        OG_LOG_DEBUG_ERR("the type: %d can not explain", (uint8_t)lang_type);
        OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, "missing keyword");
        status = OG_ERROR;
    }

    if (g_instance->sql.use_bison_parser) {
        stmt->parser_text = parser_text_bak;
        stmt->parser_text_valid = parser_text_valid_bak;
    }
    OG_RETURN_IFERR(status);
    stmt->is_explain = OG_TRUE;
    return OG_SUCCESS;
}

#define SQL_BISON_SCANBUF_EXTRA_SIZE 2

static bool32 sql_dml_can_soft_parse(sql_stmt_t *stmt, sql_text_t *sql_text, uint32 special_word)
{
    if (SQL_HAS_NONE != special_word || stmt->session->disable_soft_parse) {
        return OG_FALSE;
    }

    if (!g_instance->sql.use_bison_parser) {
        return OG_TRUE;
    }

    if (sql_pool == NULL || sql_pool->memory == NULL) {
        return OG_FALSE;
    }

    return ((uint64)sql_text->len + SQL_BISON_SCANBUF_EXTRA_SIZE <= (uint64)sql_pool->memory->page_size);
}

status_t sql_parse_dml(sql_stmt_t *stmt, word_t *leader_word)
{
    key_wid_t key_wid = leader_word->id;
    sql_text_t *sql_text = (g_instance->sql.use_bison_parser && stmt->parser_text_valid) ?
        &stmt->parser_text : &stmt->session->lex->text;

    OG_LOG_DEBUG_INF("Begin parse DML, SQL = %s", T2S(&sql_text->value));
    cm_atomic_inc(&g_instance->library_cache_info[stmt->lang_type].hits);
    // maybe need load entity from proc$
    knl_set_session_scn(&stmt->session->knl_session, OG_INVALID_ID64);

    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
    uint32 special_word = sql_has_special_word(stmt, &sql_text->value);
    if (!sql_dml_can_soft_parse(stmt, sql_text, special_word)) {
        OG_RETURN_IFERR(sql_parse_dml_directly(stmt, key_wid, sql_text));
    } else {
        OG_RETURN_IFERR(og_find_then_parse_dml(stmt, key_wid, sql_text, special_word));
    }
    stmt->context->has_ltt = (special_word & SQL_HAS_LTT);

    return OG_SUCCESS;
}

status_t sql_create_rowid_rs_column(sql_stmt_t *stmt, uint32 id, sql_table_type_t type, galist_t *list)
{
    rs_column_t *rs_column = NULL;

    OG_RETURN_IFERR(cm_galist_new(list, sizeof(rs_column_t), (pointer_t *)&rs_column));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(expr_tree_t), (void **)&rs_column->expr));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&rs_column->expr->root));
    rs_column->expr->owner = stmt->context;
    rs_column->type = RS_COL_CALC;

    if (type != NORMAL_TABLE) {
        rs_column->expr->root->size = sizeof(uint32);
        rs_column->expr->root->type = EXPR_NODE_CONST;
        rs_column->expr->root->datatype = OG_TYPE_INTEGER;
        rs_column->expr->root->value.type = OG_TYPE_INTEGER;
        rs_column->expr->root->value.v_int = 0;
    } else {
        rs_column->expr->root->size = ROWID_LENGTH;
        rs_column->expr->root->type = EXPR_NODE_RESERVED;
        rs_column->expr->root->datatype = OG_TYPE_STRING;
        rs_column->expr->root->value.type = OG_TYPE_INTEGER;
        rs_column->expr->root->value.v_rid.res_id = RES_WORD_ROWID;
        rs_column->expr->root->value.v_rid.ancestor = 0;
    }
    rs_column->size = rs_column->expr->root->size;
    rs_column->datatype = rs_column->expr->root->datatype;
    rs_column->expr->root->value.v_rid.tab_id = id;
    return OG_SUCCESS;
}

bool32 sql_check_equal_join_cond(join_cond_t *join_cond)
{
    for (uint32 i = 0; i < join_cond->cmp_nodes.count; i++) {
        cmp_node_t *cmp_node = (cmp_node_t *)cm_galist_get(&join_cond->cmp_nodes, i);
        if (cmp_node->left->root->type == EXPR_NODE_COLUMN && cmp_node->right->root->type == EXPR_NODE_COLUMN &&
            cmp_node->type == CMP_TYPE_EQUAL) {
            return OG_TRUE;
        }
    }

    return OG_FALSE;
}

/* Mark view set operands as table SELECTs, stopping at each query leaf. */
static void sql_set_view_select_node_type(select_node_t *node)
{
    if (node == NULL) {
        return;
    }
    if (node->type == SELECT_NODE_QUERY) {
        if (node->query != NULL && node->query->owner != NULL) {
            node->query->owner->type = SELECT_AS_TABLE;
        }
        return;
    }
    sql_set_view_select_node_type(node->left);
    sql_set_view_select_node_type(node->right);
}

static status_t bison_parse_view_query(sql_stmt_t *stmt, sql_text_t *sql, sql_select_t **select_ctx)
{
    /* Names in the stored definition are independent of the caller's PL variables. */
    void *saved_compiler = stmt->pl_compiler;
    stmt->pl_compiler = NULL;
    status_t status = raw_parser_internal(stmt, sql, (void **)select_ctx, OG_FALSE, OG_TRUE);
    stmt->pl_compiler = saved_compiler;
    return status;
}

status_t sql_parse_view_subselect(sql_stmt_t *stmt, text_t *sql, sql_select_t **select_ctx, source_location_t *loc)
{
    sql_text_t sql_text;
    sql_text_t saved_parser_text;
    bool32 saved_parser_text_valid;
    status_t status;

    sql_text.value = *sql;
    sql_text.loc = *loc;

    if (g_instance->sql.use_bison_parser && stmt->session->dbcompatibility == 'A') {
        OG_RETURN_IFERR(sql_stack_safe(stmt));
        /* Reparsed view text must retain the grammar's FOR UPDATE restriction. */
        OG_RETURN_IFERR(bison_parse_view_query(stmt, &sql_text, select_ctx));
        if (*select_ctx == NULL) {
            OG_SRC_THROW_ERROR(*loc, ERR_SQL_SYNTAX_ERROR, "SELECT expected in view definition");
            return OG_ERROR;
        }
        /* View definitions use table semantics, including each set operand. */
        (*select_ctx)->type = SELECT_AS_TABLE;
        sql_set_view_select_node_type((*select_ctx)->root);
        return OG_SUCCESS;
    }

    saved_parser_text = stmt->parser_text;
    saved_parser_text_valid = stmt->parser_text_valid;
    if (g_instance->sql.use_bison_parser) {
        stmt->parser_text = sql_text;
        stmt->parser_text_valid = OG_TRUE;
    }

    status = sql_create_select_context(stmt, &sql_text, SELECT_AS_TABLE, select_ctx);
    stmt->parser_text = saved_parser_text;
    stmt->parser_text_valid = saved_parser_text_valid;
    return status;
}

/*
 * sql_set_schema
 *
 * set the stmt schema info
 */
status_t sql_set_schema(sql_stmt_t *stmt, text_t *set_schema, uint32 set_schema_id, char *save_schema,
                        uint32 save_schema_maxlen, uint32 *save_schema_id)
{
    uint32 len;

    if (set_schema == NULL || set_schema->len == 0) {
        return OG_ERROR;
    }

    len = (uint32)strlen(stmt->session->curr_schema);
    if (len != 0) {
        MEMS_RETURN_IFERR(strncpy_s(save_schema, save_schema_maxlen, stmt->session->curr_schema, len));
    }
    *save_schema_id = stmt->session->curr_schema_id;

    if (set_schema->len != 0) {
        MEMS_RETURN_IFERR(memcpy_s(stmt->session->curr_schema, OG_NAME_BUFFER_SIZE, set_schema->str, set_schema->len));
    }
    stmt->session->curr_schema[set_schema->len] = '\0';
    stmt->session->curr_schema_id = set_schema_id;

    return OG_SUCCESS;
}

static bool32 sql_get_view_object_addr(object_address_t *depended, knl_dictionary_t *view_dc, text_t *name)
{
    depended->uid = view_dc->uid;
    depended->oid = view_dc->oid;
    depended->tid = OBJ_TYPE_VIEW;
    depended->scn = view_dc->chg_scn;
    if (name->len > 0) {
        MEMS_RETURN_IFERR(memcpy_s(depended->name, OG_NAME_BUFFER_SIZE, name->str, name->len));
    }

    depended->name[name->len] = '\0';

    return OG_TRUE;
}

/* update the dependency info of this view in sys_dependency table */
static void sql_update_view_dependencies(sql_stmt_t *stmt, knl_dictionary_t *view_dc, galist_t *ref_list,
                                         object_address_t depender, bool32 *is_valid)
{
    bool32 is_successed = OG_FALSE;
    knl_session_t *session = KNL_SESSION(stmt);

    do {
        if (knl_delete_dependency(session, view_dc->uid, (int64)view_dc->oid, (uint32)OBJ_TYPE_VIEW) != OG_SUCCESS) {
            is_successed = OG_FALSE;
            break;
        }

        if (stmt->context == NULL) {
            is_successed = OG_TRUE;
            break;
        }

        if (sql_alloc_mem(stmt->context, sizeof(galist_t), (void **)&ref_list) != OG_SUCCESS) {
            is_successed = OG_FALSE;
            break;
        }

        cm_galist_init(ref_list, stmt->context, sql_alloc_mem);
        if (sql_append_references(ref_list, stmt->context) == OG_SUCCESS &&
            knl_insert_dependency_list(session, &depender, ref_list) == OG_SUCCESS) {
            is_successed = OG_TRUE;
        }
    } while (OG_FALSE);

    if (is_successed) {
        knl_commit(session);
    } else {
        knl_rollback(session, NULL);
        *is_valid = OG_FALSE;
    }
}

bool32 sql_compile_view_sql(sql_stmt_t *stmt, knl_dictionary_t *view_dc, text_t *owner)
{
    uint32 large_page_id = OG_INVALID_ID32;
    source_location_t loc = { 1, 1 };
    saved_schema_t schema;
    text_t sub_sql;
    status_t status;
    bool32 is_successed = OG_FALSE;
    knl_session_t *session = KNL_SESSION(stmt);

    if (knl_get_view_sub_sql(session, view_dc, &sub_sql, &large_page_id) != OG_SUCCESS) {
        return OG_FALSE;
    }

    do {
        status = sql_switch_schema_by_uid(stmt, view_dc->uid, &schema);
        OG_BREAK_IF_ERROR(status);
        if (sql_parse(stmt, &sub_sql, &loc) == OG_SUCCESS) {
            is_successed = OG_TRUE;
        }
        sql_restore_schema(stmt, &schema);
    } while (0);

    if (large_page_id != OG_INVALID_ID32) {
        mpool_free_page(session->kernel->attr.large_pool, large_page_id);
    }
    return is_successed;
}

/*
 * sql_compile_view
 *
 * This function is used to recompile a view.
 */
static bool32 sql_compile_view(sql_stmt_t *stmt, text_t *owner, text_t *name, knl_dictionary_t *view_dc,
                               bool32 update_dep)
{
    bool32 is_valid;
    object_address_t depender;
    galist_t *ref_list = NULL;
    lex_t *lex_bak = NULL;

    if (!sql_get_view_object_addr(&depender, view_dc, name)) {
        return OG_FALSE;
    }

    OGSQL_SAVE_PARSER(stmt);
    if (pl_save_lex(stmt, &lex_bak) != OG_SUCCESS) {
        SQL_RESTORE_PARSER(stmt);
        return OG_FALSE;
    }
    bool8 disable_soft_parse = stmt->session->disable_soft_parse;
    stmt->is_explain = OG_FALSE;
    SET_STMT_CONTEXT(stmt, NULL);
    SET_STMT_PL_CONTEXT(stmt, NULL);
    stmt->session->disable_soft_parse = OG_TRUE;
    is_valid = sql_compile_view_sql(stmt, view_dc, owner);

    if (update_dep) {
        sql_update_view_dependencies(stmt, view_dc, ref_list, depender, &is_valid);
    }

    sql_release_context(stmt);

    pl_restore_lex(stmt, lex_bak);
    SQL_RESTORE_PARSER(stmt);
    stmt->session->disable_soft_parse = disable_soft_parse;
    return is_valid;
}

static object_status_t sql_check_synonym_object_valid(sql_stmt_t *stmt, text_t *owner_name, text_t *table_name,
                                                      object_address_t *p_obj)
{
    object_status_t obj_status = OBJ_STATUS_VALID;
    knl_dictionary_t dc;
    errno_t errcode;

    if (dc_open(KNL_SESSION(stmt), owner_name, table_name, &dc) != OG_SUCCESS) {
        return OBJ_STATUS_INVALID;
    }

    if (dc.type == DICT_TYPE_VIEW) {
        obj_status =
            sql_compile_view(stmt, owner_name, table_name, &dc, OG_FALSE) ? OBJ_STATUS_VALID : OBJ_STATUS_INVALID;
        cm_reset_error();
    } else {
        obj_status = OBJ_STATUS_VALID;
    }

    p_obj->uid = dc.uid;
    p_obj->oid = dc.oid;
    p_obj->scn = dc.chg_scn;
    p_obj->tid = knl_get_object_type(dc.type);
    errcode = memcpy_s(p_obj->name, OG_NAME_BUFFER_SIZE, table_name->str, table_name->len);
    if (errcode != EOK) {
        dc_close(&dc);
        OG_THROW_ERROR(ERR_SYSTEM_CALL, errcode);
        return OBJ_STATUS_INVALID;
    }
    p_obj->name[table_name->len] = '\0';

    dc_close(&dc);

    return obj_status;
}

static object_status_t sql_check_pl_synonym_object_valid(sql_stmt_t *stmt, text_t *owner_name, text_t *table_name,
                                                         object_address_t *obj_addr, object_type_t syn_type)
{
    object_status_t obj_status = OBJ_STATUS_VALID;
    pl_dc_t dc = { 0 };
    bool32 exist = OG_FALSE;
    var_udo_t var_udo;
    errno_t errcode;
    uint32 type;
    pl_dc_assist_t assist = { 0 };

    sql_init_udo(&var_udo);
    var_udo.name = *table_name;
    var_udo.user = *owner_name;

    type = pl_get_obj_type(syn_type);
    pl_dc_open_prepare(&assist, stmt, owner_name, table_name, type);
    if (pl_dc_open(&assist, &dc, &exist) != OG_SUCCESS || !exist) {
        return OBJ_STATUS_INVALID;
    }

    obj_addr->uid = dc.uid;
    obj_addr->oid = (uint64)dc.oid;
    obj_addr->scn = dc.entry->desc.chg_scn;
    obj_addr->tid = syn_type;
    errcode = memcpy_s(obj_addr->name, OG_NAME_BUFFER_SIZE, table_name->str, table_name->len);
    if (errcode != EOK) {
        pl_dc_close(&dc);
        OG_THROW_ERROR(ERR_SYSTEM_CALL, errcode);
        return OBJ_STATUS_INVALID;
    }
    obj_addr->name[table_name->len] = '\0';
    pl_dc_close(&dc);
    return obj_status;
}

static status_t sql_make_object_address(knl_cursor_t *cursor, object_address_t *d_obj, object_status_t *old_status)
{
    text_t tmp_text;

    *old_status = *(uint32 *)CURSOR_COLUMN_DATA(cursor, SYS_SYN_FLAG);
    d_obj->oid = (uint64)(*(uint32 *)CURSOR_COLUMN_DATA(cursor, SYS_SYN_OBJID));
    d_obj->scn = *(uint64 *)CURSOR_COLUMN_DATA(cursor, SYS_SYN_CHG_SCN);
    tmp_text.str = CURSOR_COLUMN_DATA(cursor, SYS_SYN_SYNONYM_NAME);
    tmp_text.len = CURSOR_COLUMN_SIZE(cursor, SYS_SYN_SYNONYM_NAME);
    errno_t err = memcpy_s(d_obj->name, OG_NAME_BUFFER_SIZE, tmp_text.str, tmp_text.len);
    if (err != EOK) {
        OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
        return OG_ERROR;
    }

    if (tmp_text.len >= OG_NAME_BUFFER_SIZE) {
        OG_THROW_ERROR(ERR_SOURCE_SIZE_TOO_LARGE_FMT, tmp_text.len, OG_NAME_BUFFER_SIZE - 1);
        return OG_ERROR;
    }
    d_obj->name[tmp_text.len] = '\0';
    return OG_SUCCESS;
}

static status_t sql_check_current_synonym(sql_stmt_t *stmt, knl_session_t *session, knl_cursor_t *cursor,
                                          bool32 compile_all, uint32 uid)
{
    object_address_t d_obj;
    object_address_t p_obj;
    object_status_t old_status;
    object_status_t new_status;
    char owner_buf[OG_NAME_BUFFER_SIZE];
    char object_buf[OG_NAME_BUFFER_SIZE];
    text_t table_name;
    text_t owner_name;

    d_obj.uid = uid;
    OG_RETURN_IFERR(sql_make_object_address(cursor, &d_obj, &old_status));
    owner_name.str = CURSOR_COLUMN_DATA(cursor, SYS_SYN_TABLE_OWNER);
    owner_name.len = CURSOR_COLUMN_SIZE(cursor, SYS_SYN_TABLE_OWNER);
    OG_RETURN_IFERR(cm_text2str(&owner_name, owner_buf, OG_NAME_BUFFER_SIZE));
    owner_name.str = owner_buf;
    table_name.str = CURSOR_COLUMN_DATA(cursor, SYS_SYN_TABLE_NAME);
    table_name.len = CURSOR_COLUMN_SIZE(cursor, SYS_SYN_TABLE_NAME);
    OG_RETURN_IFERR(cm_text2str(&table_name, object_buf, OG_NAME_BUFFER_SIZE));
    table_name.str = object_buf;
    object_type_t syn_type = *(uint32 *)CURSOR_COLUMN_DATA(cursor, SYS_SYN_TYPE);

    if (!compile_all && old_status == OBJ_STATUS_VALID) {
        return OG_SUCCESS;
    }
    /* check current synonym valid or not */
    if (IS_PL_SYN(syn_type)) {
        new_status = sql_check_pl_synonym_object_valid(stmt, &owner_name, &table_name, &p_obj, syn_type);
        d_obj.tid = OBJ_TYPE_PL_SYNONYM;
    } else {
        new_status = sql_check_synonym_object_valid(stmt, &owner_name, &table_name, &p_obj);
        d_obj.tid = OBJ_TYPE_SYNONYM;
    }

    if (knl_delete_dependency(session, d_obj.uid, (int64)d_obj.oid, d_obj.tid) != OG_SUCCESS) {
        return OG_SUCCESS;
    }
    if (new_status == OBJ_STATUS_VALID &&
        knl_insert_dependency((knl_handle_t *)session, &d_obj, &p_obj, 0) != OG_SUCCESS) {
        knl_rollback(session, NULL);
        return OG_SUCCESS;
    }
    if (old_status != new_status && sql_update_object_status(session, (obj_info_t *)&d_obj, new_status) != OG_SUCCESS) {
        knl_rollback(session, NULL);
        return OG_SUCCESS;
    }

    knl_commit(session);
    return OG_SUCCESS;
}

/*
 * sql_compile_synonym_by_user
 *
 * This function is used to recompile synonym and update the flag of this synonym.
 */
status_t sql_compile_synonym_by_user(sql_stmt_t *stmt, text_t *schema_name, bool32 compile_all)
{
    knl_cursor_t *cursor = NULL;
    uint32 uid;
    knl_session_t *session = KNL_SESSION(stmt);

    /* check the schema name invalid or not */
    if (!knl_get_user_id(KNL_SESSION(stmt), schema_name, &uid)) {
        OG_THROW_ERROR(ERR_USER_NOT_EXIST, T2S(schema_name));
        return OG_ERROR;
    }

    knl_set_session_scn(session, OG_INVALID_ID64);

    OGSQL_SAVE_STACK(stmt);

    if (sql_push_knl_cursor(session, &cursor) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_STACK_OVERFLOW);
        OGSQL_RESTORE_STACK(stmt);
        return OG_ERROR;
    }

    knl_open_sys_cursor(session, cursor, CURSOR_ACTION_SELECT, SYS_SYN_ID, 0);
    knl_init_index_scan(cursor, OG_FALSE);
    knl_set_scan_key(INDEX_DESC(cursor->index), &cursor->scan_range.l_key, OG_TYPE_INTEGER, (void *)&uid,
        sizeof(uint32), 0);
    knl_set_key_flag(&cursor->scan_range.l_key, SCAN_KEY_LEFT_INFINITE, 1);
    knl_set_scan_key(INDEX_DESC(cursor->index), &cursor->scan_range.r_key, OG_TYPE_INTEGER, (void *)&uid,
        sizeof(uint32), 0);
    knl_set_key_flag(&cursor->scan_range.r_key, SCAN_KEY_RIGHT_INFINITE, 1);

    while (1) {
        if (knl_fetch(session, cursor) != OG_SUCCESS) {
            OGSQL_RESTORE_STACK(stmt);
            return OG_ERROR;
        }
        if (cursor->eof) {
            break;
        }
        if (sql_check_current_synonym(stmt, session, cursor, compile_all, uid) != OG_SUCCESS) {
            OGSQL_RESTORE_STACK(stmt);
            return OG_ERROR;
        }
    }

    OGSQL_RESTORE_STACK(stmt);
    return OG_SUCCESS;
}

static status_t sql_recompile_view(sql_stmt_t *stmt, text_t *owner_name, text_t *view_name, object_status_t old_status)
{
    knl_dictionary_t dc;
    object_address_t obj;
    object_status_t new_status = OBJ_STATUS_INVALID;

    /* recompile view */
    if (dc_open(KNL_SESSION(stmt), owner_name, view_name, &dc) != OG_SUCCESS) {
        return OG_ERROR;
    }

    obj.uid = dc.uid;
    obj.oid = dc.oid;
    obj.tid = OBJ_TYPE_VIEW;
    obj.scn = KNL_GET_SCN(&KNL_SESSION(stmt)->kernel->min_scn);
    errno_t err = memcpy_s(obj.name, OG_NAME_BUFFER_SIZE, view_name->str, view_name->len);
    if (err != EOK) {
        dc_close(&dc);
        OG_THROW_ERROR(ERR_SYSTEM_CALL, err);
        return OG_ERROR;
    }

    obj.name[view_name->len] = '\0';

    if (OG_TRUE != sql_compile_view(stmt, owner_name, view_name, &dc, OG_TRUE)) {
        new_status = OBJ_STATUS_INVALID;
    } else {
        new_status = OBJ_STATUS_VALID;
    }

    dc_close(&dc);

    /* update the status of view */
    if (old_status != new_status) {
        OG_RETURN_IFERR(sql_update_object_status(KNL_SESSION(stmt), (obj_info_t *)&obj, new_status));
    }

    knl_commit(KNL_SESSION(stmt));

    return OG_SUCCESS;
}

/*
 * sql_compile_view_by_user
 *
 * This function is used to recompile view and update the status of this synonym.
 */
status_t sql_compile_view_by_user(sql_stmt_t *stmt, text_t *schema_name, bool32 compile_all)
{
    knl_cursor_t *cursor = NULL;
    uint32 uid;
    char object_buf[OG_NAME_BUFFER_SIZE];
    text_t view_name;
    knl_session_t *session = KNL_SESSION(stmt);

    /* check the schema name invalid or not */
    if (!knl_get_user_id(KNL_SESSION(stmt), schema_name, &uid)) {
        OG_THROW_ERROR(ERR_USER_NOT_EXIST, T2S(schema_name));
        return OG_ERROR;
    }

    knl_set_session_scn(session, OG_INVALID_ID64);

    CM_SAVE_STACK(session->stack);

    if (sql_push_knl_cursor(session, &cursor) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_STACK_OVERFLOW);
        CM_RESTORE_STACK(session->stack);
        return OG_ERROR;
    }

    knl_open_sys_cursor(session, cursor, CURSOR_ACTION_SELECT, SYS_VIEW_ID, 0);
    knl_init_index_scan(cursor, OG_FALSE);
    knl_set_scan_key(INDEX_DESC(cursor->index), &cursor->scan_range.l_key, OG_TYPE_INTEGER, (void *)&uid,
        sizeof(uint32), 0);
    knl_set_key_flag(&cursor->scan_range.l_key, SCAN_KEY_LEFT_INFINITE, 1);
    knl_set_scan_key(INDEX_DESC(cursor->index), &cursor->scan_range.r_key, OG_TYPE_INTEGER, (void *)&uid,
        sizeof(uint32), 0);
    knl_set_key_flag(&cursor->scan_range.r_key, SCAN_KEY_RIGHT_INFINITE, 1);

    if (knl_fetch(session, cursor) != OG_SUCCESS) {
        CM_RESTORE_STACK(session->stack);
        return OG_ERROR;
    }

    status_t status = OG_SUCCESS;
    while (!cursor->eof) {
        object_status_t old_status = *(uint32 *)CURSOR_COLUMN_DATA(cursor, SYS_VIEW_FLAG);
        view_name.str = CURSOR_COLUMN_DATA(cursor, SYS_VIEW_NAME);
        view_name.len = CURSOR_COLUMN_SIZE(cursor, SYS_VIEW_NAME);

        status = cm_text2str(&view_name, object_buf, OG_NAME_BUFFER_SIZE);
        OG_BREAK_IF_ERROR(status);
        view_name.str = object_buf;

        if (((compile_all == OG_FALSE && old_status != OBJ_STATUS_VALID) || compile_all == OG_TRUE) &&
            sql_recompile_view(stmt, schema_name, &view_name, old_status) != OG_SUCCESS) {
            cm_reset_error();
        }

        status = knl_fetch(session, cursor);
        OG_BREAK_IF_ERROR(status);
    }

    CM_RESTORE_STACK(session->stack);
    return status;
}

#ifdef __cplusplus
}
#endif

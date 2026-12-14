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

/* Create the A-mode limit item and record the FETCH mode, count expression and WITH TIES flag. */
static status_t bison_create_row_limit(sql_stmt_t *stmt, expr_tree_t *count, row_limit_fetch_mode_t mode,
    bool32 with_ties, limit_item_t **limit)
{
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(limit_item_t), (void **)limit));
    sql_init_limit_item(*limit);
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(row_limit_spec_t), (void **)&(*limit)->row_limit));
    (*limit)->count = count;
    (*limit)->row_limit->mode = mode;
    (*limit)->row_limit->with_ties = with_ties;
    return OG_SUCCESS;
}

void a_parser_init(base_yy_extra_type *yyext)
{
    parser_init(yyext);
}

static void a_base_yyerror(YYLTYPE * yylloc, core_yyscan_t yyscanner, const char *msg)
{
    base_yyerror(yylloc, yyscanner, msg);
}


#include "scan-backend.inc"
#undef SCANINC

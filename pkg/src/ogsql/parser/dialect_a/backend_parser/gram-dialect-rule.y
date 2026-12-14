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

stmtblock: DIALECT_A_FORMAT_SQL stmtmulti
            {
                og_yyget_extra(yyscanner)->parsetree = $2;
            }
        | BISON_PL_SOURCE DIALECT_A_FORMAT_SQL stored_pl_source
            {
                og_yyget_extra(yyscanner)->parsetree = $3;
            }
        ;

/* Preserve the clause separately from legacy LIMIT and defer expression verification. */
row_limit_clause:
            row_limit_offset_clause                    { $$ = $1; }
            | row_limit_fetch_clause                   { $$ = $1; }
            | row_limit_offset_clause row_limit_fetch_clause
                {
                    $2->offset = $1->offset;
                    $$ = $2;
                }
        ;

row_limit_offset_clause:
            OFFSET limit_expr row_limit_row_or_rows
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(bison_create_row_limit(stmt, NULL, ROW_LIMIT_FETCH_NONE, OG_FALSE, &$$));
                    $$->offset = $2;
                }
        ;

row_limit_fetch_clause:
            row_limit_fetch_head row_limit_row_or_rows row_limit_only_or_ties
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    expr_tree_t *count = NULL;
                    og_yyget_extra(yyscanner)->core_yy_extra.in_limit_expr = OG_FALSE;
                    BISON_ABORT_IFERR(sql_create_int_const_expr(stmt, &count, 1, @1.loc));
                    BISON_ABORT_IFERR(bison_create_row_limit(stmt, count, ROW_LIMIT_FETCH_ROWS, $3, &$$));
                }
            | row_limit_fetch_head a_expr row_limit_row_or_rows row_limit_only_or_ties
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    og_yyget_extra(yyscanner)->core_yy_extra.in_limit_expr = OG_FALSE;
                    BISON_ABORT_IFERR(bison_create_row_limit(stmt, $2, ROW_LIMIT_FETCH_ROWS, $4, &$$));
                }
            | row_limit_fetch_head a_expr PERCENT row_limit_row_or_rows row_limit_only_or_ties
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    og_yyget_extra(yyscanner)->core_yy_extra.in_limit_expr = OG_FALSE;
                    BISON_ABORT_IFERR(bison_create_row_limit(stmt, $2, ROW_LIMIT_FETCH_PERCENT, $5, &$$));
                }
        ;

row_limit_fetch_head:
            FETCH row_limit_first_or_next
                {
                    og_yyget_extra(yyscanner)->core_yy_extra.in_limit_expr = OG_TRUE;
                }
        ;

row_limit_first_or_next:
            FIRST_P
            | NEXT
        ;

row_limit_row_or_rows:
            ROW
            | ROWS
        ;

row_limit_only_or_ties:
            ONLY                                    { $$ = OG_FALSE; }
            | WITH TIES                             { $$ = OG_TRUE; }
        ;

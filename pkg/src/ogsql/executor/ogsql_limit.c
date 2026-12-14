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
#include "ogsql_limit.h"
#include "ogsql_select.h"
#include "ogsql_row_limit.h"

status_t sql_convert_limit_num(variant_t *var)
{
    switch (var->type) {
        case OG_TYPE_UINT32:
        case OG_TYPE_INTEGER:
            var->type = OG_TYPE_BIGINT;
            var->v_bigint = (int64)var->v_int;
            return OG_SUCCESS;

        case OG_TYPE_BIGINT:
            return OG_SUCCESS;

        case OG_TYPE_CHAR:
        case OG_TYPE_VARCHAR:
        case OG_TYPE_STRING:
            if (cm_text_to_dec(&var->v_text, &var->v_dec) != OG_SUCCESS) {
                return OG_ERROR;
            }

            if (!cm_dec_is_integer(&var->v_dec)) {
                OG_THROW_ERROR(ERR_MUST_BE_FIX_DATATYPE, "number for limit/offset clause", "integer or bigint");
                return OG_ERROR;
            }

            var->type = OG_TYPE_BIGINT;
            return cm_dec_to_int64(&var->v_dec, &var->v_bigint, ROUND_TRUNC);

        case OG_TYPE_REAL:
            if (cm_real_to_dec(var->v_real, &var->v_dec) != OG_SUCCESS) {
                return OG_ERROR;
            }
            // fall-through
        case OG_TYPE_NUMBER:
        case OG_TYPE_DECIMAL:
        case OG_TYPE_NUMBER2:
            if (!cm_dec_is_integer(&var->v_dec)) {
                OG_THROW_ERROR(ERR_MUST_BE_FIX_DATATYPE, "number for limit/offset clause", "integer or bigint");
                return OG_ERROR;
            }

            var->type = OG_TYPE_BIGINT;
            return cm_dec_to_int64(&var->v_dec, &var->v_bigint, ROUND_TRUNC);

        default:
            OG_THROW_ERROR(ERR_MUST_BE_FIX_DATATYPE, "number for limit/offset clause", "integer or bigint");
            return OG_ERROR;
    }
}

static status_t sql_get_limit_value(sql_stmt_t *stmt, plan_node_t *plan, variant_t *limit_count_var,
    variant_t *limit_offset_var)
{
    if (plan->limit.item.offset != NULL) {
        OG_RETURN_IFERR(sql_exec_expr(stmt, (expr_tree_t *)plan->limit.item.offset, limit_offset_var));
        if (limit_offset_var->is_null) {
            OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "offset must not be null");
            return OG_ERROR;
        }

        OG_RETURN_IFERR(sql_convert_limit_num(limit_offset_var));
        if (limit_offset_var->v_bigint < 0) {
            OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "offset must not be negative");
            return OG_ERROR;
        }
    }

    if (plan->limit.item.count != NULL) {
        OG_RETURN_IFERR(sql_exec_expr(stmt, (expr_tree_t *)plan->limit.item.count, limit_count_var));
        if (limit_count_var->is_null) {
            OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "limit must not be null");
            return OG_ERROR;
        }

        OG_RETURN_IFERR(sql_convert_limit_num(limit_count_var));

        if (limit_count_var->v_bigint < 0) {
            OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "limit must not be negative");
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

static status_t sql_init_limit_exec_data(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *plan_node,
    limit_data_t **limit_data, bool32 *finished)
{
    variant_t limit_offset_var;
    variant_t limit_count_var;
    OG_RETURN_IFERR(sql_get_limit_value(stmt, plan_node, &limit_count_var, &limit_offset_var));
    if (!plan_node->limit.calc_found_rows && plan_node->limit.item.count != NULL && limit_count_var.v_bigint == 0) {
        cursor->eof = OG_TRUE;
        *finished = OG_TRUE;
        return OG_SUCCESS;
    }
    if (*limit_data == NULL) {
        OG_RETURN_IFERR(vmc_alloc(&cursor->vmc, sizeof(limit_data_t), (void **)limit_data));
    }
    (*limit_data)->fetch_row_count = 0;
    (*limit_data)->limit_offset = 0;
    (*limit_data)->limit_count = OG_INVALID_ID64;

    if (plan_node->limit.item.offset != NULL) {
        (*limit_data)->limit_offset = limit_offset_var.v_bigint;
    }

    if (plan_node->limit.item.count != NULL) {
        (*limit_data)->limit_count = limit_count_var.v_bigint;
    }
    return OG_SUCCESS;
}

status_t sql_execute_select_limit(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *plan)
{
    if (plan->limit.row_limit != NULL) {
        return sql_execute_row_limit(stmt, cursor, plan);
    }
    if (cursor->is_open) {
        sql_close_cursor(stmt, cursor);
    }
    bool32 finished = OG_FALSE;
    OG_RETURN_IFERR(sql_init_limit_exec_data(stmt, cursor, plan, &cursor->exec_data.select_limit, &finished));
    if (finished) {
        return OG_SUCCESS;
    }
    return sql_execute_select_plan(stmt, cursor, plan->limit.next);
}

status_t sql_execute_query_limit(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *plan)
{
    if (plan->limit.row_limit != NULL) {
        return sql_execute_row_limit(stmt, cursor, plan);
    }
    bool32 finished = OG_FALSE;
    OG_RETURN_IFERR(sql_init_limit_exec_data(stmt, cursor, plan, &cursor->exec_data.query_limit, &finished));
    if (finished) {
        return OG_SUCCESS;
    }
    return sql_execute_query_plan(stmt, cursor, plan->limit.next);
}

/* Both LIMIT and OFFSET/FETCH count unread input through the existing fetch path. */
static status_t sql_fetch_limit_remaining(sql_stmt_t *stmt, sql_cursor_t *input, plan_node_t *next, uint64 *rows)
{
    bool32 eof = OG_FALSE;
    for (;;) {
        OGSQL_SAVE_STACK(stmt);
        status_t status = sql_fetch_cursor(stmt, input, next, &eof);
        OGSQL_RESTORE_STACK(stmt);
        OG_RETURN_IFERR(status);
        if (eof) {
            return OG_SUCCESS;
        }
        if (*rows == OG_INVALID_ID64) {
            OG_THROW_ERROR(ERR_TYPE_OVERFLOW, "LIMIT/OFFSET row counter");
            return OG_ERROR;
        }
        ++(*rows);
    }
}

/* Update FOUND_ROWS counters for OFFSET skips and rows excluded by FETCH, reusing the PERCENT count when available. */
static status_t sql_record_row_limit_found_rows(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *plan,
    uint64 previous_rows, bool32 eof)
{
    row_limit_ctx_t *ctx = cursor->row_limit_ctx;
    uint64 skipped = ctx->seen_rows - previous_rows - (eof ? 0 : 1);
    /* WITH TIES may read the first row of the next group. It is not an OFFSET skip. */
    if (eof && skipped != 0 && sql_compare_row_limit_uint64(&ctx->offset, ctx->seen_rows) < 0) {
        --skipped;
    }
    cursor->found_rows.offset_skipcount += skipped;
    uint64 total = ctx->seen_rows;
    if (eof) {
        if (ctx->spool.ready) {
            /* PERCENT already counted the complete input; do not read its spool again. */
            total = ctx->total_rows;
        } else if (!ctx->input_eof) {
            OG_RETURN_IFERR(SQL_CURSOR_PUSH(stmt, ctx->input_cursor));
            status_t status = sql_fetch_limit_remaining(stmt, ctx->input_cursor, plan->limit.next, &ctx->seen_rows);
            SQL_CURSOR_POP(stmt);
            OG_RETURN_IFERR(status);
            ctx->input_eof = OG_TRUE;
            total = ctx->seen_rows;
        }
    }
    cursor->found_rows.limit_skipcount = total - ctx->returned_rows - cursor->found_rows.offset_skipcount;
    return OG_SUCCESS;
}

status_t sql_fetch_limit(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *plan_node, bool32 *eof)
{
    if (plan_node->limit.row_limit != NULL) {
        uint64 previous_rows = cursor->row_limit_ctx->seen_rows;
        OG_RETURN_IFERR(sql_fetch_row_limit(stmt, cursor, plan_node, eof));
        if (plan_node->limit.calc_found_rows) {
            return sql_record_row_limit_found_rows(stmt, cursor, plan_node, previous_rows, *eof);
        }
        return OG_SUCCESS;
    }
    limit_data_t **limit_data =
        plan_node->type == PLAN_NODE_SELECT_LIMIT ? &cursor->exec_data.select_limit : &cursor->exec_data.query_limit;
    uint64 limit_offset;

    limit_offset = (*limit_data)->limit_offset;
    for (uint64 i = 0; i < limit_offset; ++i) {
        OGSQL_SAVE_STACK(stmt);
        if (sql_fetch_cursor(stmt, cursor, plan_node->limit.next, eof) != OG_SUCCESS) {
            OGSQL_RESTORE_STACK(stmt);
            return OG_ERROR;
        }
        OGSQL_RESTORE_STACK(stmt);
        if (*eof) {
            return OG_SUCCESS;
        }

        /* calculate the actually skipped row count due to limit offset.
        because for a table with 10 rows, clause "LIMIT 50, 5" will only skip 10 rows */
        if (plan_node->limit.calc_found_rows) {
            cursor->found_rows.offset_skipcount++;
        }
    }

    if (limit_offset > 0) {
        (*limit_data)->limit_offset = 0;
    }

    if ((*limit_data)->fetch_row_count == (*limit_data)->limit_count) {
        if (plan_node->limit.calc_found_rows) {
            OG_RETURN_IFERR(sql_fetch_limit_remaining(stmt, cursor, plan_node->limit.next,
                &cursor->found_rows.limit_skipcount));
        }
        *eof = OG_TRUE;
        return OG_SUCCESS;
    }

    OG_RETURN_IFERR(sql_fetch_cursor(stmt, cursor, plan_node->limit.next, eof));

    if (*eof) {
        return OG_SUCCESS;
    }

    (*limit_data)->fetch_row_count++;
    return OG_SUCCESS;
}

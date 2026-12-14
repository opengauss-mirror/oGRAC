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
#include "ogsql_row_limit.h"
#include "ogsql_select.h"
#include "ogsql_proj.h"
#include "ogsql_mtrl.h"
#include "ogsql_sort.h"
#include "knl_mtrl.h"

/* Enable peer grouping only when WITH TIES has ORDER BY keys to compare. */
static bool32 sql_row_limit_has_ties(const row_limit_ctx_t *ctx)
{
    return ctx->plan->item->row_limit->with_ties && ctx->plan->key_count != 0;
}

/* Increment a row-limit counter without allowing it to wrap. */
static status_t sql_row_limit_inc(uint64 *count)
{
    if (*count == OG_INVALID_ID64) {
        OG_THROW_ERROR(ERR_TYPE_OVERFLOW, "OFFSET/FETCH row counter");
        return OG_ERROR;
    }
    ++(*count);
    return OG_SUCCESS;
}

/* Allocate cursor-owned materialization type slots and initialize them to unknown. */
static status_t sql_alloc_row_limit_type_buf(sql_cursor_t *cursor, uint32 count, char **buf)
{
    uint32 size = PENDING_HEAD_SIZE + count * sizeof(og_type_t);
    OG_RETURN_IFERR(vmc_alloc(&cursor->vmc, size, (void **)buf));
    *(uint32 *)*buf = size;
    og_type_t *types = (og_type_t *)(*buf + PENDING_HEAD_SIZE);
    for (uint32 i = 0; i < count; ++i) {
        types[i] = OG_TYPE_UNKNOWN;
    }
    return OG_SUCCESS;
}

/* Evaluate OFFSET and FETCH once per execution and normalize the values for their respective modes. */
static status_t sql_eval_row_limit_params(sql_stmt_t *stmt, row_limit_ctx_t *ctx)
{
    variant_t value;
    const limit_item_t *item = ctx->plan->item;
    sql_row_limit_set_uint64(&ctx->offset, 0);
    /* Evaluate an explicit OFFSET; otherwise keep the default of zero. */
    if (item->offset != NULL) {
        OG_RETURN_IFERR(sql_exec_expr(stmt, (expr_tree_t *)item->offset, &value));
        OG_RETURN_IFERR(sql_normalize_row_limit_value(&value, ROW_LIMIT_NUM_OFFSET, &ctx->offset));
    }
    /* OFFSET without FETCH does not cap the number of returned rows. */
    if (item->row_limit->mode == ROW_LIMIT_FETCH_NONE) {
        ctx->fetch_amount.kind = ROW_LIMIT_ABSENT_FETCH;
        ctx->fetch.kind = ROW_LIMIT_ABSENT_FETCH;
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(sql_exec_expr(stmt, (expr_tree_t *)item->count, &value));
    /* Normalize fetch_amount by mode; PERCENT stays a percentage until the input is counted. */
    row_limit_num_role_t role = item->row_limit->mode == ROW_LIMIT_FETCH_PERCENT ? ROW_LIMIT_NUM_PERCENT :
        (sql_row_limit_has_ties(ctx) ? ROW_LIMIT_NUM_ROWS_TIES : ROW_LIMIT_NUM_ROWS_ONLY);
    OG_RETURN_IFERR(sql_normalize_row_limit_value(&value, role, &ctx->fetch_amount));
    ctx->fetch = ctx->fetch_amount;
    return OG_SUCCESS;
}

/* Create an owned spool segment and open it for writing with a runtime type buffer. */
static status_t sql_row_limit_open_mtrl_part(sql_stmt_t *stmt, sql_cursor_t *cursor,
    row_limit_mtrl_part_t *part, uint32 count)
{
    OG_RETURN_IFERR(sql_alloc_row_limit_type_buf(cursor, count, &part->resource.buf));
    OG_RETURN_IFERR(mtrl_create_segment(&stmt->mtrl, MTRL_SEGMENT_RS, NULL, &part->resource.sid));
    part->owns_segment = OG_TRUE;
    OG_RETURN_IFERR(mtrl_open_segment(&stmt->mtrl, part->resource.sid));
    part->write_open = OG_TRUE;
    return OG_SUCCESS;
}

/* Allocate a reader for one materialized result, dependency or key segment. */
static status_t sql_row_limit_open_reader(sql_stmt_t *stmt, sql_cursor_t *cursor,
    row_limit_mtrl_part_t *part, mtrl_cursor_t **reader)
{
    OG_RETURN_IFERR(vmc_alloc(&cursor->vmc, sizeof(mtrl_cursor_t), (void **)reader));
    MEMS_RETURN_IFERR(memset_s(*reader, sizeof(mtrl_cursor_t), 0, sizeof(mtrl_cursor_t)));
    (*reader)->sort.vmid = OG_INVALID_ID32;
    (*reader)->sort.last_vmid = OG_INVALID_ID32;
    (*reader)->rs_vmid = OG_INVALID_ID32;
    return mtrl_open_rs_cursor(&stmt->mtrl, part->resource.sid, *reader);
}

/* Materialize output values or expression dependencies; leave deferred outputs unevaluated. */
static status_t sql_row_limit_save_row(sql_stmt_t *stmt, row_limit_ctx_t *ctx, char *buf, bool32 deps)
{
    const row_limit_plan_t *plan = ctx->plan;
    row_limit_mtrl_part_t *part = deps ? &ctx->spool.deps : &ctx->spool.rows;
    uint32 count = deps ? plan->dependency_count : plan->output_count;
    row_assist_t ra;
    variant_t value;
    mtrl_rowid_t rid;
    row_init(&ra, buf, OG_MAX_ROW_SIZE, count);
    for (uint32 i = 0; i < count; ++i) {
        if (deps) {
            OG_RETURN_IFERR(sql_exec_expr_node(stmt, (expr_node_t *)plan->dependencies[i].capture_ref, &value));
        } else if (plan->outputs[i].mode == ROW_LIMIT_OUTPUT_DEFERRED) {
            value.type = plan->outputs[i].column->datatype;
            value.is_null = OG_TRUE;
        } else {
            OG_RETURN_IFERR(sql_get_rs_value(stmt, ctx->input_cursor, i, &value));
        }
        /* A NULL value has no array element metadata and must not set the pending type. */
        if (value.is_null) {
            OG_RETURN_IFERR(row_put_null(&ra));
            continue;
        }
        OG_RETURN_IFERR(sql_put_row_value(stmt, part->resource.buf, &ra, OG_TYPE_UNKNOWN, &value));
    }
    return mtrl_insert_row(&stmt->mtrl, part->resource.sid, buf, &rid);
}

/* Copy the current input row's already computed sort keys into the owned spool. */
static status_t sql_row_limit_save_key(sql_stmt_t *stmt, row_limit_ctx_t *ctx, char *buf)
{
    mtrl_row_t key;
    row_assist_t ra;
    mtrl_rowid_t rid;
    variant_t value;
    sql_cursor_t *input = ctx->input_cursor;
    key.data = input->mtrl.cursor.sort.row;
    cm_decode_row(key.data, key.offsets, key.lens, NULL);
    mtrl_row_assist_t source = { key.data, key.lens, key.offsets };
    row_init(&ra, buf, OG_MAX_ROW_SIZE, ctx->plan->key_count);
    for (uint32 i = 0; i < ctx->plan->key_count; ++i) {
        og_type_t type = ctx->plan->keys[i].cmp_type;
        if (!CM_IS_DATABASE_DATATYPE(type)) {
            type = ctx->plan->keys[i].value.typmod.datatype;
        }
        if (type == OG_TYPE_UNKNOWN) {
            type = ((og_type_t *)(input->mtrl.sort.buf + PENDING_HEAD_SIZE))[i];
        }
        OG_RETURN_IFERR(mtrl_get_column_value(&source, OG_FALSE, i, type, OG_FALSE, &value));
        OG_RETURN_IFERR(sql_put_row_value(stmt, ctx->spool.keys.resource.buf, &ra, OG_TYPE_UNKNOWN, &value));
    }
    return mtrl_insert_row(&stmt->mtrl, ctx->spool.keys.resource.sid, buf, &rid);
}

/* Save every required part of the current input row before counting it. */
static status_t sql_row_limit_save_current_row(sql_stmt_t *stmt, row_limit_ctx_t *ctx, char *buf)
{
    OG_RETURN_IFERR(sql_row_limit_save_row(stmt, ctx, buf, OG_FALSE));
    if (ctx->plan->dependency_count != 0) {
        OG_RETURN_IFERR(sql_row_limit_save_row(stmt, ctx, buf, OG_TRUE));
    }
    if (sql_row_limit_has_ties(ctx)) {
        OG_RETURN_IFERR(sql_row_limit_save_key(stmt, ctx, buf));
    }
    return sql_row_limit_inc(&ctx->total_rows);
}

/*
 * Count rows before OFFSET/FETCH and prepare the input for PERCENT readback.
 * Return if the input is already at EOF, or reuse the direct child sort's rows and actual count.
 * Otherwise, create spool segments for result rows and optional dependencies and WITH TIES keys.
 * Fetch each input row, save its records, and count it only after all required writes succeed.
 * Close the writers, then open readers if any rows were saved.
 */
static status_t sql_prepare_row_limit_percent_input(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *node)
{
    row_limit_ctx_t *ctx = cursor->row_limit_ctx;
    sql_cursor_t *input = ctx->input_cursor;
    plan_node_t *next = node->limit.next;
    /* An already empty input needs no spool. */
    if (input->eof) {
        ctx->input_eof = OG_TRUE;
        return OG_SUCCESS;
    }
    /* Sorting has already consumed the complete input. Its row count is actual,
     * not a cardinality estimate; retain its cursor and deferred projections. */
    if (next->type == PLAN_NODE_QUERY_SORT || next->type == PLAN_NODE_SELECT_SORT) {
        ctx->spool.borrowed_owner = input;
        ctx->total_rows = input->mtrl.cursor.sort.part.rows;
        ctx->spool.ready = OG_TRUE;
        return OG_SUCCESS;
    }

    /* Without a sort to reuse, create owned segments for the required data. */
    OG_RETURN_IFERR(sql_row_limit_open_mtrl_part(stmt, cursor, &ctx->spool.rows, ctx->plan->output_count));
    if (ctx->plan->dependency_count != 0) {
        OG_RETURN_IFERR(sql_row_limit_open_mtrl_part(stmt, cursor, &ctx->spool.deps, ctx->plan->dependency_count));
    }
    if (sql_row_limit_has_ties(ctx)) {
        OG_RETURN_IFERR(sql_row_limit_open_mtrl_part(stmt, cursor, &ctx->spool.keys, ctx->plan->key_count));
    }
    char *buf = NULL;
    OG_RETURN_IFERR(sql_push(stmt, OG_MAX_ROW_SIZE, (void **)&buf));
    OG_RETURN_IFERR(SQL_CURSOR_PUSH(stmt, input));
    status_t status = OG_SUCCESS;
    /* Save and count all input rows before applying OFFSET or FETCH. */
    for (;;) {
        OGSQL_SAVE_STACK(stmt);
        status = sql_fetch_cursor(stmt, input, next, &ctx->input_eof);
        if (status == OG_SUCCESS && !ctx->input_eof) {
            status = sql_row_limit_save_current_row(stmt, ctx, buf);
        }
        OGSQL_RESTORE_STACK(stmt);
        if (status != OG_SUCCESS || ctx->input_eof) {
            break;
        }
    }
    SQL_CURSOR_POP(stmt);
    OGSQL_POP(stmt);
    OG_RETURN_IFERR(status);
    /* Finish writing the owned segments before opening readback cursors. */
    mtrl_close_segment(&stmt->mtrl, ctx->spool.rows.resource.sid);
    ctx->spool.rows.write_open = OG_FALSE;
    if (ctx->spool.deps.write_open) {
        mtrl_close_segment(&stmt->mtrl, ctx->spool.deps.resource.sid);
        ctx->spool.deps.write_open = OG_FALSE;
    }
    if (ctx->spool.keys.write_open) {
        mtrl_close_segment(&stmt->mtrl, ctx->spool.keys.resource.sid);
        ctx->spool.keys.write_open = OG_FALSE;
    }
    if (ctx->total_rows != 0) {
        OG_RETURN_IFERR(sql_row_limit_open_reader(stmt, cursor, &ctx->spool.rows, &ctx->spool.row_reader));
        if (ctx->plan->dependency_count != 0) {
            OG_RETURN_IFERR(sql_row_limit_open_reader(stmt, cursor, &ctx->spool.deps, &ctx->spool.dep_reader));
        }
        if (sql_row_limit_has_ties(ctx)) {
            OG_RETURN_IFERR(sql_row_limit_open_reader(stmt, cursor, &ctx->spool.keys, &ctx->spool.key_reader));
        }
    }
    ctx->spool.ready = OG_TRUE;
    return OG_SUCCESS;
}

/* Open a child cursor and execute the plan below the row limit at its query or SELECT level. */
static status_t sql_row_limit_open_input(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *node)
{
    row_limit_ctx_t *ctx = cursor->row_limit_ctx;
    OG_RETURN_IFERR(sql_alloc_cursor(stmt, &ctx->input_cursor));
    sql_cursor_t *input = ctx->input_cursor;
    input->scn = cursor->scn;
    input->ancestor_ref = cursor->ancestor_ref;
    input->global_cached = cursor->global_cached;
    input->select_ctx = cursor->select_ctx;
    input->plan = cursor->plan;
    OG_RETURN_IFERR(SQL_CURSOR_PUSH(stmt, input));
    status_t status;
    if (ctx->plan->level == ROW_LIMIT_LEVEL_QUERY) {
        status = sql_open_query_cursor(stmt, input, ctx->plan->query);
        if (status == OG_SUCCESS) {
            status = sql_execute_query_plan(stmt, input, node->limit.next);
        }
    } else {
        status = sql_execute_select_plan(stmt, input, node->limit.next);
    }
    SQL_CURSOR_POP(stmt);
    if (status == OG_SUCCESS && (node->limit.next->type == PLAN_NODE_QUERY_SORT ||
        node->limit.next->type == PLAN_NODE_SELECT_SORT) && !input->eof &&
        input->mtrl.cursor.sort.part.rows >= OG_INVALID_ID32) {
        OG_THROW_ERROR(ERR_TYPE_OVERFLOW, "OFFSET/FETCH materialized sort capacity");
        return OG_ERROR;
    }
    return status;
}

/* Initialize one OFFSET/FETCH execution, including PERCENT materialization and the WITH TIES cutoff. */
status_t sql_execute_row_limit(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *node)
{
    /* Reset prior execution state and mark this cursor open for cleanup on errors. */
    sql_reset_row_limit(stmt, cursor);
    cursor->is_open = OG_TRUE;
    cursor->eof = OG_FALSE;
    cursor->query = node->limit.row_limit->query;
    cursor->select_ctx = node->limit.row_limit->select_ctx;
    cursor->columns = node->limit.row_limit->rs_columns;
    cursor->rownum = 0;
    sql_init_ssa_cursor_maps(cursor, OG_MAX_SUBSELECT_EXPRS);
    /* Allocate per-execution state; the spool segments do not exist yet. */
    row_limit_ctx_t *ctx = NULL;
    OG_RETURN_IFERR(vmc_alloc(&cursor->vmc, sizeof(row_limit_ctx_t), (void **)&ctx));
    MEMS_RETURN_IFERR(memset_s(ctx, sizeof(row_limit_ctx_t), 0, sizeof(row_limit_ctx_t)));
    ctx->plan = node->limit.row_limit;
    ctx->spool.rows.resource.sid = OG_INVALID_ID32;
    ctx->spool.deps.resource.sid = OG_INVALID_ID32;
    ctx->spool.keys.resource.sid = OG_INVALID_ID32;
    cursor->row_limit_ctx = ctx;
    /* Initialize the result cursor's type buffer with the output column types from the execution plan. */
    OG_RETURN_IFERR(sql_alloc_row_limit_type_buf(cursor, cursor->columns->count, &cursor->mtrl.rs.buf));
    og_type_t *types = (og_type_t *)(cursor->mtrl.rs.buf + PENDING_HEAD_SIZE);
    for (uint32 i = 0; i < cursor->columns->count; ++i) {
        types[i] = ((rs_column_t *)cm_galist_get(cursor->columns, i))->datatype;
    }
    OG_RETURN_IFERR(sql_eval_row_limit_params(stmt, ctx));
    /* NULL yields no rows; a nonpositive FETCH also yields none unless WITH TIES applies. */
    if (ctx->offset.kind == ROW_LIMIT_NULL_VALUE || ctx->fetch_amount.kind == ROW_LIMIT_NULL_VALUE ||
        (!sql_row_limit_has_ties(ctx) && sql_compare_row_limit_uint64(&ctx->fetch_amount, 0) <= 0)) {
        ctx->output_eof = OG_TRUE;
        if (node->limit.calc_found_rows) {
            /* Keep the result cursor fetchable so the common LIMIT path can count the input. */
            return sql_row_limit_open_input(stmt, cursor, node);
        }
        cursor->eof = OG_TRUE;
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(sql_row_limit_open_input(stmt, cursor, node));
    /* Convert PERCENT to a row count using the full input before OFFSET. */
    if (ctx->plan->exec_mode == ROW_LIMIT_EXEC_SPOOL) {
        OG_RETURN_IFERR(sql_prepare_row_limit_percent_input(stmt, cursor, node));
        OG_RETURN_IFERR(sql_calc_percent_count(ctx->total_rows, &ctx->fetch_amount, sql_row_limit_has_ties(ctx),
            &ctx->fetch));
    }
    /* Use a signed cutoff in input row positions for the later WITH TIES check. */
    if (sql_row_limit_has_ties(ctx)) {
        OG_RETURN_IFERR(sql_add_row_limit_values(&ctx->offset, &ctx->fetch, &ctx->cutoff));
    }
    return OG_SUCCESS;
}

/* Reference the materialization reader's current row without copying or owning its storage. */
static void sql_row_limit_record(mtrl_row_assist_t *row, mtrl_cursor_t *reader)
{
    row->data = reader->row.data;
    row->offsets = reader->row.offsets;
    row->lens = reader->row.lens;
}

/* Read the next candidate row from the input cursor or owned spool and set its output source. */
static status_t sql_row_limit_read(sql_stmt_t *stmt, row_limit_ctx_t *ctx, plan_node_t *node, bool32 *eof)
{
    if (ctx->spool.ready && ctx->spool.borrowed_owner == NULL) {
        /* An empty spool has no readers. */
        if (ctx->total_rows == 0) {
            *eof = OG_TRUE;
            return OG_SUCCESS;
        }
        OG_RETURN_IFERR(mtrl_fetch_rs(&stmt->mtrl, ctx->spool.row_reader, OG_TRUE));
        *eof = ctx->spool.row_reader->eof;
        if (*eof) {
            return OG_SUCCESS;
        }
        /* Reference the current result and advance optional readers in step with it. */
        sql_row_limit_record(&ctx->output.rows, ctx->spool.row_reader);
        ctx->output.row_type_buf = ctx->spool.rows.resource.buf;
        if (ctx->spool.dep_reader != NULL) {
            OG_RETURN_IFERR(mtrl_fetch_rs(&stmt->mtrl, ctx->spool.dep_reader, OG_TRUE));
            sql_row_limit_record(&ctx->output.deps, ctx->spool.dep_reader);
            ctx->output.dep_type_buf = ctx->spool.deps.resource.buf;
        }
        if (ctx->spool.key_reader != NULL) {
            OG_RETURN_IFERR(mtrl_fetch_rs(&stmt->mtrl, ctx->spool.key_reader, OG_TRUE));
            sql_row_limit_record(&ctx->output.keys, ctx->spool.key_reader);
            ctx->output.key_type_buf = ctx->spool.keys.resource.buf;
        }
        ctx->output.source = ROW_LIMIT_OUTPUT_SPOOL;
        return OG_SUCCESS;
    }
    /* Use the input cursor for streaming or reading a borrowed sort result. */
    OG_RETURN_IFERR(SQL_CURSOR_PUSH(stmt, ctx->input_cursor));
    status_t status = sql_fetch_cursor(stmt, ctx->input_cursor, node->limit.next, eof);
    SQL_CURSOR_POP(stmt);
    if (status == OG_SUCCESS) {
        ctx->input_eof = *eof;
    }
    ctx->output.source = ROW_LIMIT_OUTPUT_INPUT;
    return status;
}

/* Compare the full sort key with the previous row, track the current peer group and save the key. */
static status_t sql_capture_row_limit_key(sql_stmt_t *stmt, sql_cursor_t *cursor)
{
    row_limit_ctx_t *ctx = cursor->row_limit_ctx;
    row_limit_key_buffer_t *key = &ctx->peer_key;
    sql_cursor_t *input = ctx->input_cursor;
    char *data = ctx->output.source == ROW_LIMIT_OUTPUT_SPOOL ? ctx->output.keys.data :
        input->mtrl.cursor.sort.row;
    char *type_buf = ctx->output.source == ROW_LIMIT_OUTPUT_SPOOL ? ctx->output.key_type_buf : input->mtrl.sort.buf;
    uint32 count = ctx->plan->key_count;
    if (!key->valid) {
        key->capacity = OG_MAX_ROW_SIZE;
        OG_RETURN_IFERR(vmc_alloc(&cursor->vmc, key->capacity, (void **)&key->data));
    }
    /* Use the same typed comparison as physical sorting. Only user keys are
     * compared: the materialized row identifier is not a peer key. */
    mtrl_row_t current;
    mtrl_row_t previous;
    current.data = data;
    cm_decode_row(data, current.offsets, current.lens, NULL);
    bool32 changed = !key->valid;
    if (key->valid) {
        previous.data = key->data;
        cm_decode_row(previous.data, previous.offsets, previous.lens, NULL);
    }
    for (uint32 i = 0; i < count; ++i) {
        og_type_t type = ctx->plan->keys[i].cmp_type;
        if (!CM_IS_DATABASE_DATATYPE(type)) {
            type = ctx->plan->keys[i].value.typmod.datatype;
        }
        if (type == OG_TYPE_UNKNOWN && type_buf != NULL) {
            type = ((og_type_t *)(type_buf + PENDING_HEAD_SIZE))[i];
        }
        if (!changed && sql_sort_mtrl_rows(&previous, &current, i, type,
            (order_mode_t *)&ctx->plan->keys[i].sort_mode) != 0) {
            changed = OG_TRUE;
        }
    }
    if (changed) {
        ctx->peer_start_row = ctx->seen_rows;
    }
    uint32 size = ((row_head_t *)data)->size;
    MEMS_RETURN_IFERR(memcpy_s(key->data, key->capacity, data, size));
    key->valid = OG_TRUE;
    return OG_SUCCESS;
}

/* Skip OFFSET rows and expose the next row allowed by the FETCH count or WITH TIES cutoff. */
status_t sql_fetch_row_limit(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *node, bool32 *eof)
{
    row_limit_ctx_t *ctx = cursor->row_limit_ctx;
    ctx->output.valid = OG_FALSE;
    bool32 ties = sql_row_limit_has_ties(ctx);
    if (ctx->output_eof || (!ties && sql_compare_row_limit_uint64(&ctx->fetch, ctx->returned_rows) <= 0) ||
        (ties && sql_compare_row_limit_uint64(&ctx->cutoff, 1) < 0)) {
        *eof = OG_TRUE;
        ctx->output_eof = OG_TRUE;
        return OG_SUCCESS;
    }
    for (;;) {
        SQL_CHECK_SESSION_VALID_FOR_RETURN(stmt);
        OGSQL_SAVE_STACK(stmt);
        status_t status = sql_row_limit_read(stmt, ctx, node, eof);
        if (status == OG_SUCCESS && !*eof) {
            status = sql_row_limit_inc(&ctx->seen_rows);
            if (status == OG_SUCCESS && ties) {
                status = sql_capture_row_limit_key(stmt, cursor);
            }
        }
        OGSQL_RESTORE_STACK(stmt);
        if (status != OG_SUCCESS) {
            return status;
        }
        if (*eof) {
            ctx->output_eof = OG_TRUE;
            return OG_SUCCESS;
        }
        if (sql_compare_row_limit_uint64(&ctx->offset, ctx->seen_rows) >= 0) {
            continue;
        }
        if (ties && sql_compare_row_limit_uint64(&ctx->cutoff, ctx->peer_start_row) < 0) {
            ctx->output_eof = OG_TRUE;
            *eof = OG_TRUE;
            return OG_SUCCESS;
        }
        OG_RETURN_IFERR(sql_row_limit_inc(&ctx->returned_rows));
        ctx->output.valid = OG_TRUE;
        *eof = OG_FALSE;
        return OG_SUCCESS;
    }
}

/* Decode a saved output or dependency from its spool slot using the recorded runtime type. */
static status_t sql_get_row_limit_spool_value(row_limit_ctx_t *ctx, const row_limit_value_map_t *map,
    variant_t *value)
{
    mtrl_row_assist_t *row = map->owned_slot.kind == ROW_LIMIT_STORE_DEPS ? &ctx->output.deps : &ctx->output.rows;
    char *buf = map->owned_slot.kind == ROW_LIMIT_STORE_DEPS ? ctx->output.dep_type_buf : ctx->output.row_type_buf;
    uint32 id = map->owned_slot.column_id;
    og_type_t type = ((og_type_t *)(buf + PENDING_HEAD_SIZE))[id];
    /* An all-NULL slot has no runtime type. Prefer the declared type on readback. */
    if (type == OG_TYPE_UNKNOWN) {
        type = (map->typmod.datatype == OG_TYPE_UNKNOWN) ? OG_TYPE_VARCHAR : map->typmod.datatype;
    }
    return mtrl_get_column_value(row, OG_FALSE, id, type, map->typmod.is_array, value);
}

/* Look up a captured expression dependency in the current or ancestor cursor's active spool row. */
status_t sql_get_row_limit_dependency(sql_stmt_t *stmt, expr_node_t *node, variant_t *value, bool32 *found)
{
    *found = OG_FALSE;
    for (sql_cursor_t *cursor = OGSQL_CURR_CURSOR(stmt); cursor != NULL; cursor = cursor->ancestor_ref) {
        row_limit_ctx_t *ctx = cursor->row_limit_ctx;
        if (ctx == NULL || !ctx->output.valid || ctx->output.source != ROW_LIMIT_OUTPUT_SPOOL) {
            continue;
        }
        for (uint32 i = 0; i < ctx->plan->dependency_count; ++i) {
            if (ctx->plan->dependencies[i].ref == node) {
                *found = OG_TRUE;
                return sql_get_row_limit_spool_value(ctx, &ctx->plan->dependencies[i].value, value);
            }
        }
    }
    return OG_SUCCESS;
}

/* Return a current output column by forwarding to the input, reading the spool or evaluating it on demand. */
status_t sql_get_row_limit_output_value(sql_stmt_t *stmt, sql_cursor_t *cursor, uint32 id, variant_t *value)
{
    row_limit_ctx_t *ctx = cursor->row_limit_ctx;
    const row_limit_output_desc_t *output = &ctx->plan->outputs[id];
    /* Without a current output row, return a NULL of the requested column's type. */
    if (!ctx->output.valid) {
        value->type = output->column->datatype;
        value->is_null = OG_TRUE;
        return OG_SUCCESS;
    }
    /* Read streamed rows and borrowed sort results through the input cursor. */
    if (ctx->output.source == ROW_LIMIT_OUTPUT_INPUT) {
        return sql_get_rs_value(stmt, ctx->input_cursor, id, value);
    }
    /* Read the saved value from the spool without evaluating the expression again. */
    if (output->mode == ROW_LIMIT_OUTPUT_SAVED) {
        return sql_get_row_limit_spool_value(ctx, &output->value, value);
    }
    /* Use the result cursor so the deferred expression can read this row's saved dependencies. */
    OG_RETURN_IFERR(SQL_CURSOR_PUSH(stmt, cursor));
    status_t status = sql_exec_expr(stmt, output->column->expr, value);
    SQL_CURSOR_POP(stmt);
    return status;
}

/* Resolve a base column through the active input cursor or its captured spool dependency. */
status_t sql_get_row_limit_column(sql_stmt_t *stmt, sql_cursor_t *cursor, var_column_t *column,
    variant_t *value, bool32 *found)
{
    row_limit_ctx_t *ctx = cursor->row_limit_ctx;
    *found = OG_FALSE;
    if (ctx == NULL || !ctx->output.valid) {
        return OG_SUCCESS;
    }
    if (ctx->output.source == ROW_LIMIT_OUTPUT_INPUT) {
        var_column_t local = *column;
        local.ancestor = 0;
        OG_RETURN_IFERR(SQL_CURSOR_PUSH(stmt, ctx->input_cursor));
        status_t status = sql_get_table_value(stmt, &local, value);
        SQL_CURSOR_POP(stmt);
        *found = OG_TRUE;
        return status;
    }
    for (uint32 i = 0; i < ctx->plan->dependency_count; ++i) {
        const expr_node_t *ref = ctx->plan->dependencies[i].capture_ref;
        if ((ref->type == EXPR_NODE_COLUMN || ref->type == EXPR_NODE_DIRECT_COLUMN) &&
            ref->value.v_col.tab == column->tab && ref->value.v_col.col == column->col &&
            ref->value.v_col.ss_start == column->ss_start && ref->value.v_col.ss_end == column->ss_end &&
            ref->unary == UNARY_OPER_NONE && ref->value.v_col.ancestor == 0) {
            *found = OG_TRUE;
            return sql_get_row_limit_spool_value(ctx, &ctx->plan->dependencies[i].value, value);
        }
    }
    OG_THROW_ERROR(ERR_ASSERT_ERROR, "OFFSET/FETCH column dependency is missing");
    return OG_ERROR;
}

/* Close the spool reader and writer and release the segment only if this part owns it. */
static void sql_row_limit_close_mtrl_part(sql_stmt_t *stmt, row_limit_mtrl_part_t *part, mtrl_cursor_t *reader)
{
    if (reader != NULL) {
        mtrl_close_cursor(&stmt->mtrl, reader);
    }
    if (part->write_open) {
        mtrl_close_segment(&stmt->mtrl, part->resource.sid);
        part->write_open = OG_FALSE;
    }
    if (part->owns_segment) {
        mtrl_release_segment(&stmt->mtrl, part->resource.sid);
        part->owns_segment = OG_FALSE;
        part->resource.sid = OG_INVALID_ID32;
    }
}

/* Detach the row-limit context and release its spool and input cursor, which owns any borrowed sort storage. */
void sql_close_row_limit(sql_stmt_t *stmt, sql_cursor_t *cursor)
{
    row_limit_ctx_t *ctx = cursor->row_limit_ctx;
    if (ctx == NULL) {
        return;
    }
    cursor->row_limit_ctx = NULL;
    ctx->output.valid = OG_FALSE;
    sql_row_limit_close_mtrl_part(stmt, &ctx->spool.rows, ctx->spool.row_reader);
    sql_row_limit_close_mtrl_part(stmt, &ctx->spool.deps, ctx->spool.dep_reader);
    sql_row_limit_close_mtrl_part(stmt, &ctx->spool.keys, ctx->spool.key_reader);
    if (ctx->input_cursor != NULL) {
        sql_free_cursor(stmt, ctx->input_cursor);
        ctx->input_cursor = NULL;
    }
}

/* Close prior cursor state through the common cleanup path before starting another execution. */
void sql_reset_row_limit(sql_stmt_t *stmt, sql_cursor_t *cursor)
{
    if (cursor->is_open || cursor->row_limit_ctx != NULL) {
        sql_close_cursor(stmt, cursor);
    }
}

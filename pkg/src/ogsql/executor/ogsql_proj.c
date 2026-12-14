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
#include "ogsql_proj.h"
#include "ogsql_scan.h"
#include "srv_instance.h"
#include "pl_executor.h"
#include "ogsql_row_limit.h"


static status_t sql_get_rs_table_val(sql_stmt_t *stmt, rs_column_t *rs_col, variant_t *value)
{
    return sql_get_table_value(stmt, &rs_col->v_col, value);
}

static status_t sql_get_rs_expr_val(sql_stmt_t *stmt, rs_column_t *rs_col, variant_t *value)
{
    return sql_exec_expr(stmt, rs_col->expr, value);
}

typedef status_t (*sql_get_rs_val_t)(sql_stmt_t *stmt, rs_column_t *rs_col, variant_t *value);

// function index match 'rs_column_type_t'
static sql_get_rs_val_t g_rs_val_func[] = { NULL, sql_get_rs_expr_val, sql_get_rs_table_val };

og_type_t sql_make_pending_column_def(sql_stmt_t *stmt, char *pending_buf, og_type_t type, uint32 col_id,
    variant_t *value)
{
    uint32 count;
    og_type_t *types = NULL;

    if (pending_buf == NULL) {
        return OG_TYPE_VARCHAR;
    }

    count = (*(uint32 *)pending_buf - PENDING_HEAD_SIZE) / sizeof(og_type_t);
    if (col_id >= count) {
        return OG_TYPE_VARCHAR;
    }

    types = (og_type_t *)(pending_buf + PENDING_HEAD_SIZE);
    if (types[col_id] == OG_TYPE_UNKNOWN) {
        types[col_id] = (value->type == OG_TYPE_UNKNOWN) ? OG_TYPE_VARCHAR : value->type;
        if (types[col_id] == OG_TYPE_ARRAY) {
            types[col_id] = value->v_array.type;
        }
    }

    return types[col_id];
}

static status_t sql_send_value_type(sql_stmt_t *stmt, variant_t *value)
{
    switch (value->type) {
        case OG_TYPE_UINT32:
            return my_sender(stmt)->send_column_uint32(stmt, VALUE(uint32, value));

        case OG_TYPE_INTEGER:
            return my_sender(stmt)->send_column_int32(stmt, VALUE(int32, value));

        case OG_TYPE_BIGINT:
            return my_sender(stmt)->send_column_int64(stmt, VALUE(int64, value));

        case OG_TYPE_REAL:
            return my_sender(stmt)->send_column_real(stmt, VALUE(double, value));

        case OG_TYPE_DATE:
            return my_sender(stmt)->send_column_date(stmt, VALUE(date_t, value));

        case OG_TYPE_TIMESTAMP:
        case OG_TYPE_TIMESTAMP_TZ_FAKE:
            return my_sender(stmt)->send_column_ts(stmt, VALUE(date_t, value));

        case OG_TYPE_TIMESTAMP_LTZ:
            return my_sender(stmt)->send_column_tsltz(stmt, VALUE(timestamp_ltz_t, value));

        case OG_TYPE_TIMESTAMP_TZ:
            return my_sender(stmt)->send_column_tstz(stmt, VALUE_PTR(timestamp_tz_t, value));

        case OG_TYPE_CHAR:
        case OG_TYPE_VARCHAR:
        case OG_TYPE_STRING:
            return my_sender(stmt)->send_column_text(stmt, VALUE_PTR(text_t, value));

        case OG_TYPE_CLOB:
        case OG_TYPE_IMAGE:
            return my_sender(stmt)->send_column_clob(stmt, VALUE_PTR(var_lob_t, value));

        case OG_TYPE_BLOB:
            return my_sender(stmt)->send_column_blob(stmt, VALUE_PTR(var_lob_t, value));

        case OG_TYPE_BINARY:
        case OG_TYPE_VARBINARY:
            return my_sender(stmt)->send_column_bin(stmt, VALUE_PTR(binary_t, value));
        case OG_TYPE_RAW:
            return my_sender(stmt)->send_column_raw(stmt, VALUE_PTR(binary_t, value));

        case OG_TYPE_NUMBER:
        case OG_TYPE_DECIMAL:
            return my_sender(stmt)->send_column_decimal(stmt, VALUE_PTR(dec8_t, value));
        case OG_TYPE_NUMBER2:
            return my_sender(stmt)->send_column_decimal2(stmt, VALUE_PTR(dec8_t, value));

        case OG_TYPE_BOOLEAN:
            return my_sender(stmt)->send_column_bool(stmt, VALUE(bool32, value));

        case OG_TYPE_INTERVAL_YM:
            return my_sender(stmt)->send_column_ymitvl(stmt, VALUE(interval_ym_t, value));

        case OG_TYPE_INTERVAL_DS:
            return my_sender(stmt)->send_column_dsitvl(stmt, VALUE(interval_ds_t, value));

        case OG_TYPE_CURSOR:
            return my_sender(stmt)->send_column_null(stmt, OG_TYPE_CURSOR);

        case OG_TYPE_ARRAY:
            return my_sender(stmt)->send_column_array(stmt, VALUE_PTR(var_array_t, value));

        default:
            break;
    }
    return OG_SUCCESS;
}

status_t sql_send_value(sql_stmt_t *stmt, char *pending_buf, og_type_t temp_type, typmode_t *typmod, variant_t *value)
{
    // try make pending column definition when project column
    og_type_t type = temp_type;
    if (type == OG_TYPE_UNKNOWN) {
        type = sql_make_pending_column_def(stmt, pending_buf, type, stmt->ra.col_id, value);
    }

    if (value->is_null) {
        return my_sender(stmt)->send_column_null(stmt, (uint32)type);
    }

    if ((value->type != type) && (my_sender(stmt) != sql_get_pl_sender())) {
        if (typmod->is_array == OG_TRUE) {
            if (typmod->datatype != OG_TYPE_UNKNOWN) {
                OG_RETURN_IFERR(sql_convert_to_array(stmt, value, typmod, OG_FALSE));
            }
        } else {
            OG_RETURN_IFERR(sql_convert_variant(stmt, value, type));
        }
    }

    return sql_send_value_type(stmt, value);
}

status_t sql_send_column(sql_stmt_t *stmt, sql_cursor_t *cursor, rs_column_t *rs_col, variant_t *value)
{
    sql_table_cursor_t *tab_cursor = NULL;

    cursor = OGSQL_CURR_CURSOR(stmt);

    tab_cursor = &cursor->tables[rs_col->v_col.tab];

    if (OG_IS_SUBSELECT_TABLE(tab_cursor->table->type)) {
        return sql_get_col_rs_value(stmt, tab_cursor->sql_cur, rs_col->v_col.col, &rs_col->v_col, value);
    } else {
        return sql_get_ddm_kernel_value(stmt, tab_cursor->table, tab_cursor->knl_cur, &rs_col->v_col, value);
    }
}

/* Register and notify the client of an evaluated REF CURSOR result without evaluating the expression again. */
static status_t sql_send_ref_cursor_result(sql_stmt_t *stmt, variant_t *value)
{
    sql_stmt_t *sub_stmt = NULL;

    /* If the return type is cursor, send the cursor id to client. */
    if (value->type == OG_TYPE_CURSOR) {
        sub_stmt = ple_ref_cursor_get(stmt, (pl_cursor_slot_t *)value->v_cursor.ref_cursor);
        if (sub_stmt == NULL || (sub_stmt->cursor_info.has_fetched && sub_stmt->eof)) {
            OG_THROW_ERROR(ERR_INVALID_CURSOR);
            return OG_ERROR;
        }
        sub_stmt->cursor_info.is_returned = OG_TRUE;
        sub_stmt->cursor_info.rrs_sn = stmt->session->rrs_sn;
        sub_stmt->is_sub_stmt = OG_FALSE;
        OG_RETURN_IFERR(g_instance->sql.pl_sender.send_return_result(stmt, sub_stmt->id));
    }

    return OG_SUCCESS;
}

status_t sql_send_calc_column(sql_stmt_t *stmt, rs_column_t *rs_col, variant_t *value)
{
    value->is_null = OG_TRUE;
    OG_RETURN_IFERR(sql_exec_expr(stmt, rs_col->expr, value));
    return sql_send_ref_cursor_result(stmt, value);
}

static void sql_free_array_vm_list(sql_stmt_t *stmt, sql_cursor_t *cursor)
{
    for (uint32 i = 0; i < cursor->columns->count; i++) {
        if (stmt->vm_lob_ids[i].entry_vmid == OG_INVALID_ID32) {
            break;
        }
        sql_free_array_vm(stmt, stmt->vm_lob_ids[i].entry_vmid, stmt->vm_lob_ids[i].last_vmid);
    }
    stmt->vm_lob_ids = NULL;
}

status_t sql_send_row(sql_stmt_t *stmt, sql_cursor_t *cursor, bool32 *is_full)
{
    uint32 i;
    rs_column_t *rs_column = NULL;
    vm_lob_id_t *vm_lob_ids = NULL;
    variant_t value;

    sql_cursor_t *tmp_cursor = sql_get_proj_cursor(cursor);
    uint32 mem_size = sizeof(vm_lob_id_t) * tmp_cursor->columns->count;

    OG_RETURN_IFERR(sql_push(stmt, mem_size, (void **)&vm_lob_ids));
    MEMS_RETURN_IFERR(memset_s(vm_lob_ids, mem_size, 0xFF, mem_size));
    stmt->vm_lob_ids = vm_lob_ids;

    SQL_CURSOR_PUSH(stmt, tmp_cursor);

    OG_RETURN_IFERR(my_sender(stmt)->send_row_begin(stmt, tmp_cursor->columns->count));

    for (i = 0; i < tmp_cursor->columns->count; i++) {
        rs_column = (rs_column_t *)cm_galist_get(tmp_cursor->columns, i);
        if (tmp_cursor->row_limit_ctx != NULL) {
            OG_RETURN_IFERR(sql_get_row_limit_output_value(stmt, tmp_cursor, i, &value));
            OG_RETURN_IFERR(sql_send_ref_cursor_result(stmt, &value));
        } else if (rs_column->type == RS_COL_COLUMN) {
            OG_RETURN_IFERR(sql_send_column(stmt, tmp_cursor, rs_column, &value));
        } else {
            OG_RETURN_IFERR(sql_send_calc_column(stmt, rs_column, &value));
        }

        OG_RETURN_IFERR(sql_send_value(stmt, tmp_cursor->mtrl.rs.buf, rs_column->datatype, &rs_column->typmod, &value));
    }

    SQL_CURSOR_POP(stmt);

    OG_RETURN_IFERR(my_sender(stmt)->send_row_end(stmt, is_full));
    sql_inc_rows(stmt, cursor);
    sql_free_array_vm_list(stmt, tmp_cursor);
    OGSQL_POP(stmt);
    return OG_SUCCESS;
}

status_t sql_send_ori_row(sql_stmt_t *stmt, sql_cursor_t *cursor, bool32 *is_full)
{
    sql_table_cursor_t *tab_cursor = &cursor->tables[0];
    sql_table_t *sql_table = tab_cursor->table;
    knl_cursor_t *knl_cur = tab_cursor->knl_cur;

    if (sql_table->has_hidden_columns || IS_INDEX_ONLY_SCAN(knl_cur) || knl_cur->row->is_csf || sql_is_pl_exec(stmt)) {
        return sql_send_row(stmt, cursor, is_full);
    }

    char *pack_buffer = NULL;
    uint32 ack_offset;
    uint32 row_size = cm_get_row_size((char *)(knl_cur->row));
    cs_packet_t *send_pack = stmt->session->send_pack;

    OG_RETURN_IFERR(cs_reserve_space(send_pack, row_size, &ack_offset));
    pack_buffer = (char *)CS_RESERVE_ADDR(send_pack, ack_offset);

    MEMS_RETURN_IFERR(memcpy_s(pack_buffer, OG_MAX_ROW_SIZE, knl_cur->row, row_size));

    *is_full = sql_send_check_is_full(stmt);
    stmt->session->stat.fetched_rows++;

    sql_inc_rows(stmt, cursor);

    return OG_SUCCESS;
}

status_t sql_send_return_row(sql_stmt_t *stmt, galist_t *ret_columns, bool8 gen_null)
{
    uint32 i;
    query_column_t *ret_col = NULL;
    variant_t value;
    bool32 is_full = OG_FALSE;

    if (stmt->plsql_mode != PLSQL_STATIC && stmt->plsql_mode != PLSQL_DYNSQL) {
        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "unexpected returning columns occurs");
        return OG_ERROR;
    }

    pl_executor_t *exec = (pl_executor_t *)stmt->pl_exec;
    pl_line_sql_t *sql = (pl_line_sql_t *)exec->curr_line;
    pl_into_t *into = &sql->into;

    if (into->is_bulk == OG_FALSE && stmt->batch_rows > 0) {
        OG_THROW_ERROR(ERR_INVALID_OPERATION, ", exact fetch returns more than requested number of rows");
        return OG_ERROR;
    }

    if (into->is_bulk && gen_null) {
        return OG_SUCCESS;
    }

    OG_RETURN_IFERR(my_sender(stmt)->send_row_begin(stmt, ret_columns->count));

    for (i = 0; i < ret_columns->count; i++) {
        ret_col = (query_column_t *)cm_galist_get(ret_columns, i);
        if (gen_null) {
            value.type = ret_col->expr->root->datatype;
            value.is_null = OG_TRUE;
        } else {
            OG_RETURN_IFERR(sql_exec_expr(stmt, ret_col->expr, &value));
        }
        OG_RETURN_IFERR(my_sender(stmt)->send_return_value(stmt, ret_col->expr->root->datatype,
            &ret_col->expr->root->typmod, &value));
    }

    OG_RETURN_IFERR(my_sender(stmt)->send_row_end(stmt, &is_full));
    stmt->batch_rows++;

    return OG_SUCCESS;
}

/*
 * NOTES: return generated keys can't beyond packet size(64K), one generated key occupy 16B.
 * It has 2 problems:
 * 1)if insert .. select .. occurs many rows, response packet can't store all generated keys, it will discard left keys;
 * 2)if insert .. values .. execute batch, when one batch bind param less than 16B,
 * the response packet will alse have no enough space to store all generated keys;
 * example: insert into t1 (f_int2) values (?); the bind params occupy the whole request packet,
 * then the reponse packet will have no
 * enough space to store generated keys.
 *
 * need to materialize generated keys (can't sort) to resolve these two problems!
 */
status_t sql_send_generated_key_row(sql_stmt_t *stmt, int64 *serial_val)
{
    if (!stmt->return_generated_key) {
        return OG_SUCCESS;
    }

    if (stmt->context->type != OGSQL_TYPE_INSERT && stmt->context->type != OGSQL_TYPE_MERGE) {
        return OG_SUCCESS;
    }

    bool32 is_full = sql_send_check_is_full(stmt);
    bool32 is_full_tmp = OG_FALSE;
    if (!is_full) {
        OG_RETURN_IFERR(my_sender(stmt)->send_row_begin(stmt, 1));
        variant_t var;
        var.is_null = OG_FALSE;
        var.type = OG_TYPE_BIGINT;
        var.v_bigint = *serial_val;
        typmode_t typmod = {
            .is_array = 0
        };
        OG_RETURN_IFERR(sql_send_value(stmt, NULL, OG_TYPE_BIGINT, &typmod, &var));
        OG_RETURN_IFERR(my_sender(stmt)->send_row_end(stmt, &is_full_tmp));
        stmt->batch_rows++;
        return OG_SUCCESS;
    }

    return OG_SUCCESS;
}

status_t sql_get_rs_value(sql_stmt_t *stmt, sql_cursor_t *cursor, uint32 id, variant_t *value)
{
    if (cursor->row_limit_ctx != NULL) {
        return sql_get_row_limit_output_value(stmt, cursor, id, value);
    }
    status_t status;
    rs_column_t *rs_col = NULL;

    /* get value from par cursor */
    cursor = sql_get_proj_cursor(cursor);
    if (cursor->eof) {
        // when cursor is eof, cursor->columns perhaps is NULL.
        if (cursor->columns != NULL) {
            rs_col = (rs_column_t *)cm_galist_get(cursor->columns, id);
        }

        value->type = (rs_col != NULL && rs_col->datatype != OG_TYPE_UNKNOWN) ? rs_col->datatype : OG_TYPE_STRING;
        value->is_null = OG_TRUE;
        return OG_SUCCESS;
    }

    OG_RETURN_IFERR(SQL_CURSOR_PUSH(stmt, cursor));
    rs_col = (rs_column_t *)cm_galist_get(cursor->columns, id);
    status = g_rs_val_func[rs_col->type](stmt, rs_col, value);
    SQL_CURSOR_POP(stmt);

    return status;
}

/*
 * Outer reference is one element of an array column projected by the child.
 * Fetch that element from the child column. The whole-array path copies the array onto
 * 128KB VM pages and keeps them on the statement exec list until sql_send_row. HASH GROUP
 * and CUBE hold every input row until grouping finishes, so each small array keeps one or
 * two full pages. sql_get_element_from_knl_lob releases its private copy before returning.
 *
 * A redacted column is excluded. Its policy replaces the whole column value, and the
 * original path applies the subscript to that masked array. Fetching the element first
 * lets the policy overwrite the result and skips that subscript.
 */
static bool32 sql_can_fetch_child_array_element(sql_cursor_t *cursor, uint16 col, var_column_t *v_col)
{
    rs_column_t *rs_col = NULL;

    /* OFFSET/FETCH owns the output source; its saved row must be read through sql_get_rs_value. */
    if (cursor->row_limit_ctx != NULL || !VAR_COL_IS_ARRAY_ELEMENT(v_col) || cursor->eof ||
        cursor->columns == NULL || col >= cursor->columns->count) {
        return OG_FALSE;
    }

    rs_col = (rs_column_t *)cm_galist_get(cursor->columns, col);
    return (bool32)(rs_col->type == RS_COL_COLUMN && rs_col->v_col.is_array && !rs_col->v_col.is_ddm_col &&
        VAR_COL_IS_ARRAY_ALL(&rs_col->v_col));
}

static status_t sql_fetch_child_array_element(sql_stmt_t *stmt, sql_cursor_t *cursor, uint16 col, var_column_t *v_col,
    variant_t *value)
{
    rs_column_t *rs_col = (rs_column_t *)cm_galist_get(cursor->columns, col);
    var_column_t elem_col = rs_col->v_col;
    status_t status;

    elem_col.ss_start = v_col->ss_start;
    elem_col.ss_end = v_col->ss_end;
    elem_col.datatype = v_col->datatype;

    OG_RETURN_IFERR(SQL_CURSOR_PUSH(stmt, cursor));
    status = sql_get_table_value(stmt, &elem_col, value);
    SQL_CURSOR_POP(stmt);
    return status;
}

status_t sql_get_col_rs_value(sql_stmt_t *stmt, sql_cursor_t *cursor, uint16 col, var_column_t *v_col, variant_t *value)
{
    variant_t tmp_var;
    sql_cursor_t *proj_cursor = sql_get_proj_cursor(cursor);

    if (sql_can_fetch_child_array_element(proj_cursor, col, v_col)) {
        return sql_fetch_child_array_element(stmt, proj_cursor, col, v_col, value);
    }

    if (sql_get_rs_value(stmt, cursor, col, value) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (value->type == OG_TYPE_ARRAY && v_col->ss_start > 0) {
        tmp_var = *value;
        return sql_get_subarray_by_col(stmt, v_col, &tmp_var, value);
    }

    return OG_SUCCESS;
}

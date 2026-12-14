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
#include "ogsql_row_limit_num.h"
#include "var_cast.h"
#include "cm_dec8.h"

/* Classify a signed decimal by whether its magnitude fits the row counter, without truncating it. */
static void sql_classify_row_limit_value(row_limit_value_t *value)
{
    dec8_t maximum;
    dec8_t magnitude = value->value.v_dec;
    if (IS_DEC8_NEG(&magnitude)) {
        cm_dec8_negate(&magnitude);
    }
    cm_uint64_to_dec8(OG_INVALID_ID64, &maximum);
    value->kind = cm_dec8_cmp(&magnitude, &maximum) > 0 ? ROW_LIMIT_ABOVE_COUNTER_RANGE : ROW_LIMIT_FINITE_VALUE;
}

/* Initialize a row-limit value from an exact unsigned row count. */
void sql_row_limit_set_uint64(row_limit_value_t *value, uint64 rows)
{
    value->kind = ROW_LIMIT_FINITE_VALUE;
    value->value.type = OG_TYPE_NUMBER;
    value->value.is_null = OG_FALSE;
    cm_uint64_to_dec8(rows, &value->value.v_dec);
}

/* Apply OFFSET, ROWS or PERCENT conversion and rounding rules while preserving NULL and range information. */
status_t sql_normalize_row_limit_value(const variant_t *value, row_limit_num_role_t role, row_limit_value_t *result)
{
    result->value = *value;
    if (value->is_null) {
        result->kind = ROW_LIMIT_NULL_VALUE;
        return OG_SUCCESS;
    }

    /* Preserve the established conversion precision and error behavior, including REAL. */
    OG_RETURN_IFERR(var_as_decimal(&result->value));
    if (role == ROW_LIMIT_NUM_OFFSET || role == ROW_LIMIT_NUM_ROWS_ONLY) {
        if (IS_DEC8_NEG(&result->value.v_dec)) {
            cm_zero_dec8(&result->value.v_dec);
        } else {
            OG_RETURN_IFERR(cm_dec8_floor(&result->value.v_dec));
        }
    } else if (role == ROW_LIMIT_NUM_ROWS_TIES) {
        OG_RETURN_IFERR(cm_dec8_floor(&result->value.v_dec));
    }
    sql_classify_row_limit_value(result);
    return OG_SUCCESS;
}

/* Compare a non-NULL row-limit value with a row counter, treating an absent FETCH as unbounded. */
int32 sql_compare_row_limit_uint64(const row_limit_value_t *value, uint64 rows)
{
    dec8_t count;
    if (value->kind == ROW_LIMIT_ABSENT_FETCH) {
        return 1;
    }
    cm_uint64_to_dec8(rows, &count);
    return cm_dec8_cmp(&value->value.v_dec, &count);
}

/* Compute the rounded-up FETCH count from the total before OFFSET, preserving negative counts for WITH TIES. */
status_t sql_calc_percent_count(uint64 total_rows, const row_limit_value_t *percent, bool32 with_ties,
    row_limit_value_t *result)
{
    dec8_t total;
    dec8_t hundred;
    dec8_t product;
    if (percent->kind == ROW_LIMIT_NULL_VALUE) {
        *result = *percent;
        return OG_SUCCESS;
    }
    if (!with_ties && sql_compare_row_limit_uint64(percent, 0) <= 0) {
        sql_row_limit_set_uint64(result, 0);
        return OG_SUCCESS;
    }
    /* A positive percentage of at least 100 cannot exclude any remaining row. */
    if (sql_compare_row_limit_uint64(percent, 100) >= 0) {
        sql_row_limit_set_uint64(result, total_rows);
        return OG_SUCCESS;
    }
    cm_uint64_to_dec8(total_rows, &total);
    cm_uint64_to_dec8(100, &hundred);
    result->value.type = OG_TYPE_NUMBER;
    result->value.is_null = OG_FALSE;
    OG_RETURN_IFERR(cm_dec8_multiply(&total, &percent->value.v_dec, &product));
    OG_RETURN_IFERR(cm_dec8_divide(&product, &hundred, &result->value.v_dec));
    OG_RETURN_IFERR(cm_dec8_ceil(&result->value.v_dec));
    sql_classify_row_limit_value(result);
    return OG_SUCCESS;
}

/* Add row-limit values as decimals for cutoffs or Top-N bounds without wrapping a row counter. */
status_t sql_add_row_limit_values(const row_limit_value_t *left, const row_limit_value_t *right,
    row_limit_value_t *result)
{
    if (left->kind == ROW_LIMIT_NULL_VALUE || right->kind == ROW_LIMIT_NULL_VALUE) {
        result->kind = ROW_LIMIT_NULL_VALUE;
        result->value.is_null = OG_TRUE;
        return OG_SUCCESS;
    }
    if (right->kind == ROW_LIMIT_ABSENT_FETCH) {
        *result = *right;
        return OG_SUCCESS;
    }
    result->value.type = OG_TYPE_NUMBER;
    result->value.is_null = OG_FALSE;
    OG_RETURN_IFERR(cm_dec8_add(&left->value.v_dec, &right->value.v_dec, &result->value.v_dec));
    sql_classify_row_limit_value(result);
    return OG_SUCCESS;
}

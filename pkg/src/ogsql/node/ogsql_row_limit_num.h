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
#ifndef __OGSQL_ROW_LIMIT_NUM_H__
#define __OGSQL_ROW_LIMIT_NUM_H__

#include "var_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum en_row_limit_value_kind {
    ROW_LIMIT_NULL_VALUE,
    ROW_LIMIT_FINITE_VALUE,
    ROW_LIMIT_ABOVE_COUNTER_RANGE,
    ROW_LIMIT_ABSENT_FETCH
} row_limit_value_kind_t;

typedef struct st_row_limit_value {
    row_limit_value_kind_t kind;
    variant_t value;
} row_limit_value_t;

typedef enum en_row_limit_num_role {
    ROW_LIMIT_NUM_OFFSET,
    ROW_LIMIT_NUM_ROWS_ONLY,
    ROW_LIMIT_NUM_ROWS_TIES,
    ROW_LIMIT_NUM_PERCENT
} row_limit_num_role_t;

status_t sql_normalize_row_limit_value(const variant_t *value, row_limit_num_role_t role, row_limit_value_t *result);
status_t sql_calc_percent_count(uint64 total_rows, const row_limit_value_t *percent, bool32 with_ties,
    row_limit_value_t *result);
status_t sql_add_row_limit_values(const row_limit_value_t *left, const row_limit_value_t *right,
    row_limit_value_t *result);
/* NULL must be handled before comparison; an absent FETCH compares above any row count. */
int32 sql_compare_row_limit_uint64(const row_limit_value_t *value, uint64 rows);
void sql_row_limit_set_uint64(row_limit_value_t *value, uint64 rows);

#ifdef __cplusplus
}
#endif
#endif

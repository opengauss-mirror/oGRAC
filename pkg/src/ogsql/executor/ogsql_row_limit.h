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
#ifndef __OGSQL_ROW_LIMIT_H__
#define __OGSQL_ROW_LIMIT_H__

#include "dml_executor.h"
#include "ogsql_row_limit_num.h"

/* Saved ORDER BY keys from the last row examined for WITH TIES. */
typedef struct st_row_limit_key_buffer {
    char *data; /* Copy of the encoded sort record. */
    uint32 capacity; /* Buffer size in bytes. */
    bool32 valid; /* Whether a sort record has been saved. */
} row_limit_key_buffer_t;

/* One materialized segment used by the row-limit spool. */
typedef struct st_row_limit_mtrl_part {
    mtrl_resource_t resource; /* Segment ID and runtime type buffer. */
    bool32 owns_segment; /* Whether this part must release the segment. */
    bool32 write_open; /* Whether the segment is still open for writing. */
} row_limit_mtrl_part_t;

/* Materialized input for PERCENT, owned here or reused from a sort. */
typedef struct st_row_limit_spool {
    row_limit_mtrl_part_t rows; /* Stored result values. */
    row_limit_mtrl_part_t deps; /* Saved values for deferred expressions. */
    row_limit_mtrl_part_t keys; /* Saved ORDER BY keys for WITH TIES. */
    sql_cursor_t *borrowed_owner; /* Input cursor owning the reused sort, or NULL. */
    mtrl_cursor_t *row_reader; /* Reads the owned result segment. */
    mtrl_cursor_t *dep_reader; /* Reads the owned dependency segment, if present. */
    mtrl_cursor_t *key_reader; /* Reads the owned sort-key segment, if present. */
    bool32 ready; /* Whether materialized input is ready for readback. */
} row_limit_spool_t;

/* Where the current row's values are read from. */
typedef enum en_row_limit_output_source {
    ROW_LIMIT_OUTPUT_INPUT, /* Input cursor, including a reused sort. */
    ROW_LIMIT_OUTPUT_SPOOL /* The row limit's own spool. */
} row_limit_output_source_t;

/* Non-owning view of the current result row. */
typedef struct st_row_limit_output_frame {
    row_limit_output_source_t source; /* Selects the input cursor or owned spool. */
    bool32 valid; /* Whether the current row is available to the caller. */
    mtrl_row_assist_t rows; /* Current spool record for result values. */
    mtrl_row_assist_t deps; /* Current spool record for expression dependencies. */
    mtrl_row_assist_t keys; /* Current spool record for ORDER BY keys. */
    char *row_type_buf; /* Runtime types of stored result values. */
    char *dep_type_buf; /* Runtime types of stored dependencies. */
    char *key_type_buf; /* Runtime types of stored sort keys. */
} row_limit_output_frame_t;

/* OFFSET/FETCH execution state held by the result cursor. */
typedef struct st_row_limit_ctx {
    const row_limit_plan_t *plan; /* Read-only OFFSET/FETCH plan. */
    sql_cursor_t *input_cursor; /* Child cursor that runs the plan below the limit. */
    row_limit_value_t offset; /* Normalized number of rows to skip. */
    row_limit_value_t fetch_amount; /* Normalized FETCH parameter: rows or percent. */
    row_limit_value_t fetch; /* Effective signed row count after any PERCENT conversion. */
    row_limit_value_t cutoff; /* WITH TIES boundary: offset plus fetch. */
    uint64 seen_rows; /* Input rows examined, including skipped rows. */
    uint64 returned_rows; /* Rows returned to the caller so far. */
    uint64 total_rows; /* Actual input row count before OFFSET/FETCH, used by PERCENT. */
    uint64 peer_start_row; /* 1-based position of the current peer group's first row. */
    bool32 input_eof; /* Whether the input cursor is exhausted. */
    bool32 output_eof; /* Whether there are no more rows to return. */
    row_limit_key_buffer_t peer_key; /* Previous row's keys for peer comparison. */
    row_limit_spool_t spool; /* Materialization state for PERCENT. */
    row_limit_output_frame_t output; /* Current result row and how to read it. */
} row_limit_ctx_t;

status_t sql_execute_row_limit(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *plan);
status_t sql_fetch_row_limit(sql_stmt_t *stmt, sql_cursor_t *cursor, plan_node_t *plan, bool32 *eof);
status_t sql_get_row_limit_output_value(sql_stmt_t *stmt, sql_cursor_t *cursor, uint32 id, variant_t *value);
status_t sql_get_row_limit_dependency(sql_stmt_t *stmt, expr_node_t *node, variant_t *value, bool32 *found);
status_t sql_get_row_limit_column(sql_stmt_t *stmt, sql_cursor_t *cursor, var_column_t *column,
    variant_t *value, bool32 *found);
void sql_close_row_limit(sql_stmt_t *stmt, sql_cursor_t *cursor);
void sql_reset_row_limit(sql_stmt_t *stmt, sql_cursor_t *cursor);

#endif

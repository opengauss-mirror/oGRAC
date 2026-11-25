/* -------------------------------------------------------------------------
 *  This file is part of the oGRAC project.
 * Copyright (c) 2024 Huawei Technologies Co.,Ltd.
 *
 * oGRAC is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *          http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 * -------------------------------------------------------------------------
 *
 * ddl_index_parser.h
 *
 *
 * IDENTIFICATION
 * src/ogsql/parser_ddl/ddl_index_parser.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef __DDL_INDEX_PARSER_H__
#define __DDL_INDEX_PARSER_H__

#include "cm_defs.h"
#include "srv_instance.h"
#include "ogsql_stmt.h"
#include "cm_lex.h"

#ifdef __cplusplus
extern "C" {
#endif

struct st_rebuild_index_def;
void sql_init_rebuild_index_def(struct st_rebuild_index_def *rebuild_def);

typedef struct st_index_column_def {
    text_t index_column_name;
    bool32 is_in_function_mode;
    bool32 is_in_expression_mode;
    char expression_operator;
    char *function_name;
} index_knl_column_def_t;

typedef enum createidx_opt_type {
    CREATEIDX_OPT_TABLESPACE,
    CREATEIDX_OPT_INITRANS,
    CREATEIDX_OPT_LOCAL,
    CREATEIDX_OPT_PCTFREE,
    CREATEIDX_OPT_CRMODE,
    CREATEIDX_OPT_ONLINE,
    CREATEIDX_OPT_PARALLEL,
    CREATEIDX_OPT_REVERSE,
    CREATEIDX_OPT_NOLOGGING
} createidx_opt_type;

typedef struct createidx_opt {
    createidx_opt_type type;
    sql_text_t keyword;
    union {
        char *name;
        uint32 size;
        galist_t *list;
        uint8 cr_mode;
    };
} createidx_opt;

typedef struct index_partition_parse_info {
    char *name;
    galist_t *opts;
    galist_t *subparts;
} index_partition_parse_info;

status_t sql_parse_using_index(sql_stmt_t *stmt, lex_t *lex, knl_constraint_def_t *cons_def);
status_t sql_parse_column_list(sql_stmt_t *stmt, lex_t *lex, galist_t *column_list, bool32 have_sort,
    bool32 *have_func);
status_t sql_parse_index_attrs(sql_stmt_t *stmt, lex_t *lex, knl_index_def_t *index_def);

status_t sql_parse_create_index(sql_stmt_t *stmt, bool32 is_unique);
status_t sql_parse_alter_index(sql_stmt_t *stmt);
status_t sql_parse_drop_index(sql_stmt_t *stmt);
status_t sql_parse_analyze_index(sql_stmt_t *stmt);
status_t sql_parse_purge_index(sql_stmt_t *stmt, knl_purge_def_t *def);
status_t sql_parse_create_indexes(sql_stmt_t *stmt);
status_t og_parse_create_index(sql_stmt_t *stmt, knl_index_def_t **index_def, name_with_owner *index_name,
    name_with_owner *table_name, galist_t *column_list, galist_t *index_opts);
status_t og_parse_column_list(sql_stmt_t *stmt, galist_t *columns, bool32 *is_func, galist_t *column_list);
status_t og_parse_index_attrs(sql_stmt_t *stmt, knl_index_def_t *index_def, galist_t *index_opts);

#ifdef __cplusplus
}
#endif

#endif

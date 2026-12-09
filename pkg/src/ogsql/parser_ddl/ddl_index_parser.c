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

#include "ddl_index_parser.h"
#include "index_defs.h"
#include "ddl_parser_common.h"
#include "ddl_partition_parser.h"
#include "ddl_table_parser.h"
#include "ogsql_func.h"
#include "ogsql_serial.h"
#include "expr_parser.h"
#include "func_parser.h"

static status_t sql_parse_subpart_index(sql_stmt_t *stmt, lex_t *lex, word_t *word, knl_part_def_t *compart_def)
{
    knl_part_def_t *subpart_def = NULL;

    cm_galist_init(&compart_def->subparts, stmt->context, sql_alloc_mem);
    OG_RETURN_IFERR(lex_push(lex, &word->text));

    for (;;) {
        if (lex_expected_fetch_word(lex, "SUBPARTITION") != OG_SUCCESS) {
            lex_pop(lex);
            return OG_ERROR;
        }

        if (lex_expected_fetch_variant(lex, word) != OG_SUCCESS) {
            lex_pop(lex);
            cm_reset_error();
            OG_SRC_THROW_ERROR(word->text.loc, ERR_INVALID_PART_NAME);
            return OG_ERROR;
        }

        if (cm_galist_new(&compart_def->subparts, sizeof(knl_part_def_t), (pointer_t *)&subpart_def) != OG_SUCCESS) {
            lex_pop(lex);
            return OG_ERROR;
        }

        if (sql_copy_object_name(stmt->context, word->type, (text_t *)&word->text, &subpart_def->name) != OG_SUCCESS) {
            lex_pop(lex);
            return OG_ERROR;
        }

        if (sql_parse_subpartition_attrs(stmt, lex, word, subpart_def) != OG_SUCCESS) {
            lex_pop(lex);
            return OG_ERROR;
        }

        if (word->type == WORD_TYPE_EOF) {
            lex_pop(lex);
            return OG_SUCCESS;
        }

        if (!IS_SPEC_CHAR(word, ',')) {
            lex_pop(lex);
            OG_SRC_THROW_ERROR_EX(word->text.loc, ERR_SQL_SYNTAX_ERROR, ", expected but %s found", W2S(word));
            return OG_ERROR;
        }
    }
}

static status_t sql_parse_part_index(sql_stmt_t *stmt, lex_t *lex, word_t *word, knl_index_def_t *def)
{
    bool32 result = OG_FALSE;
    knl_part_def_t *part_def = NULL;
    status_t status;
    def->parted = OG_TRUE;
    def->part_def = NULL;

    status = lex_try_fetch_bracket(lex, word, &result);
    OG_RETURN_IFERR(status);

    if (result == OG_FALSE) {
        return OG_SUCCESS;
    }

    status = sql_alloc_mem(stmt->context, sizeof(knl_part_obj_def_t), (pointer_t *)&def->part_def);
    OG_RETURN_IFERR(status);
    cm_galist_init(&def->part_def->parts, stmt->context, sql_alloc_mem);

    OG_RETURN_IFERR(lex_push(lex, &word->text));
    for (;;) {
        status = lex_expected_fetch_word(lex, "PARTITION");
        OG_BREAK_IF_ERROR(status);

        if (lex_expected_fetch_variant(lex, word) != OG_SUCCESS) {
            cm_reset_error();
            OG_SRC_THROW_ERROR(word->text.loc, ERR_INVALID_PART_NAME);
            status = OG_ERROR;
            break;
        }
        status = cm_galist_new(&def->part_def->parts, sizeof(knl_part_def_t), (pointer_t *)&part_def);
        OG_BREAK_IF_ERROR(status);

        status = sql_copy_object_name(stmt->context, word->type, (text_t *)&word->text, &part_def->name);
        OG_BREAK_IF_ERROR(status);

        part_def->support_csf = OG_FALSE;
        part_def->exist_subparts = def->part_def->is_composite ? OG_TRUE : OG_FALSE;
        status = sql_parse_partition_attrs(stmt, lex, word, part_def);
        OG_BREAK_IF_ERROR(status);

        if (word->type == WORD_TYPE_BRACKET) { // composite part index
            def->part_def->is_composite = OG_TRUE;
            status = sql_parse_subpart_index(stmt, lex, word, part_def);
            OG_BREAK_IF_ERROR(status);
            status = lex_fetch(lex, word);
            OG_BREAK_IF_ERROR(status);
        }

        if (word->type == WORD_TYPE_EOF) {
            status = OG_SUCCESS;
            break;
        }

        if (!IS_SPEC_CHAR(word, ',')) {
            OG_SRC_THROW_ERROR_EX(word->text.loc, ERR_SQL_SYNTAX_ERROR, ", expected but %s found", W2S(word));
            status = OG_ERROR;
            break;
        }
    }

    lex_pop(lex);
    return status;
}

static status_t sql_check_duplicate_index_column(sql_stmt_t *stmt, galist_t *columns, knl_index_col_def_t *new_column)
{
    uint32 i;
    knl_index_col_def_t *column = NULL;

    for (i = 0; i < columns->count; i++) {
        column = (knl_index_col_def_t *)cm_galist_get(columns, i);
        OG_CONTINUE_IFTRUE(column->is_func != new_column->is_func);

        if (!column->is_func) {
            if (cm_text_equal(&column->name, &new_column->name)) {
                OG_THROW_ERROR(ERR_DUPLICATE_NAME, "column", T2S(&column->name));
                return OG_ERROR;
            }
        } else {
            if (sql_expr_node_equal(stmt, ((expr_tree_t *)column->func_expr)->root,
                ((expr_tree_t *)new_column->func_expr)->root, NULL)) {
                OG_THROW_ERROR(ERR_DUPLICATE_NAME, "column", T2S(&column->func_text));
                return OG_ERROR;
            }
        }
    }

    return OG_SUCCESS;
}

/* blacklist of words can not used in function index expression
  e.g. create index ix_t on tab (nvl(f1, f1, sysdate));
*/
static reserved_wid_t g_unindexable_word[] = {
    RES_WORD_ROWNUM,
    RES_WORD_ROWID,
    RES_WORD_ROWSCN,
    RES_WORD_CURDATE,
    RES_WORD_SYSDATE,
    RES_WORD_CURTIMESTAMP,
    RES_WORD_SYSTIMESTAMP,
    RES_WORD_LOCALTIMESTAMP,
    RES_WORD_UTCTIMESTAMP,
    RES_WORD_USER,
    RES_WORD_SESSIONTZ
};

static status_t sql_verify_index_expr(visit_assist_t *va, expr_node_t **node)
{
    text_t *col_name = NULL;
    reserved_wid_t word;
    bool32 allow_lob = va->result1;
    CM_ASSERT((*node)->type != EXPR_NODE_COLUMN);
    if ((*node)->type == EXPR_NODE_DIRECT_COLUMN) {
        col_name = &(*node)->word.column.name.value;
        // e.g. nvl2("F1", "f1", 100) indexed on 2 different columns.
        if (va->result0 == OG_TRUE && !cm_text_equal((text_t *)va->param0, col_name)) {
            OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "multiple columns found in function index");
            return OG_ERROR;
        }

        if (OG_IS_LOB_TYPE((*node)->datatype) && !allow_lob) {
            OG_SRC_THROW_ERROR(NODE_LOC(*node), ERR_CREATE_INDEX_ON_TYPE, "functional", "oversize row");
            return OG_ERROR;
        }

        va->result0 = OG_TRUE;
        *(text_t *)(va->param0) = *col_name;
    }

    if ((*node)->type == EXPR_NODE_RESERVED) {
        word = (reserved_wid_t)VALUE(uint32, &(*node)->value);
        for (uint32 i = 0; i < ELEMENT_COUNT(g_unindexable_word); i++) {
            if (word == g_unindexable_word[i]) {
                OG_SRC_THROW_ERROR(NODE_LOC(*node), ERR_SQL_SYNTAX_ERROR, "unexpect word");
                return OG_ERROR;
            }
        }
    }

    return OG_SUCCESS;
}

static status_t sql_verify_index_column(sql_stmt_t *stmt, expr_tree_t *expr, text_t *column_name, bool32 allow_lob)
{
    visit_assist_t va;
    sql_init_visit_assist(&va, stmt, NULL);
    va.param0 = column_name;
    va.result0 = OG_FALSE;
    va.result1 = allow_lob;
    OG_RETURN_IFERR(visit_expr_tree(&va, expr, sql_verify_index_expr));

    if (va.result0 == OG_FALSE) {
        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "index column expected but not found");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t sql_verify_index_column_func(sql_stmt_t *stmt, expr_tree_t *func_expr, text_t *column_name)
{
    var_func_t *v = &func_expr->root->value.v_func;
    sql_func_t *func = sql_get_func(v);
    bool32 allow_lob = OG_FALSE;

    if (!func->indexable) {
        OG_THROW_ERROR_EX(ERR_FUNCTION_NOT_INDEXABLE, T2S(&func->name));
        return OG_ERROR;
    }

    if (v->func_id == ID_FUNC_ITEM_JSONB_VALUE || v->func_id == ID_FUNC_ITEM_JSON_VALUE) {
        allow_lob = OG_TRUE;
    }

    // check argument
    return sql_verify_index_column(stmt, func_expr->root->argument, column_name, allow_lob);
}

static status_t sql_verify_func_index_datatype(expr_node_t *node)
{
    typmode_t *typmod = &NODE_TYPMODE(node);
    og_type_t type = typmod->datatype;

    if (OG_IS_LOB_TYPE(type)) {
        OG_SRC_THROW_ERROR(NODE_LOC(node), ERR_CREATE_INDEX_ON_TYPE, "functional", get_datatype_name_str(type));
        return OG_ERROR;
    }

    if (type == OG_TYPE_ARRAY || typmod->is_array == OG_TRUE) {
        OG_SRC_THROW_ERROR(NODE_LOC(node), ERR_CREATE_INDEX_ON_TYPE, "functional", "ARRAY");
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

static status_t sql_verify_index_column_expr(sql_stmt_t *stmt, knl_index_col_def_t *def)
{
    expr_tree_t *expr = (expr_tree_t *)def->func_expr;
    sql_verifier_t verf = { 0 };
    verf.stmt = stmt;
    verf.context = stmt->context;
    verf.is_check_cons = OG_TRUE;

    verf.excl_flags = SQL_EXCL_AGGR | SQL_EXCL_STAR | SQL_EXCL_SUBSELECT | SQL_EXCL_BIND_PARAM | SQL_EXCL_PRIOR |
        SQL_EXCL_JOIN | SQL_EXCL_ROWNUM | SQL_EXCL_ROWID | SQL_EXCL_DEFAULT | SQL_EXCL_ROWSCN | SQL_EXCL_SEQUENCE |
        SQL_EXCL_WIN_SORT | SQL_EXCL_GROUPING | SQL_EXCL_PATH_FUNC | SQL_EXCL_ROWNODEID;

    if (sql_verify_expr_node(&verf, expr->root) != OG_SUCCESS) {
        cm_set_error_loc(expr->loc);
        return OG_ERROR;
    }

    def->datatype = expr->root->datatype;
    def->size = expr->root->size;

    if (def->func_text.len > OG_MAX_DFLT_VALUE_LEN) {
        OG_SRC_THROW_ERROR_EX(expr->root->loc, ERR_SQL_SYNTAX_ERROR, "function express string is too long, exceed %d",
            OG_MAX_DFLT_VALUE_LEN);
        return OG_ERROR;
    }

    switch (expr->root->type) {
        case EXPR_NODE_FUNC:
            OG_RETURN_IFERR(sql_verify_index_column_func(stmt, expr, &def->name));
            break;

        case EXPR_NODE_CASE:
            OG_RETURN_IFERR(sql_verify_index_column(stmt, expr, &def->name, OG_FALSE));
            break;

        default:
            OG_SRC_THROW_ERROR_EX(expr->loc, ERR_SQL_SYNTAX_ERROR, "invalid variant/object name was found");
            return OG_ERROR;
    }

    if (sql_verify_func_index_datatype(expr->root) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t sql_parse_index_column(sql_stmt_t *stmt, lex_t *lex, knl_index_col_def_t *column, bool32 *have_func)
{
    status_t status;
    expr_tree_t *col_expr = NULL;
    expr_node_t *node = NULL;
    text_t expr_text;
    word_t word;

    expr_text = lex->curr_text->value;
    status = lex_expected_fetch(lex, &word);
    OG_RETURN_IFERR(status);

    if (IS_VARIANT(&word)) {
        column->is_func = OG_FALSE;
        column->func_expr = NULL;
        column->func_text.len = 0;
        return sql_copy_object_name(stmt->context, word.type, (text_t *)&word.text, &column->name);
    }

    if (have_func &&
        (word.type == WORD_TYPE_FUNCTION || (word.type == WORD_TYPE_KEYWORD && word.id == KEY_WORD_CASE))) {
        OG_RETURN_IFERR(sql_create_expr(stmt, &col_expr));
        col_expr->loc = LEX_LOC;
        OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&node));
        node->owner = col_expr;
        node->type = word.type == WORD_TYPE_FUNCTION ? EXPR_NODE_FUNC : EXPR_NODE_CASE;
        node->unary = col_expr->unary;
        node->loc = word.text.loc;
        node->dis_info.need_distinct = OG_FALSE;
        node->dis_info.idx = OG_INVALID_ID32;
        node->optmz_info = (expr_optmz_info_t) { OPTIMIZE_NONE, 0 };
        if (node->type == EXPR_NODE_FUNC) {
            OG_RETURN_IFERR(sql_build_func_node(stmt, &word, node));
            expr_text.len = (uint32)(lex->curr_text->value.str - expr_text.str);
        } else {
            OG_RETURN_IFERR(sql_parse_case_expr(stmt, &word, node));
            expr_text.len = (uint32)(word.text.str + word.text.len - expr_text.str);
        }

        col_expr->root = node;

        column->is_func = OG_TRUE;
        column->func_expr = col_expr;
        column->name.len = 0;
        cm_trim_text(&expr_text);
        OG_RETURN_IFERR(sql_copy_text(stmt->context, &expr_text, &column->func_text));
        return sql_verify_index_column_expr(stmt, column);
    } else {
        OG_SRC_THROW_ERROR_EX(word.text.loc, ERR_SQL_SYNTAX_ERROR, "invalid variant/object name was found");
        return OG_ERROR;
    }
}

status_t sql_parse_column_list(sql_stmt_t *stmt, lex_t *lex, galist_t *column_list, bool32 have_sort, bool32 *have_func)
{
    word_t word;
    knl_index_col_def_t *column = NULL;
    knl_index_col_def_t tmp_col;
    status_t status;

    OG_RETURN_IFERR(lex_expected_fetch_bracket(lex, &word));
    OG_RETURN_IFERR(lex_push(lex, &word.text));

    uint32 pre_flags = lex->flags;
    lex->flags = LEX_WITH_OWNER;
    if (have_sort) {
        lex->flags |= LEX_WITH_ARG;
    }
    if (have_func != NULL) {
        *have_func = OG_FALSE;
    }
    cm_galist_init(column_list, stmt->context, sql_alloc_mem);

    for (;;) {
        status = sql_parse_index_column(stmt, lex, &tmp_col, have_func);
        OG_BREAK_IF_ERROR(status);

        status = sql_check_duplicate_index_column(stmt, column_list, &tmp_col);
        OG_BREAK_IF_ERROR(status);

        status = cm_galist_new(column_list, sizeof(knl_index_col_def_t), (void **)&column);
        OG_BREAK_IF_ERROR(status);
        *column = tmp_col;

        // set func flag
        if (column->is_func && have_func) {
            *have_func = OG_TRUE;
        }

        status = lex_fetch(lex, &word);
        OG_BREAK_IF_ERROR(status);

        column->mode = SORT_MODE_ASC;
        if (have_sort && (word.id == KEY_WORD_DESC || word.id == KEY_WORD_ASC)) {
            column->mode = (word.id == KEY_WORD_DESC) ? SORT_MODE_DESC : SORT_MODE_ASC;
            status = lex_fetch(stmt->session->lex, &word);
            OG_BREAK_IF_ERROR(status);
        }

        OG_BREAK_IF_TRUE(word.type == (uint32)WORD_TYPE_EOF);

        if (!IS_SPEC_CHAR(&word, ',')) {
            OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "invalid identifier");
            status = OG_ERROR;
            break;
        }
    }

    if (status == OG_SUCCESS) {
        lex->flags = pre_flags;
    }
    lex_pop(lex);
    return status;
}

static status_t sql_parse_index_online(lex_t *lex, word_t *word, bool32 *online)
{
    if (*online) {
        OG_SRC_THROW_ERROR_EX(word->text.loc, ERR_SQL_SYNTAX_ERROR, "duplicate online");
        return OG_ERROR;
    }
    *online = OG_TRUE;
    return OG_SUCCESS;
}

status_t sql_parse_index_attrs(sql_stmt_t *stmt, lex_t *lex, knl_index_def_t *index_def)
{
    status_t status;
    word_t word;

    index_def->cr_mode = OG_INVALID_ID8;
    index_def->online = OG_FALSE;
    index_def->pctfree = OG_INVALID_ID32;
    index_def->parallelism = 0;
    index_def->is_reverse = OG_FALSE;

    for (;;) {
        OG_RETURN_IFERR(lex_fetch(lex, &word));

        if (word.type == WORD_TYPE_EOF || IS_SPEC_CHAR(&word, ',')) {
            lex_back(lex, &word);
            break;
        }

        switch (word.id) {
            case KEY_WORD_TABLESPACE:
                status = sql_parse_space(stmt, lex, &word, &index_def->space);
                break;

            case KEY_WORD_INITRANS:
                status = sql_parse_trans(lex, &word, &index_def->initrans);
                break;

            case KEY_WORD_LOCAL:
                status = sql_parse_part_index(stmt, lex, &word, index_def);
                break;

            case KEY_WORD_PCTFREE:
                status = sql_parse_pctfree(lex, &word, &index_def->pctfree);
                break;

            case KEY_WORD_CRMODE:
                status = sql_parse_crmode(lex, &word, &index_def->cr_mode);
                break;

            case KEY_WORD_ONLINE:
                status = sql_parse_index_online(lex, &word, &index_def->online);
                break;

            case KEY_WORD_PARALLEL:
                status = sql_parse_parallelism(lex, &word, &index_def->parallelism, OG_MAX_INDEX_PARALLELISM);
                break;

            case KEY_WORD_REVERSE:
                status = sql_parse_reverse(&word, &index_def->is_reverse);
                break;

            case KEY_WORD_NO_LOGGING:
                index_def->nologging = OG_TRUE;
                status = OG_SUCCESS;
                break;

            default:
                OG_SRC_THROW_ERROR_EX(word.text.loc, ERR_SQL_SYNTAX_ERROR, "unexpected text %s", W2S(&word));
                return OG_ERROR;
        }

        OG_RETURN_IFERR(status);
    }

    if (index_def->initrans == 0) {
        index_def->initrans =
            cm_text_str_equal_ins(&index_def->user, "SYS") ? OG_INI_TRANS : stmt->session->knl_session.kernel->attr.initrans;
    }

    if (index_def->pctfree == OG_INVALID_ID32) {
        index_def->pctfree = OG_PCT_FREE;
    }

    if (index_def->online && index_def->parallelism != 0) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_SUPPORT, "parallel creating", "create index online");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t sql_parse_index_def(sql_stmt_t *stmt, lex_t *lex, knl_index_def_t *def)
{
    text_t index_schema;
    word_t word;
    bool32 idx_schema_explict = OG_FALSE;

    lex->flags |= LEX_WITH_OWNER;
    word.text.str = NULL;
    word.text.len = 0;
    def->user = word.text.value;

    if (lex_expected_fetch_variant(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_convert_object_name(stmt, &word, &index_schema, &idx_schema_explict, &def->name) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (lex_expected_fetch_word(lex, "ON") != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (lex_expected_fetch_variant(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_convert_object_name(stmt, &word, &def->user, NULL, &def->table) != OG_SUCCESS) {
        return OG_ERROR;
    }

    /*
     * if index's schema specified explicitly and differed from the table's schema(no matter specified explicitly or
     * implicitly) an error should be raised
     */
    if (idx_schema_explict == OG_TRUE && cm_compare_text_ins(&index_schema, &def->user)) {
        OG_SRC_THROW_ERROR_EX(word.text.loc, ERR_SQL_SYNTAX_ERROR,
            "index user(%s) is not consistent with table "
            "user(%s)",
            T2S(&index_schema), T2S_EX(&def->user));
        return OG_ERROR;
    }

    /*
     * regist ddl table
     */
    OG_RETURN_IFERR(sql_regist_ddl_table(stmt, &def->user, &def->table));

    cm_galist_init(&def->columns, stmt->context, sql_alloc_mem);

    if (sql_parse_column_list(stmt, lex, &def->columns, OG_TRUE, &def->is_func) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_parse_index_attrs(stmt, lex, def) != OG_SUCCESS) {
        return OG_ERROR;
    }

    return OG_SUCCESS;
}

/**
 * Parse create index statement
 * @param[in]    sql statement handle
 * @param[in]    if index is unique
 * @return
 * - OG_SUCCESS
 * - OG_ERROR
 * @note must call after instance is startup
 * @see sql_parse_create
 */
status_t sql_parse_create_index(sql_stmt_t *stmt, bool32 is_unique)
{
    status_t status;
    knl_index_def_t *def = NULL;
    lex_t *lex = stmt->session->lex;

    if (sql_alloc_mem(stmt->context, sizeof(knl_index_def_t), (void **)&def) != OG_SUCCESS) {
        return OG_ERROR;
    }

    stmt->context->type = OGSQL_TYPE_CREATE_INDEX;
    def->unique = is_unique;

    status = sql_try_parse_if_not_exists(lex, &def->options);
    OG_RETURN_IFERR(status);

    if (sql_parse_index_def(stmt, lex, def) != OG_SUCCESS) {
        return OG_ERROR;
    }

    stmt->context->entry = def;

    OG_RETURN_IFERR(lex_expected_end(lex));
    return OG_SUCCESS;
}

status_t sql_parse_create_unique_lead(sql_stmt_t *stmt)
{
    if (OG_SUCCESS != lex_expected_fetch_word(stmt->session->lex, "INDEX")) {
        return OG_ERROR;
    }

    return sql_parse_create_index(stmt, OG_TRUE);
}

static status_t sql_parse_rebuild_index_by_type(sql_stmt_t *stmt, lex_t *lex, word_t *word,
    rebuild_index_def_t *rebuild_def)
{
    switch (word->id) {
        case KEY_WORD_ONLINE:
            if (rebuild_def->is_online) {
                OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "duplicate online found");
                return OG_ERROR;
            }
            rebuild_def->is_online = OG_TRUE;
            break;
        case KEY_WORD_TABLESPACE:
            if (sql_parse_space(stmt, lex, word, &rebuild_def->space) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        case KEY_WORD_PCTFREE:
            if (sql_parse_pctfree(lex, word, &rebuild_def->pctfree) != OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        case KEY_WORD_KEEP:
            if (lex_expected_fetch_word(lex, "STORAGE") != OG_SUCCESS) {
                return OG_ERROR;
            }

            if (rebuild_def->keep_storage) {
                OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "duplicate keep found");
                return OG_ERROR;
            }

            rebuild_def->keep_storage = OG_TRUE;
            break;
        case KEY_WORD_PARALLEL:
            if (sql_parse_parallelism(lex, word, &rebuild_def->parallelism, OG_MAX_REBUILD_INDEX_PARALLELISM) !=
                OG_SUCCESS) {
                return OG_ERROR;
            }
            break;
        default:
            OG_SRC_THROW_ERROR_EX(word->loc, ERR_SQL_SYNTAX_ERROR, "unexpected word %s found.", W2S(word));
            return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t sql_parse_rebuild_index_partition_list(sql_stmt_t *stmt, lex_t *lex, rebuild_index_def_t *rebuild_def,
    word_t *word)
{
    uint32 part_index = 0;

    do {
        if (part_index >= MAX_REBUILD_PARTS) {
            OG_THROW_ERROR(ERR_INVALID_REBUILD_PART_RANGE, MAX_REBUILD_PARTS + 1);
            return OG_ERROR;
        }

        rebuild_def->specified_parts++;
        if (sql_copy_object_name(stmt->context, word->type, (text_t *)&word->text,
            &rebuild_def->part_name[part_index]) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (lex_fetch(lex, word) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (word->type == WORD_TYPE_EOF) {
            break;
        }

        if (!IS_SPEC_CHAR(word, ',')) {
            break;
        }

        if (lex_fetch(lex, word) != OG_SUCCESS) {
            return OG_ERROR;
        }

        part_index++;
    } while (word->type != WORD_TYPE_EOF);

    return OG_SUCCESS;
}

void sql_init_rebuild_index_def(rebuild_index_def_t *rebuild_def)
{
    errno_t err;

    rebuild_def->cr_mode = OG_INVALID_ID8;
    rebuild_def->is_online = OG_FALSE;
    rebuild_def->build_stats = OG_FALSE;
    rebuild_def->space.len = 0;
    rebuild_def->space.str = NULL;
    rebuild_def->pctfree = OG_INVALID_ID32;
    rebuild_def->keep_storage = 0;
    rebuild_def->parallelism = 0;
    rebuild_def->specified_parts = 0;
    rebuild_def->lock_timeout = LOCK_INF_WAIT;
    rebuild_def->org_scn = 0;
    rebuild_def->is_for_create_db = 0;
    err = memset_sp(rebuild_def->part_name, MAX_REBUILD_PARTS * sizeof(text_t), 0,
        MAX_REBUILD_PARTS * sizeof(text_t));
    knl_securec_check(err);
}

static status_t sql_parse_rebuild_index(sql_stmt_t *stmt, lex_t *lex, knl_alindex_def_t *def)
{
    word_t word;
    uint32 match_id;
    rebuild_index_def_t *rebuild_def = &def->rebuild;

    sql_init_rebuild_index_def(rebuild_def);

    if (lex_try_fetch_1of2(lex, "PARTITION", "SUBPARTITION", &match_id) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (match_id != OG_INVALID_ID32) {
        def->type = (match_id == 0 ? ALINDEX_TYPE_REBUILD_PART : ALINDEX_TYPE_REBUILD_SUBPART);
        if (lex_expected_fetch_variant(lex, &word) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (sql_parse_rebuild_index_partition_list(stmt, lex, rebuild_def, &word) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else {
        def->type = ALINDEX_TYPE_REBUILD;
        MEMS_RETURN_IFERR(memset_s(rebuild_def->part_name, MAX_REBUILD_PARTS * sizeof(text_t), 0x00,
            MAX_REBUILD_PARTS * sizeof(text_t)));

        if (lex_fetch(lex, &word) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    while (word.type != WORD_TYPE_EOF) {
        OG_RETURN_IFERR(sql_parse_rebuild_index_by_type(stmt, lex, &word, rebuild_def));
        if (lex_fetch(lex, &word) != OG_SUCCESS) {
            return OG_ERROR;
        }
    }

    if (rebuild_def->keep_storage && !rebuild_def->is_online) {
        OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "expected word online not found");
        return OG_ERROR;
    }

    if (rebuild_def->parallelism != 0 && rebuild_def->is_online) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_SUPPORT, "parallel rebuild", "rebuild index online");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t sql_parse_rename_index(sql_stmt_t *stmt, lex_t *lex, knl_alindex_def_t *def)
{
    word_t word;
    key_wid_t wid;
    text_t owner;
    bool32 user_existed = OG_FALSE;
    if (lex_expected_fetch(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }
    def->type = ALINDEX_TYPE_RENAME;
    wid = (key_wid_t)word.id;
    if (word.type != WORD_TYPE_KEYWORD || wid != KEY_WORD_TO) {
        OG_SRC_THROW_ERROR_EX(word.loc, ERR_SQL_SYNTAX_ERROR, "TO expected but %s found", W2S(&word));
        return OG_ERROR;
    }
    if (lex_expected_fetch_variant(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_convert_object_name(stmt, &word, &owner, &user_existed, &def->idx_def.new_name) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (user_existed == OG_TRUE && cm_compare_text(&owner, &def->user) != 0) {
        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "%s expected ", T2S(&def->user));
        return OG_ERROR;
    }

    return lex_expected_end(lex);
}

static status_t sql_parse_modify_idxpart(sql_stmt_t *stmt, lex_t *lex, modify_idxpart_def_t *def)
{
    word_t word;
    status_t status = OG_SUCCESS;

    if (lex_expected_fetch_variant(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_copy_object_name(stmt->context, word.type, (text_t *)&word.text, &def->part_name) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (lex_expected_fetch(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (word.type != WORD_TYPE_KEYWORD) {
        OG_SRC_THROW_ERROR_EX(word.loc, ERR_SQL_SYNTAX_ERROR, "unexpected word %s found.", W2S(&word));
        return OG_ERROR;
    }

    switch (word.id) {
        case KEY_WORD_COALESCE:
            def->type = MODIFY_IDXPART_COALESCE;
            status = lex_expected_end(lex);
            break;
        case KEY_WORD_INITRANS:
            def->type = MODIFY_IDXPART_INITRANS;
            status = sql_parse_trans(lex, &word, &def->initrans);
            OG_BREAK_IF_ERROR(status);
            status = lex_expected_end(lex);
            break;
        case KEY_WORD_UNUSABLE:
            def->type = MODIFY_IDXPART_UNUSABLE;
            status = lex_expected_end(lex);
            break;
        default:
            OG_SRC_THROW_ERROR_EX(word.loc, ERR_SQL_SYNTAX_ERROR, "unexpected word %s found.", W2S(&word));
            return OG_ERROR;
    }

    return status;
}

static status_t sql_parse_modify_idxsubpart(sql_stmt_t *stmt, lex_t *lex, modify_idxpart_def_t *def)
{
    word_t word;
    status_t status = OG_SUCCESS;

    if (lex_expected_fetch_variant(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_copy_object_name(stmt->context, word.type, (text_t *)&word.text, &def->part_name) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (lex_expected_fetch(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (word.type != WORD_TYPE_KEYWORD) {
        OG_SRC_THROW_ERROR_EX(word.loc, ERR_SQL_SYNTAX_ERROR, "unexpected word %s found.", W2S(&word));
        return OG_ERROR;
    }

    switch (word.id) {
        case KEY_WORD_COALESCE:
            def->type = MODIFY_IDXSUBPART_COALESCE;
            status = lex_expected_end(lex);
            break;
        case KEY_WORD_UNUSABLE:
            def->type = MODIFY_IDXSUBPART_UNUSABLE;
            status = lex_expected_end(lex);
            break;
        default:
            OG_SRC_THROW_ERROR_EX(word.loc, ERR_SQL_SYNTAX_ERROR, "unexpected word %s found.", W2S(&word));
            return OG_ERROR;
    }

    return status;
}

static status_t sql_parse_modify_index(sql_stmt_t *stmt, lex_t *lex, knl_alindex_def_t *def)
{
    word_t word;
    status_t status = OG_SUCCESS;

    if (lex_expected_fetch(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (word.type != WORD_TYPE_KEYWORD) {
        OG_SRC_THROW_ERROR_EX(word.loc, ERR_SQL_SYNTAX_ERROR, "unexpected word %s found.", W2S(&word));
        return OG_ERROR;
    }

    switch (word.id) {
        case KEY_WORD_PARTITION:
            def->type = ALINDEX_TYPE_MODIFY_PART;
            status = sql_parse_modify_idxpart(stmt, lex, &def->mod_idxpart);
            break;

        case KEY_WORD_SUBPARTITION:
            def->type = ALINDEX_TYPE_MODIFY_SUBPART;
            status = sql_parse_modify_idxsubpart(stmt, lex, &def->mod_idxpart);
            break;

        default:
            OG_SRC_THROW_ERROR_EX(word.loc, ERR_SQL_SYNTAX_ERROR, "unexpected word %s found.", W2S(&word));
            return OG_ERROR;
    }

    return status;
}

static status_t sql_parse_alter_index_action(sql_stmt_t *stmt, word_t word, lex_t *lex, knl_alindex_def_t
    *alter_idx_def)
{
    status_t status = OG_SUCCESS;
    switch ((key_wid_t)word.id) {
        case KEY_WORD_REBUILD:
            status = sql_parse_rebuild_index(stmt, lex, alter_idx_def);
            break;

        case KEY_WORD_COALESCE:
            alter_idx_def->type = ALINDEX_TYPE_COALESCE;
            status = lex_expected_end(lex);
            break;

        case KEY_WORD_MODIFY:
            status = sql_parse_modify_index(stmt, lex, alter_idx_def);
            break;
        case KEY_WORD_RENAME:
            status = sql_parse_rename_index(stmt, lex, alter_idx_def);
            break;
        case KEY_WORD_UNUSABLE:
            alter_idx_def->type = ALINDEX_TYPE_UNUSABLE;
            break;
        case KEY_WORD_INITRANS:
            alter_idx_def->type = ALINDEX_TYPE_INITRANS;
            status = sql_parse_trans(lex, &word, &alter_idx_def->idx_def.initrans);
            OG_BREAK_IF_ERROR(status);
            status = lex_expected_end(lex);
            break;

        default:
            OG_SRC_THROW_ERROR_EX(word.text.loc, ERR_SQL_SYNTAX_ERROR, "unexpected word %s found.", W2S(&word));
            return OG_ERROR;
    }
    return status;
}

status_t sql_parse_alter_index(sql_stmt_t *stmt)
{
    status_t status = OG_SUCCESS;
    word_t word;
    lex_t *lex = stmt->session->lex;
    knl_alindex_def_t *def = NULL;
    text_t table;

    lex->flags |= LEX_WITH_OWNER;
    stmt->context->type = OGSQL_TYPE_ALTER_INDEX;

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(knl_alindex_def_t), (void **)&def));

    OG_RETURN_IFERR(lex_expected_fetch_variant(lex, &word));

    OG_RETURN_IFERR(sql_convert_object_name(stmt, &word, &def->user, NULL, &def->name));

    if (knl_get_table_of_index(&stmt->session->knl_session, &def->user, &def->name, &table) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_INDEX_NOT_EXIST, T2S(&def->user), T2S_EX(&def->name));
        sql_check_user_priv(stmt, &def->user);
        return OG_ERROR;
    }

    OG_RETURN_IFERR(sql_regist_ddl_table(stmt, &def->user, &table));

    OG_RETURN_IFERR(lex_fetch(stmt->session->lex, &word));

    OG_RETURN_IFERR(sql_parse_alter_index_action(stmt, word, lex, def));

    stmt->context->entry = def;
    return status;
}

status_t sql_parse_drop_index(sql_stmt_t *stmt)
{
    knl_drop_def_t *def = NULL;
    lex_t *lex = stmt->session->lex;
    bool32 is_cascade = OG_FALSE;
    bool32 is_on = OG_FALSE;
    word_t word;

    lex->flags = LEX_WITH_OWNER;

    stmt->context->type = OGSQL_TYPE_DROP_INDEX;

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def));
    OG_RETURN_IFERR(sql_parse_drop_object(stmt, def));

    stmt->context->entry = def;

    OG_RETURN_IFERR(lex_try_fetch(lex, "on", &is_on));

    if (is_on) {
        OG_RETURN_IFERR(lex_expected_fetch_variant(lex, &word));
        if (sql_convert_object_name(stmt, &word, &def->ex_owner, NULL, &def->ex_name) != OG_SUCCESS) {
            return OG_ERROR;
        }

        if (cm_compare_text_ins(&def->owner, &def->ex_owner) != 0) {
            OG_SRC_THROW_ERROR_EX(word.text.loc, ERR_SQL_SYNTAX_ERROR,
                "index user(%s) is not consistent with table user(%s)", T2S(&def->owner), T2S_EX(&def->ex_owner));
            return OG_ERROR;
        }
    }

    OG_RETURN_IFERR(lex_try_fetch(lex, "CASCADE", &is_cascade));

    if (is_cascade) {
        /* NEED TO PARSE CASCADE INFO. */
        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "cascade option no implement.");
        return OG_ERROR;
    }

    return lex_expected_end(lex);
}


status_t sql_parse_analyze_index(sql_stmt_t *stmt)
{
    word_t word;
    lex_t *lex = stmt->session->lex;
    knl_analyze_index_def_t *def = NULL;
    uint32 sample_ratio = 0;
    uint32 match_id = 0;

    lex->flags |= LEX_WITH_OWNER;
    stmt->context->type = OGSQL_TYPE_ANALYZE_INDEX;

    if (sql_alloc_mem(stmt->context, sizeof(knl_analyze_index_def_t), (void **)&def) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (lex_expected_fetch_variant(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_convert_object_name(stmt, &word, &def->owner, NULL, &def->name) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (lex_expected_fetch_1of2(lex, "COMPUTE", "ESTIMATE", &match_id) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (lex_expected_fetch_word(lex, "STATISTICS") != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (match_id == 0) {
        stmt->context->entry = def;
        return lex_expected_end(lex);
    } else {
        if (lex_expected_fetch_uint32(lex, &sample_ratio) != OG_SUCCESS) {
            return OG_ERROR;
        }

        def->sample_ratio = (double)sample_ratio / 100;
        stmt->context->entry = def;

        return lex_expected_end(lex);
    }
}

status_t sql_parse_purge_index(sql_stmt_t *stmt, knl_purge_def_t *def)
{
    word_t word;
    lex_t *lex = stmt->session->lex;
    bool32 result = OG_FALSE;
    status_t status;

    lex->flags = LEX_WITH_OWNER;
    stmt->context->entry = def;

    status = lex_try_fetch_variant(lex, &word, &result);
    OG_RETURN_IFERR(status);

    if (!result) {
        status = lex_expected_fetch_string(lex, &word);
        OG_RETURN_IFERR(status);

        def->type = PURGE_INDEX_OBJECT;
    } else {
        def->type = PURGE_INDEX;
    }

    status = sql_convert_object_name(stmt, &word, &def->owner, NULL, &def->name);
    OG_RETURN_IFERR(status);

    status = lex_expected_end(lex);
    OG_RETURN_IFERR(status);

    return OG_SUCCESS;
}

static status_t sql_parse_create_cons_index(sql_stmt_t *stmt, lex_t *lex, word_t *word, knl_index_def_t *def)
{
    uint32 matched_id;
    status_t status;

    if (lex_push(lex, &word->text) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (lex_expected_fetch_word(lex, "CREATE") != OG_SUCCESS) {
        lex_pop(lex);
        return OG_ERROR;
    }

    if (lex_expected_fetch_1of2(lex, "UNIQUE", "INDEX", &matched_id) != OG_SUCCESS) {
        lex_pop(lex);
        return OG_ERROR;
    }

    if (matched_id == 0) {
        if (lex_expected_fetch_word(lex, "INDEX") != OG_SUCCESS) {
            lex_pop(lex);
            return OG_ERROR;
        }
        def->unique = OG_TRUE;
    } else {
        def->unique = OG_FALSE;
    }

    status = sql_parse_index_def(stmt, lex, def);
    lex_pop(lex);
    return status;
}

status_t sql_parse_using_index(sql_stmt_t *stmt, lex_t *lex, knl_constraint_def_t *cons_def)
{
    word_t word;
    knl_index_def_t *idx_def = &cons_def->index;
    status_t status;

    lex->flags |= LEX_WITH_OWNER;
    if (lex_expected_fetch(lex, &word) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (word.type == WORD_TYPE_BRACKET) {
        return sql_parse_create_cons_index(stmt, lex, &word, idx_def);
    }
    if (word.type == WORD_TYPE_VARIANT || word.type == WORD_TYPE_DQ_STRING) {
        idx_def->use_existed = OG_TRUE;
        return sql_convert_object_name(stmt, &word, &idx_def->user, NULL, &idx_def->name);
    }
    if (cons_def->type == CONS_TYPE_PRIMARY) {
        idx_def->primary = OG_TRUE;
    } else {
        idx_def->unique = OG_TRUE;
    }

    idx_def->online = OG_FALSE;
    idx_def->cr_mode = OG_INVALID_ID8;
    idx_def->pctfree = OG_INVALID_ID32;

    for (;;) {
        if (word.type == WORD_TYPE_EOF || IS_SPEC_CHAR(&word, ',')) {
            lex_back(lex, &word);
            break;
        }

        switch (word.id) {
            case KEY_WORD_TABLESPACE:
                status = sql_parse_space(stmt, lex, &word, &idx_def->space);
                break;
            case KEY_WORD_INITRANS:
                status = sql_parse_trans(lex, &word, &idx_def->initrans);
                break;
            case KEY_WORD_LOCAL:
                status = sql_parse_part_index(stmt, lex, &word, idx_def);
                break;
            case KEY_WORD_PCTFREE:
                status = sql_parse_pctfree(lex, &word, &idx_def->pctfree);
                break;
            case KEY_WORD_CRMODE:
                status = sql_parse_crmode(lex, &word, &idx_def->cr_mode);
                break;
            case KEY_WORD_PARALLEL:
                status = sql_parse_parallelism(lex, &word, &idx_def->parallelism, OG_MAX_INDEX_PARALLELISM);
                break;

            case KEY_WORD_REVERSE:
                status = sql_parse_reverse(&word, &idx_def->is_reverse);
                break;
            default:
                OG_SRC_THROW_ERROR_EX(word.text.loc, ERR_SQL_SYNTAX_ERROR, "unexpected text %s", W2S(&word));
                return OG_ERROR;
        }

        if (status != OG_SUCCESS) {
            return OG_ERROR;
        }

        status = lex_fetch(lex, &word);
        OG_RETURN_IFERR(status);
    }

    if (idx_def->initrans == 0) {
        idx_def->initrans = cm_text_str_equal_ins(&idx_def->user, "SYS") ? OG_INI_TRANS :
                                                                       stmt->session->knl_session.kernel->attr.initrans;
    }

    if (idx_def->pctfree == OG_INVALID_ID32) {
        idx_def->pctfree = OG_PCT_FREE;
    }

    return OG_SUCCESS;
}

status_t sql_parse_create_indexes(sql_stmt_t *stmt)
{
    word_t word;
    bool32 try_result = OG_FALSE;
    knl_indexes_def_t *def = NULL;
    lex_t *lex = stmt->session->lex;

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(knl_indexes_def_t), (void **)&def));

    def->index_count = 0;
    stmt->context->type = OGSQL_TYPE_CREATE_INDEXES;
    stmt->context->entry = def;
    OG_RETURN_IFERR(lex_expected_fetch_bracket(lex, &word));
    OG_RETURN_IFERR(lex_push(lex, &word.text));
    for (;;) {
        OG_RETURN_IFERR(lex_try_fetch(lex, "unique", &try_result));
        OG_RETURN_IFERR(lex_expected_fetch_word(lex, "index"));
        if (try_result) {
            def->indexes_def[def->index_count].unique = OG_TRUE;
        }

        OG_RETURN_IFERR(sql_parse_index_def(stmt, lex, &def->indexes_def[def->index_count]));
        def->index_count++;

        OG_RETURN_IFERR(lex_fetch(lex, &word));
        if (word.type == WORD_TYPE_EOF) {
            break;
        }

        if (!IS_SPEC_CHAR(&word, ',')) {
            OG_SRC_THROW_ERROR_EX(word.text.loc, ERR_SQL_SYNTAX_ERROR, ", expected but %s found", W2S(&word));
            return OG_ERROR;
        }

        if (def->index_count >= OG_MAX_INDEX_COUNT_PERSQL) {
            OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "create more than eight indexes in one SQL statement");
            return OG_ERROR;
        }
    }

    lex_pop(lex);
    OG_RETURN_IFERR(lex_expected_end(lex));
    return OG_SUCCESS;
}

static status_t bison_index_trim_key(visit_assist_t *va, expr_node_t **expr)
{
    expr_node_t *node = *expr;
    if (node->type != EXPR_NODE_FUNC) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(visit_func_node(va, node, bison_index_trim_key));
    if (sql_get_func(&node->value.v_func)->builtin_func_id == ID_FUNC_ITEM_TRIM) {
        va->result0 = OG_TRUE;
        if (va->result1) {
            /* Include the direction in the comparison copy's arguments. */
            expr_tree_t *direction = NULL;
            OG_RETURN_IFERR(sql_create_int_const_expr(va->stmt, &direction, node->ext_args, node->loc));
            direction->next = node->argument;
            node->argument = direction;
        }
    }
    return OG_SUCCESS;
}

static status_t bison_index_comparison_key(sql_stmt_t *stmt, knl_index_col_def_t *column, knl_index_col_def_t **key)
{
    visit_assist_t va;
    sql_init_visit_assist(&va, stmt, NULL);
    va.excl_flags = VA_EXCL_FUNC;
    va.result0 = OG_FALSE; /* found TRIM */
    va.result1 = OG_FALSE; /* comparison copy */
    OG_RETURN_IFERR(visit_expr_tree(&va, column->func_expr, bison_index_trim_key));
    if (!va.result0) {
        return OG_SUCCESS;
    }

    OG_RETURN_IFERR(sql_stack_alloc(stmt, sizeof(knl_index_col_def_t), (void **)key));
    **key = *column;
    expr_tree_t *expr = NULL;
    OG_RETURN_IFERR(sql_clone_expr_tree(stmt, column->func_expr, &expr, sql_stack_alloc));
    va.result1 = OG_TRUE;
    OG_RETURN_IFERR(visit_expr_tree(&va, expr, bison_index_trim_key));
    (*key)->func_expr = expr;
    return OG_SUCCESS;
}

status_t og_parse_column_list(sql_stmt_t *stmt, galist_t *columns, bool32 *is_func, galist_t *column_list)
{
    cm_galist_init(columns, stmt->context, sql_alloc_mem);
    galist_t keys = *columns;
    bool32 has_comparison_copy = OG_FALSE;
    if (is_func != NULL) {
        *is_func = OG_FALSE;
    }

    for (uint32 i = 0; i < column_list->count; i++) {
        knl_index_col_def_t *column = (knl_index_col_def_t *)cm_galist_get(column_list, i);
        knl_index_col_def_t *key = column;
        if (is_func != NULL && column->is_func) {
            OG_RETURN_IFERR(sql_verify_index_column_expr(stmt, column));
            *is_func = OG_TRUE;
            if (column_list->count > 1) {
                OG_RETURN_IFERR(bison_index_comparison_key(stmt, column, &key));
                has_comparison_copy |= (key != column);
            }
        }
        OG_RETURN_IFERR(sql_check_duplicate_index_column(stmt, &keys, key));
        OG_RETURN_IFERR(cm_galist_insert(&keys, key));
    }
    if (has_comparison_copy) {
        for (uint32 i = 0; i < keys.count; i++) {
            cm_galist_set(&keys, i, cm_galist_get(column_list, i));
        }
    }
    *columns = keys;
    return OG_SUCCESS;
}

static status_t og_parse_part_index(sql_stmt_t *stmt, knl_index_def_t *def, galist_t *part_list)
{
    knl_part_def_t *part_def = NULL;
    status_t status;
    def->parted = OG_TRUE;
    def->part_def = NULL;
    index_partition_parse_info *part_parse_info = NULL;

    if (part_list == NULL) {
        return OG_SUCCESS;
    }

    status = sql_alloc_mem(stmt->context, sizeof(knl_part_obj_def_t), (pointer_t *)&def->part_def);
    OG_RETURN_IFERR(status);
    cm_galist_init(&def->part_def->parts, stmt->context, sql_alloc_mem);

    for (uint32 i = 0; i < part_list->count; i++) {
        part_parse_info = (index_partition_parse_info*)cm_galist_get(part_list, i);

        status = cm_galist_new(&def->part_def->parts, sizeof(knl_part_def_t), (pointer_t *)&part_def);
        OG_BREAK_IF_ERROR(status);

        part_def->name.str = part_parse_info->name;
        part_def->name.len = strlen(part_parse_info->name);

        part_def->support_csf = OG_FALSE;
        part_def->exist_subparts = def->part_def->is_composite ? OG_TRUE : OG_FALSE;

        status = og_parse_partition_attrs(part_def, part_parse_info->opts);
        OG_BREAK_IF_ERROR(status);

        if (part_parse_info->subparts != NULL) {
            def->part_def->is_composite = OG_TRUE;
            cm_galist_init(&part_def->subparts, stmt->context, sql_alloc_mem);
            status = cm_galist_copy(&part_def->subparts, part_parse_info->subparts);
            OG_BREAK_IF_ERROR(status);
        }
    }
    return status;
}

status_t og_parse_index_attrs(sql_stmt_t *stmt, knl_index_def_t *index_def, galist_t *index_opts)
{
    status_t status = OG_SUCCESS;
    createidx_opt *opt = NULL;

    /* A constraint may already have set PARALLEL or REVERSE before USING INDEX. */
    index_def->cr_mode = OG_INVALID_ID8;
    index_def->online = OG_FALSE;
    index_def->pctfree = OG_INVALID_ID32;

    for (uint32 i = 0; index_opts != NULL && i < index_opts->count; i++) {
        opt = (createidx_opt*)cm_galist_get(index_opts, i);
        switch (opt->type) {
            case CREATEIDX_OPT_TABLESPACE:
                if (index_def->space.len != 0) {
                    OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "duplicate tablespace specification");
                    return OG_ERROR;
                }
                index_def->space.str = opt->name;
                index_def->space.len = strlen(opt->name);
                break;
            case CREATEIDX_OPT_INITRANS:
                if (index_def->initrans != 0) {
                    OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "duplicate initrans specification");
                    return OG_ERROR;
                }
                index_def->initrans = opt->size;
                break;
            case CREATEIDX_OPT_LOCAL:
                status = og_parse_part_index(stmt, index_def, opt->list);
                break;
            case CREATEIDX_OPT_PCTFREE:
                if (index_def->pctfree != OG_INVALID_ID32) {
                    OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "duplicate pct_free specification");
                    return OG_ERROR;
                }
                index_def->pctfree = opt->size;
                break;
            case CREATEIDX_OPT_CRMODE:
                if (index_def->cr_mode != OG_INVALID_ID8) {
                    OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "duplicate crmode specification");
                    return OG_ERROR;
                }
                index_def->cr_mode = opt->cr_mode;
                break;
            case CREATEIDX_OPT_ONLINE:
                if (index_def->online) {
                    OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "duplicate online");
                    return OG_ERROR;
                }
                index_def->online = OG_TRUE;
                break;
            case CREATEIDX_OPT_PARALLEL:
                if (index_def->parallelism != 0) {
                    OG_SRC_THROW_ERROR_EX(opt->keyword.loc, ERR_SQL_SYNTAX_ERROR, "duplicate %s specification",
                        T2S(&opt->keyword.value));
                    return OG_ERROR;
                }
                index_def->parallelism = opt->size;
                break;
            case CREATEIDX_OPT_REVERSE:
                if (index_def->is_reverse) {
                    OG_SRC_THROW_ERROR_EX(opt->keyword.loc, ERR_SQL_SYNTAX_ERROR, "duplicate %s specification",
                        T2S(&opt->keyword.value));
                    return OG_ERROR;
                }
                index_def->is_reverse = OG_TRUE;
                break;
            case CREATEIDX_OPT_NOLOGGING:
                if (index_def->nologging) {
                    OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "duplicate nologging");
                    return OG_ERROR;
                }
                index_def->nologging = OG_TRUE;
                break;
            default:
                break;
        }
        OG_RETURN_IFERR(status);
    }

    if (index_def->initrans == 0) {
        index_def->initrans = cm_text_str_equal_ins(&index_def->user, "SYS") ?
            OG_INI_TRANS : stmt->session->knl_session.kernel->attr.initrans;
    }

    if (index_def->pctfree == OG_INVALID_ID32) {
        index_def->pctfree = OG_PCT_FREE;
    }

    if (index_def->online && index_def->parallelism != 0) {
        OG_THROW_ERROR(ERR_OPERATIONS_NOT_SUPPORT, "parallel creating", "create index online");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

status_t og_parse_create_index(sql_stmt_t *stmt, knl_index_def_t **index_def, name_with_owner *index_name,
    name_with_owner *table_name, galist_t *column_list, galist_t *index_opts)
{
    knl_index_def_t *def = NULL;
    bool32 idx_schema_explict = index_name->owner.len != 0;
    stmt->context->type = OGSQL_TYPE_CREATE_INDEX;

    if (sql_alloc_mem(stmt->context, sizeof(knl_index_def_t), (void **)index_def) != OG_SUCCESS) {
        return OG_ERROR;
    }
    def = *index_def;
    def->parallelism = 0;
    def->is_reverse = OG_FALSE;

    def->name = index_name->name;
    if (table_name->owner.len == 0) {
        cm_str2text(stmt->session->curr_schema, &def->user);
    } else {
        def->user = table_name->owner;
    }
    def->table = table_name->name;

    if (idx_schema_explict == OG_TRUE && cm_compare_text_ins(&index_name->owner, &def->user)) {
        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR,
            "index user(%s) is not consistent with table "
            "user(%s)",
            T2S(&index_name->owner), T2S_EX(&def->user));
        return OG_ERROR;
    }

    /*
     * regist ddl table
     */
    OG_RETURN_IFERR(sql_regist_ddl_table(stmt, &def->user, &def->table));

    if (og_parse_column_list(stmt, &def->columns, &def->is_func, column_list) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (og_parse_index_attrs(stmt, def, index_opts) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

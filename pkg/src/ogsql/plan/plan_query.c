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
#include "plan_scan.h"
#include "plan_query.h"
#include "plan_dml.h"
#include "plan_rbo.h"
#include "dml_parser.h"
#include "ogsql_func.h"
#include "ogsql_aggr.h"
#include "srv_instance.h"
#include "ogsql_cond_rewrite.h"
#include "ogsql_connect_rewrite.h"
#include "ogsql_limit.h"
#include "ogsql_row_limit_num.h"

#ifdef __cplusplus
extern "C" {
#endif

static inline void set_filter_plan_pptr(plan_assist_t *plan_ass, plan_node_t **pred_plan, plan_node_t *next_plan)
{
    if (next_plan->type == PLAN_NODE_FILTER) {
        plan_ass->filter_node_pptr = pred_plan;
    }
}

/* Initialize value type metadata with no assigned materialization slot. */
static void sql_init_row_limit_map(row_limit_value_map_t *map, typmode_t typmod)
{
    map->typmod = typmod;
    map->owned_slot.kind = ROW_LIMIT_STORE_NONE;
    map->owned_slot.column_id = OG_INVALID_ID32;
}

/* Identify output columns whose values should be saved while the input row is current. */
static bool32 sql_row_limit_saved_output(const rs_column_t *column)
{
    if (column->type == RS_COL_COLUMN) {
        return OG_TRUE;
    }
    if (column->expr->root->unary != UNARY_OPER_NONE) {
        return OG_FALSE;
    }
    switch (column->expr->root->type) {
        case EXPR_NODE_GROUP:
        case EXPR_NODE_AGGR:
        case EXPR_NODE_OVER:
        case EXPR_NODE_RS_COLUMN:
        case EXPR_NODE_DIRECT_COLUMN:
        case EXPR_NODE_COLUMN:
            return OG_TRUE;
        default:
            return OG_FALSE;
    }
}

/* Register a spool dependency once and prepare its capture reference for the input cursor. */
static status_t sql_add_row_limit_dependency(visit_assist_t *va, expr_node_t *node, bool32 correlated)
{
    galist_t *dependencies = (galist_t *)va->param0;
    row_limit_dependency_desc_t *dependency = NULL;
    for (uint32 i = 0; i < dependencies->count; ++i) {
        dependency = (row_limit_dependency_desc_t *)cm_galist_get(dependencies, i);
        if (dependency->ref == node) {
            return OG_SUCCESS;
        }
    }
    OG_RETURN_IFERR(cm_galist_new(dependencies, sizeof(row_limit_dependency_desc_t), (void **)&dependency));
    dependency->ref = node;
    dependency->capture_ref = node;
    if (correlated || node->unary != UNARY_OPER_NONE) {
        expr_node_t *capture = NULL;
        /* Only root metadata differs. Deep cloning would register ancestor
         * references again at the planner's current query level. */
        OG_RETURN_IFERR(sql_alloc_mem(va->stmt->context, sizeof(expr_node_t), (void **)&capture));
        *capture = *node;
        if (correlated) {
            if (capture->type == EXPR_NODE_COLUMN || capture->type == EXPR_NODE_DIRECT_COLUMN) {
                NODE_ANCESTOR(capture) = 0;
            } else if (capture->type == EXPR_NODE_GROUP) {
                NODE_VM_ANCESTOR(capture) = 0;
            } else if (NODE_IS_RES_ROWID(capture) || NODE_IS_RES_ROWNODEID(capture)) {
                ROWID_NODE_ANCESTOR(capture) = 0;
            }
        }
        /* Save the source value; numeric unary conversion remains deferred. */
        capture->unary = UNARY_INCLUDE_ROOT(node) ? UNARY_OPER_ROOT : UNARY_OPER_NONE;
        dependency->capture_ref = capture;
    }
    sql_init_row_limit_map(&dependency->value, node->typmod);
    dependency->value.owned_slot.kind = ROW_LIMIT_STORE_DEPS;
    dependency->value.owned_slot.column_id = dependencies->count - 1;
    return OG_SUCCESS;
}

/* Find values that a deferred output must capture before the input row or its execution context changes. */
static status_t sql_collect_row_limit_dependency(visit_assist_t *va, expr_node_t **node)
{
    OG_RETURN_IFERR(sql_stack_safe(va->stmt));
    if (UNARY_INCLUDE_ROOT(*node)) {
        /* ROOT may qualify a composite expression; preserve its owning root cursor. */
        return sql_add_row_limit_dependency(va, *node, OG_FALSE);
    }
    switch ((*node)->type) {
        case EXPR_NODE_COLUMN:
        case EXPR_NODE_DIRECT_COLUMN:
        case EXPR_NODE_RS_COLUMN:
        case EXPR_NODE_GROUP:
        case EXPR_NODE_AGGR:
        case EXPR_NODE_OVER:
        case EXPR_NODE_PRIOR:
            return sql_add_row_limit_dependency(va, *node, OG_FALSE);
        case EXPR_NODE_FUNC: {
            const sql_func_t *func = sql_get_func(&(*node)->value.v_func);
            if ((*node)->value.v_func.pack_id == OG_INVALID_ID32 &&
                (func->builtin_func_id == ID_FUNC_ITEM_GROUPING ||
                    func->builtin_func_id == ID_FUNC_ITEM_GROUPING_ID ||
                    func->builtin_func_id == ID_FUNC_ITEM_SYS_CONNECT_BY_PATH)) {
                /* These values need the current group/path, not only their arguments. */
                return sql_add_row_limit_dependency(va, *node, OG_FALSE);
            }
            return visit_func_node(va, *node, sql_collect_row_limit_dependency);
        }
        case EXPR_NODE_RESERVED:
            switch ((*node)->value.v_int) {
                case RES_WORD_ROWNUM:
                case RES_WORD_ROWID:
                case RES_WORD_ROWNODEID:
                case RES_WORD_ROWSCN:
                case RES_WORD_LEVEL:
                case RES_WORD_CONNECT_BY_ISLEAF:
                case RES_WORD_CONNECT_BY_ISCYCLE:
                    return sql_add_row_limit_dependency(va, *node, OG_FALSE);
                default:
                    return OG_SUCCESS;
            }
        case EXPR_NODE_SELECT: {
            sql_select_t *subselect = (sql_select_t *)(*node)->value.v_obj.ptr;
            for (uint32 i = 0; i < subselect->parent_refs->count; ++i) {
                parent_ref_t *parent = (parent_ref_t *)cm_galist_get(subselect->parent_refs, i);
                for (uint32 j = 0; j < parent->ref_columns->count; ++j) {
                    expr_node_t *ref = (expr_node_t *)cm_galist_get(parent->ref_columns, j);
                    OG_RETURN_IFERR(sql_add_row_limit_dependency(va, ref, OG_TRUE));
                }
            }
            return OG_SUCCESS;
        }
        default:
            return OG_SUCCESS;
    }
}

/* Choose which outputs to store and which inputs to capture for evaluation after row limiting. */
static status_t sql_create_row_limit_outputs(sql_stmt_t *stmt, row_limit_plan_t *desc)
{
    row_limit_output_desc_t *outputs = NULL;
    row_limit_dependency_desc_t *dependencies = NULL;
    galist_t refs;
    visit_assist_t va;
    cm_galist_init(&refs, stmt->context, sql_alloc_mem);
    sql_init_visit_assist(&va, stmt, desc->query);
    va.excl_flags = VA_EXCL_FUNC | VA_EXCL_WIN_SORT | VA_EXCL_PRIOR | VA_EXCL_ROOT;
    va.param0 = &refs;
    desc->output_count = desc->rs_columns->count;
    if (desc->output_count == 0) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, desc->output_count * sizeof(row_limit_output_desc_t),
        (void **)&outputs));
    desc->outputs = outputs;
    for (uint32 i = 0; i < desc->output_count; ++i) {
        const rs_column_t *column = (rs_column_t *)cm_galist_get(desc->rs_columns, i);
        outputs[i].column = column;
        sql_init_row_limit_map(&outputs[i].value, column->typmod);
        if (desc->level == ROW_LIMIT_LEVEL_SELECT || sql_row_limit_saved_output(column)) {
            outputs[i].mode = ROW_LIMIT_OUTPUT_SAVED;
            outputs[i].value.owned_slot.kind = ROW_LIMIT_STORE_ROWS;
            outputs[i].value.owned_slot.column_id = i;
        } else {
            outputs[i].mode = ROW_LIMIT_OUTPUT_DEFERRED;
            OG_RETURN_IFERR(visit_expr_tree(&va, column->expr, sql_collect_row_limit_dependency));
        }
    }
    desc->dependency_count = refs.count;
    if (refs.count != 0) {
        OG_RETURN_IFERR(sql_alloc_mem(stmt->context, refs.count * sizeof(row_limit_dependency_desc_t),
            (void **)&dependencies));
        for (uint32 i = 0; i < refs.count; ++i) {
            dependencies[i] = *(row_limit_dependency_desc_t *)cm_galist_get(&refs, i);
        }
    }
    desc->dependencies = dependencies;
    return OG_SUCCESS;
}

/* Describe the complete ORDER BY key list, comparison types and sort rules at the row limit's query level. */
static status_t sql_create_row_limit_keys(sql_stmt_t *stmt, row_limit_plan_t *desc)
{
    galist_t *items = desc->query == NULL ? desc->select_ctx->select_sort_items : desc->query->sort_items;
    row_limit_key_desc_t *keys = NULL;
    desc->key_count = items->count;
    if (items->count == 0) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, items->count * sizeof(row_limit_key_desc_t), (void **)&keys));
    desc->keys = keys;
    for (uint32 i = 0; i < items->count; ++i) {
        if (desc->level == ROW_LIMIT_LEVEL_QUERY) {
            const sort_item_t *item = (sort_item_t *)cm_galist_get(items, i);
            sql_init_row_limit_map(&keys[i].value, item->expr->root->typmod);
            keys[i].cmp_type = CM_IS_DATABASE_DATATYPE(item->cmp_type) ? item->cmp_type : item->expr->root->datatype;
            keys[i].sort_mode = item->sort_mode;
        } else {
            const select_sort_item_t *item = (select_sort_item_t *)cm_galist_get(items, i);
            const rs_column_t *column = (rs_column_t *)cm_galist_get(desc->rs_columns, item->rs_columns_id);
            sql_init_row_limit_map(&keys[i].value, column->typmod);
            keys[i].cmp_type = item->datatype;
            keys[i].sort_mode = item->sort_mode;
        }
        keys[i].value.owned_slot.kind = ROW_LIMIT_STORE_KEYS;
        keys[i].value.owned_slot.column_id = i;
    }
    return OG_SUCCESS;
}

/* Attach the execution mode, output layout and sort keys for new OFFSET/FETCH; leave legacy LIMIT unchanged. */
status_t sql_create_row_limit_desc(sql_stmt_t *stmt, sql_select_t *select_ctx, sql_query_t *query,
    limit_plan_t *limit)
{
    row_limit_plan_t *desc = NULL;
    limit->row_limit = NULL;
    if (limit->item.row_limit == NULL) {
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(row_limit_plan_t), (void **)&desc));
    MEMS_RETURN_IFERR(memset_s(desc, sizeof(row_limit_plan_t), 0, sizeof(row_limit_plan_t)));
    desc->level = query == NULL ? ROW_LIMIT_LEVEL_SELECT : ROW_LIMIT_LEVEL_QUERY;
    desc->item = &limit->item;
    desc->select_ctx = select_ctx;
    desc->query = query;
    desc->rs_columns = query == NULL ? select_ctx->rs_columns : query->rs_columns;
    desc->exec_mode = limit->item.row_limit->mode == ROW_LIMIT_FETCH_PERCENT ?
        ROW_LIMIT_EXEC_SPOOL : ROW_LIMIT_EXEC_STREAM;
    OG_RETURN_IFERR(sql_create_row_limit_outputs(stmt, desc));
    OG_RETURN_IFERR(sql_create_row_limit_keys(stmt, desc));
    limit->row_limit = desc;
    return OG_SUCCESS;
}

static status_t sql_create_winsort_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **winsort_plan)
{
    plan_node_t *plan = NULL;
    expr_node_t *over_node = NULL;
    plan_node_t *post_plan = NULL;
    plan_node_t *pre_plan = NULL;
    uint32 plan_id = stmt->context->plan_count++;

    if (sql_create_query_plan_ex(stmt, query, plan_ass, &plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (query->winsort_list->count == 0) {
        return OG_SUCCESS;
    }
    for (uint32 i = 0; i < query->winsort_list->count; i++) {
        if (sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)&post_plan) != OG_SUCCESS) {
            return OG_ERROR;
        }

        post_plan->type = PLAN_NODE_WINDOW_SORT;
        post_plan->plan_id = plan_id;
        over_node = (expr_node_t *)cm_galist_get(query->winsort_list, i);

        post_plan->winsort_p.winsort = over_node;

        if (pre_plan != NULL) {
            pre_plan->winsort_p.next = post_plan;
        } else {
            *winsort_plan = post_plan;
        }
        pre_plan = post_plan;
        post_plan->winsort_p.rs_columns = query->winsort_rs_columns;
    }
    post_plan->winsort_p.next = plan;
    set_filter_plan_pptr(plan_ass, &post_plan->winsort_p.next, plan);
    return OG_SUCCESS;
}

static status_t sql_create_query_limit_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **limit_plan)
{
    plan_node_t *plan = NULL;
    uint32 plan_id = stmt->context->plan_count++;

    if (sql_create_query_plan_ex(stmt, query, plan_ass, &plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)limit_plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    (*limit_plan)->type = PLAN_NODE_QUERY_LIMIT;
    (*limit_plan)->plan_id = plan_id;
    (*limit_plan)->limit.item = query->limit;
    (*limit_plan)->limit.next = plan;
    (*limit_plan)->limit.calc_found_rows = query->calc_found_rows;
    OG_RETURN_IFERR(sql_create_row_limit_desc(stmt, query->owner, query, &(*limit_plan)->limit));
    set_filter_plan_pptr(plan_ass, &(*limit_plan)->limit.next, plan);
    return OG_SUCCESS;
}

static status_t sql_create_having_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **having_plan)
{
    plan_node_t *plan = NULL;
    uint32 plan_id = stmt->context->plan_count++;

    if (sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)having_plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    plan = *having_plan;
    plan->type = PLAN_NODE_HAVING;
    plan->plan_id = plan_id;
    plan->having.cond = query->having_cond;
    return sql_create_query_plan_ex(stmt, query, plan_ass, &plan->having.next);
}

static uint16 sql_get_index_col_table_id(expr_tree_t *expr)
{
    uint16 tab_id;
    expr_node_t *arg_col = NULL;

    if (TREE_EXPR_TYPE(expr) == EXPR_NODE_COLUMN) {
        if (NODE_ANCESTOR(expr->root) != 0) {
            return OG_INVALID_ID16;
        }
    } else {
        arg_col = sql_find_column_in_func(expr->root);
        if (arg_col == NULL || NODE_ANCESTOR(arg_col) != 0) {
            return OG_INVALID_ID16;
        }
    }

    tab_id = (arg_col == NULL) ? EXPR_TAB(expr) : NODE_TAB(arg_col);
    return tab_id;
}

static bool32 sql_group_index_matched(sql_query_t *query, galist_t *group_exprs)
{
    // if group with multiple table columns, the index group cannot be set, so only check one item
    expr_tree_t *expr = (expr_tree_t *)cm_galist_get(group_exprs, 0);
    uint16 table_id = sql_get_index_col_table_id(expr);
    if (table_id == OG_INVALID_ID16) {
        return OG_FALSE;
    }
    sql_table_t *table = (sql_table_t *)(query->tables.items[table_id]);
    if (query->tables.count > 1) {
        return if_is_drive_table(query->join_root, table_id) && CAN_INDEX_GROUP(table->scan_flag);
    }
    return CAN_INDEX_GROUP(table->scan_flag);
}

bool32 sql_can_hash_mtrl_support_aggtype(sql_stmt_t *stmt, sql_query_t *query)
{
    const sql_func_t *func = NULL;
    expr_node_t *aggr_node = NULL;

    for (uint32 i = 0; i < query->aggrs->count; i++) {
        aggr_node = (expr_node_t *)cm_galist_get(query->aggrs, i);
        func = GET_AGGR_FUNC(aggr_node);
        if (func->aggr_type != AGGR_TYPE_AVG && func->aggr_type != AGGR_TYPE_SUM && func->aggr_type != AGGR_TYPE_MIN &&
            func->aggr_type != AGGR_TYPE_MAX && func->aggr_type != AGGR_TYPE_COUNT) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

plan_node_type_t sql_get_group_plan_type(sql_stmt_t *stmt, sql_query_t *query)
{
    expr_node_t *aggr_node = NULL;
    const sql_func_t *func = NULL;

    sql_table_t *table = (sql_table_t *)sql_array_get(&query->tables, 0);
    if (table->fetch_type == REMOTE_FETCHER_GROUP) {
        return PLAN_NODE_GROUP_MERGE;
    }
    if (query->sort_groups != NULL) {
        return PLAN_NODE_SORT_GROUP;
    }

    if (query->group_sets->count == 1) {
        for (uint32 i = 0; i < query->aggrs->count; i++) {
            aggr_node = (expr_node_t *)cm_galist_get(query->aggrs, i);
            func = GET_AGGR_FUNC(aggr_node);
            if (func->aggr_type == AGGR_TYPE_AVG_COLLECT || func->aggr_type == AGGR_TYPE_APPX_CNTDIS ||
                (func->aggr_type == AGGR_TYPE_GROUP_CONCAT && aggr_node->sort_items != NULL)) {
                return PLAN_NODE_MERGE_SORT_GROUP;
            }
        }
    }
    return PLAN_NODE_HASH_GROUP;
}

static status_t sql_generate_group_sets(sql_stmt_t *stmt, sql_query_t *query, group_plan_t *group_p)
{
    cube_node_t *cube_node = NULL;
    if (query->group_cubes == NULL) {
        group_p->sets = query->group_sets;
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(sql_create_list(stmt, &group_p->sets));
    for (uint32 i = 0; i < query->group_cubes->count; ++i) {
        cube_node = (cube_node_t *)cm_galist_get(query->group_cubes, i);
        OG_RETURN_IFERR(cm_galist_insert(group_p->sets, cube_node->group_set));
    }
    return OG_SUCCESS;
}

static status_t sql_create_aggr_sort_items(sql_stmt_t *stmt, expr_node_t *aggr_node, uint32 aggr_cid,
    galist_t *sort_items)
{
    uint32 vm_col;
    SAVE_AND_RESET_NODE_STACK(stmt);
    expr_node_t *node = NULL;
    for (uint32 i = 0; i < aggr_node->sort_items->count; ++i) {
        sort_item_t *sort_item = (sort_item_t *)cm_galist_get(aggr_node->sort_items, i);
        OG_RETURN_IFERR(sql_clone_expr_node(stmt->context, sort_item->expr->root, &node, sql_alloc_mem));
        OG_RETURN_IFERR(cm_galist_insert(sort_items, node));
        vm_col = aggr_cid + sort_items->count - 1;
        OG_RETURN_IFERR(sql_set_group_expr_node(stmt, sort_item->expr->root, vm_col, 0, 0, node));
    }
    SQL_RESTORE_NODE_STACK(stmt);
    return OG_SUCCESS;
}

static status_t sql_generate_merge_group_items(plan_assist_t *plan_ass, group_plan_t *group_p)
{
    uint32 aggr_cid = group_p->exprs->count + group_p->cntdis_columns->count + group_p->aggrs_args;
    OG_RETURN_IFERR(sql_create_list(plan_ass->stmt, &group_p->sort_items));

    for (uint32 i = 0; i < plan_ass->query->aggrs->count; ++i) {
        expr_node_t *aggr_node = (expr_node_t *)cm_galist_get(plan_ass->query->aggrs, i);
        const sql_func_t *func = sql_get_func(&aggr_node->value.v_func);
        if (!chk_has_aggr_sort(func->builtin_func_id, aggr_node->sort_items)) {
            continue;
        }
        OG_RETURN_IFERR(sql_create_aggr_sort_items(plan_ass->stmt, aggr_node, aggr_cid, group_p->sort_items));
        group_p->aggrs_sorts += aggr_node->sort_items->count;
    }
    return OG_SUCCESS;
}

static bool32 sql_par_can_multi_prod(sql_query_t *query, plan_node_t *plan)
{
    return OG_FALSE;
}

static status_t sql_create_group_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
                                      plan_node_t **group_plan)
{
    uint32 i;
    plan_node_t *next_plan = NULL;
    plan_node_t *plan_node = NULL;
    group_set_t *group_set = NULL;
    expr_node_t *expr_node = NULL;
    const sql_func_t *func = NULL;
    uint32 plan_id = stmt->context->plan_count++;

    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &next_plan));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)group_plan));
    plan_node = *group_plan;
    plan_node->plan_id = plan_id;
    plan_node->type = sql_get_group_plan_type(stmt, query);
    OG_RETURN_IFERR(sql_generate_group_sets(stmt, query, &plan_node->group));
    group_set = (group_set_t *)cm_galist_get(plan_node->group.sets, 0);
    plan_node->group.exprs = group_set->items;
    plan_node->group.aggrs = query->aggrs;
    plan_node->group.cntdis_columns = query->cntdis_columns;
    plan_node->group.sort_groups = query->sort_groups;
    plan_node->group.aggrs_sorts = 0;
    plan_node->group.sort_items = NULL;
    plan_node->group.next = next_plan;
    plan_node->group.multi_prod = sql_par_can_multi_prod(query, plan_node);
    set_filter_plan_pptr(plan_ass, &plan_node->group.next, next_plan);

    plan_node->group.aggrs_args = plan_node->group.aggrs->count;
    /* calculate the number of parameter used by all the aggrs */
    if (query->exists_covar) {
        for (i = 0; i < plan_node->group.aggrs->count; i++) {
            expr_node = (expr_node_t *)cm_galist_get(plan_node->group.aggrs, i);
            func = GET_AGGR_FUNC(expr_node);
            if (func->value_cnt > FO_USUAL) {
                plan_node->group.aggrs_args += (func->value_cnt - FO_USUAL); // covar_pop and covar_samp return two
                                                                        // paremeter
            }
        }
    }
    if (sql_group_index_matched(query, group_set->items)) {
        plan_node->type = PLAN_NODE_INDEX_GROUP;
    }

    if (query->has_aggr_sort) {
        return sql_generate_merge_group_items(plan_ass, &plan_node->group);
    }
    return OG_SUCCESS;
}

static status_t sql_make_cube_sub_plan_aggrs(sql_stmt_t *stmt, sql_query_t *query, galist_t **aggrs)
{
    expr_node_t *aggr_node = NULL;
    expr_node_t *node = NULL;
    sql_func_t *func = NULL;
    OG_RETURN_IFERR(sql_create_list(stmt, aggrs));

    for (uint32 i = 0; i < query->aggrs->count; i++) {
        aggr_node = (expr_node_t *)cm_galist_get(query->aggrs, i);
        func = sql_get_func(&aggr_node->value.v_func);
        OG_RETURN_IFERR(sql_clone_expr_node(stmt->context, aggr_node, &node, sql_alloc_mem));
        if (func->aggr_type == AGGR_TYPE_COUNT) {
            node->value.v_func.func_id = ID_FUNC_ITEM_SUM;
        }
        node->argument->root->type = EXPR_NODE_AGGR;
        node->argument->root->value.v_int = i;
        node->argument->root->value.type = OG_TYPE_INTEGER;
        NODE_OPTIMIZE_MODE(node->argument->root) = OPTIMIZE_NONE;
        OG_RETURN_IFERR(cm_galist_insert(*aggrs, node));
    }
    return OG_SUCCESS;
}

static status_t sql_create_cube_sub_plan(sql_stmt_t *stmt, sql_query_t *query, cube_node_t *cube_node, galist_t *plans,
    galist_t *aggrs)
{
    plan_node_t *plan_node = NULL;
    cube_node_t *sub_node = NULL;
    if (cube_node->leafs == 0) {
        cube_node->plan_id = OG_INVALID_ID32;
        return OG_SUCCESS;
    }
    OG_RETURN_IFERR(sql_stack_safe(stmt));

    OG_RETURN_IFERR(cm_galist_new(plans, sizeof(plan_node_t), (void **)&plan_node));
    cube_node->plan_id = plans->count - 1;

    plan_node->type = PLAN_NODE_HASH_GROUP;
    plan_node->plan_id = stmt->context->plan_count++;
    plan_node->group.aggrs = aggrs;
    plan_node->group.cntdis_columns = query->cntdis_columns;
    plan_node->group.sort_groups = NULL;
    plan_node->group.next = NULL;

    OG_RETURN_IFERR(sql_create_list(stmt, &plan_node->group.sets));

    for (uint32 i = 0; i < cube_node->leafs->count; i++) {
        sub_node = (cube_node_t *)cm_galist_get(cube_node->leafs, i);
        if (i == 0) {
            plan_node->group.exprs = sub_node->group_set->items;
        }
        OG_RETURN_IFERR(cm_galist_insert(plan_node->group.sets, sub_node->group_set));
        OG_RETURN_IFERR(sql_create_cube_sub_plan(stmt, query, sub_node, plans, aggrs));
    }
    return OG_SUCCESS;
}

static status_t sql_create_cube_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
                                     plan_node_t **cube_plan)
{
    cube_node_t *cube_node = NULL;
    plan_node_t *next_plan = NULL;
    plan_node_t *plan_node = NULL;
    galist_t *aggrs = NULL;
    uint32 plan_id = stmt->context->plan_count++;

    plan_ass->no_nl_batch = OG_TRUE;
    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &next_plan));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)cube_plan));
    plan_node = *cube_plan;
    plan_node->type = PLAN_NODE_GROUP_CUBE;
    plan_node->plan_id = plan_id;
    plan_node->cube.sets = query->group_sets;
    plan_node->cube.nodes = query->group_cubes;
    plan_node->cube.next = next_plan;
    set_filter_plan_pptr(plan_ass, &plan_node->cube.next, next_plan);

    OG_RETURN_IFERR(sql_create_list(stmt, &plan_node->cube.plans));
    OG_RETURN_IFERR(sql_make_cube_sub_plan_aggrs(stmt, query, &aggrs));

    for (uint32 i = 0; i < query->group_cubes->count; i++) {
        cube_node = (cube_node_t *)cm_galist_get(query->group_cubes, i);
        OG_RETURN_IFERR(sql_create_cube_sub_plan(stmt, query, cube_node, plan_node->cube.plans, aggrs));
    }
    return OG_SUCCESS;
}

static status_t sql_create_pivot_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass, plan_node_t **plan)
{
    plan_node_t *next_plan = NULL;
    plan_node_t *pivot_plan = NULL;
    group_set_t *group_set = NULL;
    uint32 plan_id = stmt->context->plan_count++;

    plan_ass->no_nl_batch = OG_TRUE;
    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &next_plan));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)plan));
    pivot_plan = *plan;
    pivot_plan->type = PLAN_NODE_HASH_GROUP_PIVOT;
    pivot_plan->plan_id = plan_id;
    pivot_plan->group.next = next_plan;
    set_filter_plan_pptr(plan_ass, &pivot_plan->group.next, next_plan);

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(pivot_assist_t), (void **)&pivot_plan->group.pivot_assist));
    pivot_plan->group.pivot_assist->for_expr = query->pivot_items->for_expr;
    pivot_plan->group.pivot_assist->in_expr = query->pivot_items->in_expr;
    pivot_plan->group.pivot_assist->aggr_count = query->pivot_items->aggr_count;
    pivot_plan->group.sets = query->pivot_items->group_sets;
    group_set = (group_set_t *)cm_galist_get(query->pivot_items->group_sets, 0);
    pivot_plan->group.exprs = group_set->items;
    pivot_plan->group.cntdis_columns = query->cntdis_columns;
    pivot_plan->group.aggrs = query->pivot_items->aggrs;

    return OG_SUCCESS;
}

static status_t sql_create_unpivot_plan(sql_stmt_t *stmt, sql_query_t *query,
                                        plan_assist_t *plan_ass, plan_node_t **plan)
{
    plan_node_t *next_plan = NULL;
    plan_node_t *unpivot_plan = NULL;
    pivot_items_t *pivot_items = query->pivot_items;
    uint32 plan_id = stmt->context->plan_count++;

    plan_ass->no_nl_batch = OG_TRUE;
    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &next_plan));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)plan));
    unpivot_plan = *plan;
    unpivot_plan->type = PLAN_NODE_UNPIVOT;
    unpivot_plan->plan_id = plan_id;
    unpivot_plan->unpivot_p.group_sets = pivot_items->group_sets;
    unpivot_plan->unpivot_p.rows = pivot_items->column_name->count / pivot_items->unpivot_data_rs->count;
    unpivot_plan->unpivot_p.include_nulls = pivot_items->include_nulls;
    unpivot_plan->unpivot_p.alias_rs_count = pivot_items->unpivot_alias_rs->count;
    unpivot_plan->unpivot_p.next = next_plan;
    set_filter_plan_pptr(plan_ass, &unpivot_plan->group.next, next_plan);

    return OG_SUCCESS;
}

static status_t sql_create_hash_mtrl_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **mtrl_plan)
{
    plan_node_t *next_plan = NULL;
    plan_node_t *plan_node = NULL;
    group_set_t *group_set = NULL;
    uint32 plan_id = stmt->context->plan_count++;

    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &next_plan));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)mtrl_plan));
    group_set = (group_set_t *)cm_galist_get(query->group_sets, 0);
    plan_node = *mtrl_plan;
    plan_node->type = PLAN_NODE_HASH_MTRL;
    plan_node->plan_id = plan_id;
    plan_node->hash_mtrl.group.sets = query->group_sets;
    plan_node->hash_mtrl.group.exprs = group_set->items;
    plan_node->hash_mtrl.group.aggrs = query->aggrs;
    plan_node->hash_mtrl.remote_keys = query->remote_keys;
    plan_node->hash_mtrl.group.cntdis_columns = query->cntdis_columns;
    plan_node->hash_mtrl.group.next = next_plan;
    plan_node->hash_mtrl.hash_mtrl_id = stmt->context->hash_mtrl_count++;
    set_filter_plan_pptr(plan_ass, &plan_node->hash_mtrl.group.next, next_plan);

    return OG_SUCCESS;
}

static inline uint16 sql_get_index_match_flag(plan_assist_t *plan_ass)
{
    sql_table_t *table = sql_get_driver_table(plan_ass);
    return table->scan_flag;
}

static status_t generate_btree_sort_keys(sql_query_t *query, btree_sort_t *btree_sort, bool8 *sort_key_map,
    bool32 *eliminate_sort)
{
    sort_item_t *item = NULL;
    btree_sort_key_t *btree_sort_key = NULL;

    for (uint32 i = 0; i < query->sort_items->count; ++i) {
        item = (sort_item_t *)cm_galist_get(query->sort_items, i);
        if (item->expr->root->type != EXPR_NODE_GROUP) {
            *eliminate_sort = OG_FALSE;
            continue;
        }

        OG_RETURN_IFERR(cm_galist_new(&btree_sort->sort_key, sizeof(btree_sort_key_t), (void **)&btree_sort_key));
        btree_sort_key->group_id = VALUE_PTR(var_vm_col_t, &item->expr->root->value)->id;
        btree_sort_key->sort_mode = item->sort_mode;
        sort_key_map[btree_sort_key->group_id] = OG_TRUE;
    }
    return OG_SUCCESS;
}

static status_t generate_btree_cmp_keys(btree_sort_t *btree_sort, bool8 *sort_key_map, uint32 total_keys)
{
    btree_cmp_key_t *btree_cmp_key = NULL;

    for (uint32 i = 0; i < total_keys; i++) {
        if (sort_key_map[i]) {
            continue;
        }
        OG_RETURN_IFERR(cm_galist_new(&btree_sort->cmp_key, sizeof(btree_cmp_key_t), (void **)&btree_cmp_key));
        btree_cmp_key->group_id = i;
    }
    return OG_SUCCESS;
}

static status_t sql_generate_btree_sort(sql_stmt_t *stmt, sql_query_t *query, uint32 total_keys,
    btree_sort_t **btree_sort, bool32 *eliminate_sort)
{
    bool8 *sort_key_map = NULL;

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(btree_sort_t), (void **)btree_sort));
    cm_galist_init(&(*btree_sort)->cmp_key, stmt->context, sql_alloc_mem);
    cm_galist_init(&(*btree_sort)->sort_key, stmt->context, sql_alloc_mem);

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, total_keys * sizeof(bool8), (void **)&sort_key_map));
    OG_RETURN_IFERR(generate_btree_sort_keys(query, *btree_sort, sort_key_map, eliminate_sort));
    return generate_btree_cmp_keys(*btree_sort, sort_key_map, total_keys);
}

static status_t sql_get_distinct_plan_type(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
                                           plan_node_t *plan,
    plan_node_type_t *plan_type)
{
    bool32 eliminate_sort = OG_TRUE;

    if (query->connect_by_cond != NULL) {
        OG_RETURN_IFERR(sql_generate_btree_sort(stmt, query, plan->distinct.columns->count, &plan->distinct.btree_sort,
            &eliminate_sort));
        if (eliminate_sort && query->limit.row_limit == NULL) {
            cm_galist_reset(query->sort_items);
        }
        *plan_type = PLAN_NODE_SORT_DISTINCT;
        return OG_SUCCESS;
    }

    uint16 scan_flag = sql_get_index_match_flag(plan_ass);
    if (CAN_INDEX_DISTINCT(scan_flag) && CAN_INDEX_SORT(scan_flag) && query->limit.row_limit == NULL) {
        cm_galist_reset(query->sort_items);
        *plan_type = PLAN_NODE_INDEX_DISTINCT;
        return OG_SUCCESS;
    }

    if (query->sort_items->count >= plan->distinct.columns->count * SORT_DISTINCT_FACTOR) {
        OG_RETURN_IFERR(sql_generate_btree_sort(stmt, query, plan->distinct.columns->count, &plan->distinct.btree_sort,
            &eliminate_sort));
        if (eliminate_sort && query->limit.row_limit == NULL) {
            cm_galist_reset(query->sort_items);
            *plan_type = PLAN_NODE_SORT_DISTINCT;
            return OG_SUCCESS;
        }
    }

    *plan_type = CAN_INDEX_DISTINCT(scan_flag) ? PLAN_NODE_INDEX_DISTINCT : PLAN_NODE_HASH_DISTINCT;
    return OG_SUCCESS;
}

#define DISTINCT_PRUNING_ENABLED g_instance->sql.enable_distinct_pruning
static status_t sql_eliminate_distinct_const_col(sql_stmt_t *stmt, sql_query_t *query, plan_node_type_t plan_type)
{
    if (!DISTINCT_PRUNING_ENABLED || plan_type != PLAN_NODE_HASH_DISTINCT || query->sort_items->count > 0 ||
        query->group_sets->count > 0 || query->connect_by_cond != NULL || query->pivot_items != NULL) {
        return OG_SUCCESS;
    }
    rs_column_t *rs_col = NULL;
    rs_column_t *del_col = NULL;
    uint32 del_count = 0;

    for (uint32 i = 0; i < query->distinct_columns->count;) {
        del_col = (rs_column_t *)cm_galist_get(query->distinct_columns, i);
        rs_col = (rs_column_t *)cm_galist_get(query->rs_columns, i + del_count);

        // Last distinct column must be left.
        if (query->distinct_columns->count > 1 && del_col->type == RS_COL_CALC &&
            sql_can_expr_node_optm_by_hash(del_col->expr->root)) {
            cm_galist_delete(query->distinct_columns, i); // Should not i++ after delete list item.
            rs_col->expr->root = del_col->expr->root;
            del_count++;
        } else {
            rs_col->expr->root->value.v_vm_col.id -= del_count;
            i++;
        }
    }

    return OG_SUCCESS;
}

static status_t sql_create_distinct_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **distinct_plan)
{
    plan_node_t *plan = NULL;
    plan_node_t *next_plan = NULL;
    uint32 plan_id = stmt->context->plan_count++;

    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &next_plan));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)distinct_plan));
    plan = *distinct_plan;
    plan->plan_id = plan_id;
    plan->distinct.next = next_plan;
    plan->distinct.columns = query->distinct_columns;
    set_filter_plan_pptr(plan_ass, &plan->distinct.next, next_plan);
    OG_RETURN_IFERR(sql_get_distinct_plan_type(stmt, query, plan_ass, plan, &plan->type));
    return sql_eliminate_distinct_const_col(stmt, query, plan->type);
}

static status_t sql_create_aggr_plan_no_optimize(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **group_plan)
{
    plan_node_t *plan = NULL;
    status_t ret;
    uint32 plan_id = stmt->context->plan_count++;

    ret = sql_create_query_plan_ex(stmt, query, plan_ass, &plan);
    OG_RETURN_IFERR(ret);
    ret = sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)group_plan);
    OG_RETURN_IFERR(ret);

    (*group_plan)->plan_id = plan_id;
    (*group_plan)->type = PLAN_NODE_AGGR;
    (*group_plan)->aggr.items = query->aggrs;
    (*group_plan)->aggr.cntdis_columns = query->cntdis_columns;
    (*group_plan)->aggr.next = plan;
    set_filter_plan_pptr(plan_ass, &(*group_plan)->aggr.next, plan);
    return OG_SUCCESS;
}

static inline status_t sql_generate_optimize_aggr_cond(sql_stmt_t *stmt, sql_query_t *query, expr_tree_t *aggrarg)
{
    uint32 rownum_upper;
    cond_node_t *cond_node = NULL;

    if (query->cond == NULL) {
        OG_RETURN_IFERR(sql_create_cond_tree(stmt->context, &query->cond));
    }
    rownum_upper = MIN(query->cond->rownum_upper, 1);

    // build condition: xxx IS NOT NULL
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&cond_node));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&cond_node->cmp));
    cond_node->type = COND_NODE_COMPARE;
    cond_node->cmp->type = CMP_TYPE_IS_NOT_NULL;
    cond_node->cmp->left = aggrarg;
    OG_RETURN_IFERR(sql_add_cond_node(query->cond, cond_node));
    query->cond->rownum_upper = rownum_upper;
    return OG_SUCCESS;
}

static inline void set_aggr_sort_item_info(expr_node_t *aggr_node, sort_item_t *item, bool32 only_max)
{
    unary_oper_t unary;
    item->expr = aggr_node->argument;
    unary = item->expr->root->unary;
    if (only_max) {
        item->direction = unary == UNARY_OPER_NEGATIVE ? SORT_MODE_ASC : SORT_MODE_DESC;
    } else {
        item->direction = unary == UNARY_OPER_NEGATIVE ? SORT_MODE_DESC : SORT_MODE_ASC;
    }
    item->nulls_pos = DEFAULT_NULLS_SORTING_POSITION(item->direction);
}

static status_t sql_create_aggr_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass, plan_node_t **plan)
{
    plan_node_t *next_plan = NULL;
    expr_node_t *aggrnode = NULL;
    bool32 onlymin = OG_FALSE;
    bool32 onlymax = OG_FALSE;
    galist_t *sort_items = NULL;
    sort_item_t *item = NULL;
    const sql_func_t *func = NULL;

    // must be the nearest one to filter plan
    // like select max(c) from t where a = ? and b = ?; (a,b,c) is index
    // descend scan can be used according to index (a,b,c), use the first record matched
    aggrnode = (expr_node_t *)cm_galist_get(query->aggrs, 0);
    if (query->aggrs->count == 1) {
        func = GET_AGGR_FUNC(aggrnode);
        onlymin = (func->aggr_type == AGGR_TYPE_MIN);
        onlymax = (func->aggr_type == AGGR_TYPE_MAX);
    }
    if (!onlymax && !onlymin) {
        return sql_create_aggr_plan_no_optimize(stmt, query, plan_ass, plan);
    }

    OGSQL_SAVE_STACK(stmt);
    OG_RETURN_IFERR(cm_stack_alloc(stmt->session->stack, sizeof(galist_t), (void **)&sort_items));
    cm_galist_init(sort_items, stmt->session->stack, cm_stack_alloc);

    OG_RETURN_IFERR(cm_galist_new(sort_items, sizeof(sort_item_t), (void **)&item));
    set_aggr_sort_item_info(aggrnode, item, onlymax);

    uint32 plan_id = stmt->context->plan_count++;
    plan_ass->sort_items = sort_items;
    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &next_plan));
    plan_ass->sort_items = NULL;

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)plan));
    (*plan)->type = PLAN_NODE_AGGR;
    (*plan)->plan_id = plan_id;
    (*plan)->aggr.items = query->aggrs;
    (*plan)->aggr.cntdis_columns = query->cntdis_columns;
    (*plan)->aggr.next = next_plan;
    set_filter_plan_pptr(plan_ass, &(*plan)->aggr.next, next_plan);

    if (next_plan->type != PLAN_NODE_SCAN || !sql_sort_index_matched(query, sort_items, next_plan)) {
        OGSQL_RESTORE_STACK(stmt);
        return OG_SUCCESS;
    }
    OGSQL_RESTORE_STACK(stmt);
    (*plan)->type = PLAN_NODE_INDEX_AGGR;
    return sql_generate_optimize_aggr_cond(stmt, query, aggrnode->argument);
}

static status_t sql_create_for_update_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
                                           plan_node_t **plan)
{
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)plan));
    (*plan)->type = PLAN_NODE_FOR_UPDATE;
    (*plan)->plan_id = stmt->context->plan_count++;

    plan_ass->no_nl_batch = OG_TRUE;
    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &(*plan)->for_update.next));
    if (IF_LOCK_IN_FETCH(query)) {
        return OG_SUCCESS;
    }

    OG_RETURN_IFERR(sql_create_list(stmt, &(*plan)->for_update.rowids));

    for (uint32 i = 0; i < query->tables.count; i++) {
        sql_table_t *table = (sql_table_t *)sql_array_get(&query->tables, i);
        if (table->type == NORMAL_TABLE && table->for_update) {
            expr_tree_t *rowid = NULL;
            OG_RETURN_IFERR(sql_create_rowid_expr(stmt, table->id, &rowid));
            OG_RETURN_IFERR(cm_galist_insert((*plan)->for_update.rowids, rowid));
        }
    }
    return OG_SUCCESS;
}

cond_tree_t *sql_get_rownum_cond(sql_stmt_t *stmt, sql_query_t *query)
{
    if (IS_COORDINATOR && IS_APP_CONN(stmt->session)) {
        return query->filter_cond;
    }
    if (query->join_assist.outer_node_count > 0) {
        return query->filter_cond;
    }
    return query->cond;
}

static status_t sql_create_rownum_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **row_num_plan)
{
    plan_node_t *plan = NULL;
    uint32 plan_id = stmt->context->plan_count++;
    if (QUERY_HAS_ROWNUM(query)) {
        plan_ass->no_nl_batch = OG_TRUE;
    }
    if (sql_create_query_plan_ex(stmt, query, plan_ass, &plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)row_num_plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    (*row_num_plan)->type = PLAN_NODE_ROWNUM;
    (*row_num_plan)->plan_id = plan_id;
    (*row_num_plan)->rownum_p.next = plan;
    (*row_num_plan)->rows = GET_MAX_ROWNUM(sql_get_rownum_cond(stmt, query));
    set_filter_plan_pptr(plan_ass, &(*row_num_plan)->rownum_p.next, plan);

    return OG_SUCCESS;
}

static status_t sql_create_filter_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **filter_plan)
{
    plan_node_t *plan = NULL;

    plan_ass->filter_node_pptr = filter_plan;
    if (sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)filter_plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    plan = *filter_plan;
    plan->type = PLAN_NODE_FILTER;
    plan->filter.cond = query->filter_cond;
    plan->plan_id = stmt->context->plan_count++;
    return sql_create_query_plan_ex(stmt, query, plan_ass, &plan->filter.next);
}

static bool32 sql_sort_scan_index_matched(sql_query_t *query, galist_t *sort_items)
{
    // if sort with multi table columns, then sortable can not be set, so only check one item
    sort_item_t *sort_item = (sort_item_t *)cm_galist_get(sort_items, 0);
    expr_tree_t *expr = sort_item->expr;
    uint16 tab = sql_get_index_col_table_id(expr);
    if (tab == OG_INVALID_ID16) {
        return OG_FALSE;
    }
    sql_table_t *table = (sql_table_t *)query->tables.items[tab];
    if (query->tables.count > 1) {
        return if_is_drive_table(query->join_root, tab) && CAN_INDEX_SORT(table->scan_flag);
    }
    return CAN_INDEX_SORT(table->scan_flag);
}

static bool32 sql_match_sort_items(galist_t *sort_items, galist_t *checkitems)
{
    return OG_FALSE;
}

bool32 if_is_drive_table(sql_join_node_t *join_node, uint16 table)
{
    switch (join_node->oper) {
        case JOIN_OPER_HASH:
        case JOIN_OPER_HASH_LEFT:
        case JOIN_OPER_HASH_SEMI:
        case JOIN_OPER_HASH_ANTI:
        case JOIN_OPER_HASH_ANTI_NA:
            if (join_node->hash_left) {
                return (bool32)(!sql_table_in_list(&join_node->left->tables, table) &&
                    if_is_drive_table(join_node->right, table));
            }
            return (bool32)(!sql_table_in_list(&join_node->right->tables, table) &&
                if_is_drive_table(join_node->left, table));

        case JOIN_OPER_NL:
        case JOIN_OPER_NL_LEFT:
        case JOIN_OPER_NL_BATCH:
            return (bool32)(!sql_table_in_list(&join_node->right->tables, table) &&
                if_is_drive_table(join_node->left, table));

        case JOIN_OPER_NONE:
            return (table == TABLE_OF_JOIN_LEAF(join_node)->id);

        default:
            return OG_FALSE;
    }
}

bool32 sql_sort_index_matched(sql_query_t *query, galist_t *sort_items, plan_node_t *next_plan)
{
    sql_query_t *nextqry = NULL;

    switch (next_plan->type) {
        case PLAN_NODE_AGGR:
        case PLAN_NODE_SORT_DISTINCT:
            return sql_match_sort_items(sort_items, next_plan->aggr.items);

        case PLAN_NODE_HAVING:
            return sql_sort_index_matched(query, sort_items, next_plan->having.next);
        case PLAN_NODE_UNION:
        case PLAN_NODE_MINUS:
        case PLAN_NODE_HASH_MINUS:
            nextqry = next_plan->set_p.left->query.ref;
            return sql_match_sort_items(sort_items, nextqry->rs_columns);

        case PLAN_NODE_SCAN:
        case PLAN_NODE_JOIN:
            break;
        case PLAN_NODE_CONNECT:
        case PLAN_NODE_CONNECT_HASH:
            if (query->order_siblings) {
                if (next_plan->connect.next_start_with == next_plan->connect.next_connect_by) {
                    return sql_sort_index_matched(query, sort_items, next_plan->connect.next_start_with);
                } else {
                    return (bool32)(sql_sort_index_matched(query, sort_items, next_plan->connect.next_start_with) &&
                        sql_sort_index_matched(query, sort_items, next_plan->connect.next_connect_by));
                }
            }
            return OG_FALSE;
        case PLAN_NODE_ROWNUM:
            return sql_sort_index_matched(query, sort_items, next_plan->rownum_p.next);
        case PLAN_NODE_FILTER:
            return sql_sort_index_matched(query, sort_items, next_plan->filter.next);
        default:
            return OG_FALSE;
    }

    return sql_sort_scan_index_matched(query, sort_items);
}

static status_t sql_create_group_rs_from_column(sql_stmt_t *stmt, rs_column_t *column, rs_column_t *rs_col, uint32 index)
{
    expr_node_t *origin_ref = NULL;

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(expr_tree_t), (void **)&rs_col->expr));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&rs_col->expr->root));
    rs_col->expr->root->typmod.is_array = column->typmod.is_array;
    rs_col->type = RS_COL_CALC;
    rs_col->expr->owner = stmt->context;
    rs_col->expr->root->datatype = column->datatype;

    OG_RETURN_IFERR(sql_generate_origin_ref(stmt, column, &origin_ref));
    return sql_set_group_expr_node(stmt, rs_col->expr->root, index, 0, 0, origin_ref);
}

status_t sql_create_mtrl_plan_rs_columns(sql_stmt_t *stmt, sql_query_t *query, galist_t **plan_rs_columns)
{
    uint32 i;
    rs_column_t *plan_rs_col = NULL;
    rs_column_t *query_rs_col = NULL;
    galist_t *query_rs_columns = query->rs_columns;
    if (sql_create_list(stmt, plan_rs_columns) != OG_SUCCESS) {
        return OG_ERROR;
    }

    for (i = 0; i < query_rs_columns->count; i++) {
        if (cm_galist_new(*plan_rs_columns, sizeof(rs_column_t), (pointer_t *)&plan_rs_col) != OG_SUCCESS) {
            return OG_ERROR;
        }

        query_rs_col = (rs_column_t *)cm_galist_get(query_rs_columns, i);
        *plan_rs_col = *query_rs_col;
        SET_NODE_STACK_CURR_QUERY(stmt, query);
        OG_RETURN_IFERR(sql_create_group_rs_from_column(stmt, query_rs_col, plan_rs_col, i));
        SQL_RESTORE_NODE_STACK(stmt);
    }

    return OG_SUCCESS;
}

static inline bool32 check_subselect_rs_in_order(expr_node_t *select_rs, galist_t *sort_items)
{
    sort_item_t *item = NULL;
    for (uint32 i = 0; i < sort_items->count; i++) {
        item = (sort_item_t *)cm_galist_get(sort_items, i);
        if (select_rs->value.v_obj.id == item->expr->root->value.v_obj.id &&
            select_rs->value.v_obj.ptr == item->expr->root->value.v_obj.ptr) {
            return OG_TRUE;
        }
    }
    return OG_FALSE;
}

static inline bool32 check_rs_has_pending_rownum(plan_node_t *sort_plan, rs_column_t *rs_col)
{
    return sort_plan->type == PLAN_NODE_QUERY_SIBL_SORT && OG_BIT_TEST(rs_col->rs_flag, RS_HAS_ROWNUM);
}

static inline bool32 check_dyna_subselect_can_mtrl_opt(rs_column_t *query_rs_col, galist_t *sort_items)
{
    return (!IS_COORDINATOR) && query_rs_col->type == RS_COL_CALC &&
        query_rs_col->expr->root->type == EXPR_NODE_SELECT &&
        ((sql_select_t *)query_rs_col->expr->root->value.v_obj.ptr)->parent_refs->count != 0 &&
        !check_subselect_rs_in_order(query_rs_col->expr->root, sort_items);
}

static status_t gen_group_expr_except_rownum(visit_assist_t *va, expr_node_t **node)
{
    if (NODE_IS_RES_ROWNUM(*node) || NODE_IS_CONST(*node)) {
        return OG_SUCCESS;
    }

    return sql_gen_group_rs_by_expr(va->stmt, (galist_t *)va->param0, *node);
}

static status_t gen_mtrl_expr_by_pending_rownum(sql_stmt_t *stmt, galist_t *columns, expr_tree_t *expr)
{
    visit_assist_t visit_as;
    sql_init_visit_assist(&visit_as, stmt, NULL);
    visit_as.param0 = columns;
    return visit_expr_tree(&visit_as, expr, gen_group_expr_except_rownum);
}

/* Check whether an expression can move past sorting and whether it needs captured inputs for later evaluation. */
static status_t sql_check_expr_can_eval_on_output(visit_assist_t *va, expr_node_t **node)
{
    if (UNARY_INCLUDE_ROOT(*node)) {
        va->result0 = OG_FALSE;
        return OG_SUCCESS;
    }
    switch ((*node)->type) {
        case EXPR_NODE_CONST:
        case EXPR_NODE_PARAM:
            return OG_SUCCESS;
        case EXPR_NODE_COLUMN:
        case EXPR_NODE_DIRECT_COLUMN:
        case EXPR_NODE_GROUP:
        case EXPR_NODE_AGGR:
        case EXPR_NODE_OVER:
            va->result1 = OG_TRUE;
            return OG_SUCCESS;
        case EXPR_NODE_RESERVED:
            if (!sql_is_const_expr_node(*node)) {
                va->result0 = OG_FALSE;
            }
            return OG_SUCCESS;
        case EXPR_NODE_FUNC: {
            const sql_func_t *func = sql_get_func(&(*node)->value.v_func);
            /* Do not move volatile or context-dependent functions across sort. */
            if ((*node)->value.v_func.pack_id == OG_INVALID_ID32 &&
                (func->indexable || (func->options == FO_NORMAL && func->builtin_func_id != ID_FUNC_ITEM_RAND))) {
                return visit_func_node(va, *node, sql_check_expr_can_eval_on_output);
            }
            va->result0 = OG_FALSE;
            return OG_SUCCESS;
        }
        default:
            va->result0 = OG_FALSE;
            return OG_SUCCESS;
    }
}

/* Save an expression input in the sort row and replace it with a reference, preserving deferred unary conversion. */
static status_t sql_replace_expr_input_with_sort_column_ref(visit_assist_t *va, expr_node_t **node)
{
    if (sql_is_const_expr_node(*node) || (*node)->type == EXPR_NODE_PARAM) {
        return OG_SUCCESS;
    }
    galist_t *columns = (galist_t *)va->param0;
    rs_column_t *source = NULL;
    rs_column_t result = { 0 };
    expr_node_t *ref = *node;
    OG_RETURN_IFERR(cm_galist_new(columns, sizeof(rs_column_t), (void **)&source));
    source->type = RS_COL_CALC;
    source->typmod = ref->typmod;
    OG_RETURN_IFERR(sql_alloc_mem(va->stmt->context, sizeof(expr_tree_t), (void **)&source->expr));
    OG_RETURN_IFERR(sql_alloc_mem(va->stmt->context, sizeof(expr_node_t), (void **)&source->expr->root));
    source->expr->owner = va->stmt->context;
    *source->expr->root = *ref;
    /* Save the dependency without moving its unary conversion before FETCH. */
    source->expr->root->unary = UNARY_INCLUDE_ROOT(ref) ? UNARY_OPER_ROOT : UNARY_OPER_NONE;
    OG_RETURN_IFERR(sql_create_group_rs_from_column(va->stmt, source, &result, columns->count - 1));
    result.expr->root->unary = ref->unary;
    *node = result.expr->root;
    return OG_SUCCESS;
}

/* Defer an eligible computed column until output by saving its inputs in the sort row. */
static status_t sql_try_defer_expr_eval_until_output(sql_stmt_t *stmt, query_sort_plan_t *sort_plan,
    rs_column_t *column, bool32 *deferred)
{
    *deferred = OG_FALSE;
    if (column->type != RS_COL_CALC || sql_row_limit_saved_output(column)) {
        return OG_SUCCESS;
    }
    visit_assist_t va;
    sql_init_visit_assist(&va, stmt, NULL);
    /* ROOT may qualify a whole expression, whose inputs must retain the root cursor. */
    va.excl_flags = VA_EXCL_FUNC | VA_EXCL_PROC | VA_EXCL_WIN_SORT | VA_EXCL_PRIOR | VA_EXCL_ROOT;
    va.result0 = OG_TRUE;
    va.result1 = OG_FALSE;
    OG_RETURN_IFERR(visit_expr_tree(&va, column->expr, sql_check_expr_can_eval_on_output));
    /* Keep constant/parameter-only outputs in the existing row layout. In
     * particular, projection pruning for COUNT(*) must not leave a zero-column
     * materialized row, which the row encoder does not support. */
    if (!va.result0 || !va.result1) {
        return OG_SUCCESS;
    }
    va.excl_flags = VA_EXCL_WIN_SORT;
    va.param0 = sort_plan->select_columns;
    OG_RETURN_IFERR(visit_expr_tree(&va, column->expr, sql_replace_expr_input_with_sort_column_ref));
    sort_plan->has_pending_rs = OG_TRUE;
    *deferred = OG_TRUE;
    return OG_SUCCESS;
}

static status_t sql_create_sort_plan_mtrl_columns(sql_stmt_t *stmt, galist_t *query_rs_columns, plan_node_t *plan,
    galist_t *sort_items, const row_limit_spec_t *row_limit)
{
    rs_column_t *query_rs_col = NULL;
    rs_column_t *plan_rs_col = NULL;
    query_sort_plan_t *sort_plan = &plan->query_sort;

    OG_RETURN_IFERR(sql_create_list(stmt, &sort_plan->select_columns));
    for (uint32 i = 0; i < query_rs_columns->count; i++) {
        query_rs_col = (rs_column_t *)cm_galist_get(query_rs_columns, i);
        /* Sibling sorting uses the same pending-column reader. Keep its PERCENT
         * materialization and existing ROWNUM/context-dependent handling unchanged. */
        if (row_limit != NULL && (plan->type == PLAN_NODE_QUERY_SORT ||
            (plan->type == PLAN_NODE_QUERY_SIBL_SORT && row_limit->mode == ROW_LIMIT_FETCH_ROWS))) {
            bool32 deferred;
            OG_RETURN_IFERR(sql_try_defer_expr_eval_until_output(stmt, sort_plan, query_rs_col, &deferred));
            if (deferred) {
                continue;
            }
        }
        if (check_rs_has_pending_rownum(plan, query_rs_col)) {
            sort_plan->has_pending_rs = OG_TRUE;
            OG_RETURN_IFERR(gen_mtrl_expr_by_pending_rownum(stmt, sort_plan->select_columns, query_rs_col->expr));
        } else if (check_dyna_subselect_can_mtrl_opt(query_rs_col, sort_items)) {
            sort_plan->has_pending_rs = OG_TRUE;
            OG_RETURN_IFERR(
                sql_gen_group_rs_col_by_subselect(stmt, sort_plan->select_columns, query_rs_col->expr->root));
        } else {
            OG_RETURN_IFERR(
                cm_galist_new(sort_plan->select_columns, sizeof(rs_column_t), (pointer_t *)&plan_rs_col));
            *plan_rs_col = *query_rs_col;
            OG_RETURN_IFERR(sql_create_group_rs_from_column(stmt, plan_rs_col, query_rs_col,
                sort_plan->select_columns->count - 1));
        }
    }
    return OG_SUCCESS;
}

static status_t sql_create_rowid_rs_columns(sql_stmt_t *stmt, sql_query_t *query)
{
    for (uint32 i = 0; i < query->tables.count; i++) {
        sql_table_t *table = (sql_table_t *)sql_array_get(&query->tables, i);
        OG_RETURN_IFERR(sql_create_rowid_rs_column(stmt, i, table->type, query->rs_columns));
    }
    return OG_SUCCESS;
}

#define IS_SIBLINGS_SORT(query) (query)->order_siblings && !(query)->has_distinct

static status_t check_expr_contains_rownum_or_const_only(visit_assist_t *va, expr_node_t **node)
{
    if (va->result0 == OG_TRUE && !NODE_IS_RES_ROWNUM(*node) && !sql_is_const_expr_node(*node)) {
        va->result0 = OG_FALSE;
    }
    return OG_SUCCESS;
}

static bool32 check_siblings_order_can_eliminated(sql_stmt_t *stmt, sql_query_t *query)
{
    // if siblings order query's rs contain rownum or const only, then eliminate siblings order by
    visit_assist_t visit_as;
    uint32 i;
    sql_init_visit_assist(&visit_as, stmt, query);
    for (i = 0; i < query->rs_columns->count; ++i) {
        rs_column_t *rs = (rs_column_t *)cm_galist_get(query->rs_columns, i);
        if (rs->type == RS_COL_COLUMN) {
            break;
        }
        visit_as.excl_flags |= VA_EXCL_PROC | VA_EXCL_WIN_SORT | VA_EXCL_FUNC;
        visit_as.result0 = OG_TRUE;
        OG_BREAK_IF_ERROR(visit_expr_tree(&visit_as, rs->expr, check_expr_contains_rownum_or_const_only));
        if (visit_as.result0 == OG_FALSE) {
            break;
        }
    }
    return (i == query->rs_columns->count);
}

/* Gate sort elimination and Top-N on simple single-table ROWS ONLY queries with direct output columns. */
static bool32 sql_row_limit_allows_sort_opt(sql_query_t *query)
{
    const row_limit_spec_t *spec = query->limit.row_limit;
    if (spec->mode != ROW_LIMIT_FETCH_ROWS || spec->with_ties || query->calc_found_rows ||
        query->tables.count != 1 || query->connect_by_cond != NULL || query->rs_columns->count == 0) {
        return OG_FALSE;
    }
    sql_table_t *table = (sql_table_t *)sql_array_get(&query->tables, 0);
    if (table->type != NORMAL_TABLE) {
        return OG_FALSE;
    }
    /* Start with direct outputs: pruning sort candidates must not change when
     * projection expressions are evaluated or discard per-row execution state. */
    for (uint32 i = 0; i < query->rs_columns->count; ++i) {
        rs_column_t *column = (rs_column_t *)cm_galist_get(query->rs_columns, i);
        if (column->type != RS_COL_COLUMN) {
            return OG_FALSE;
        }
    }
    return OG_TRUE;
}

static bool32 if_sort_can_eliminated(sql_stmt_t *stmt, sql_query_t *query, galist_t *sort_items, plan_node_t *next_plan)
{
    if (sort_items->count == 0) {
        return OG_TRUE;
    }
    if (query->limit.row_limit != NULL && !sql_row_limit_allows_sort_opt(query)) {
        return OG_FALSE;
    }

    if (IS_SIBLINGS_SORT(query) && check_siblings_order_can_eliminated(stmt, query)) {
        return OG_TRUE;
    }

    for (uint32 i = 0; i < sort_items->count; ++i) {
        sort_item_t *sort_item = (sort_item_t *)cm_galist_get(sort_items, i);

        /* If the nulls position of an sort items is not equal to the default position of its direction,
         * then the index can not eliminate the sort operation. Since our indexes are built by using
         * default NULLS position, @see DEFAULT_NULLS_SORTING_POSITION */
        if (!sql_nulls_pos_is_default(&sort_item->sort_mode)) {
            return OG_FALSE;
        }
    }

    return sql_sort_index_matched(query, sort_items, next_plan);
}

/* Use the sum of normalized constant OFFSET and FETCH values when it fits the existing Top-N threshold. */
static status_t sql_get_row_limit_topn(sql_stmt_t *stmt, sql_query_t *query, uint32 *rownum_upper)
{
    if (query->limit.count == NULL || !sql_row_limit_allows_sort_opt(query)) {
        return OG_SUCCESS;
    }
    expr_tree_t *exprs[] = { (expr_tree_t *)query->limit.offset, (expr_tree_t *)query->limit.count };
    row_limit_value_t values[2];
    row_limit_value_t total;
    for (uint32 i = 0; i < ELEMENT_COUNT(exprs); ++i) {
        sql_row_limit_set_uint64(&values[i], 0);
        if (exprs[i] == NULL) {
            continue;
        }
        /* Do not evaluate binds, conversions, REAL special values or functions early. */
        expr_node_t *root = exprs[i]->root;
        if (root->type != EXPR_NODE_CONST || root->value.is_null || !OG_IS_NUMERIC_TYPE(root->value.type) ||
            root->value.type == OG_TYPE_REAL) {
            return OG_SUCCESS;
        }
        variant_t value;
        OG_RETURN_IFERR(sql_exec_expr(stmt, exprs[i], &value));
        OG_RETURN_IFERR(sql_normalize_row_limit_value(&value,
            i == 0 ? ROW_LIMIT_NUM_OFFSET : ROW_LIMIT_NUM_ROWS_ONLY, &values[i]));
        if (sql_compare_row_limit_uint64(&values[i], OG_MAX_TOPN_THRESHOLD) > 0) {
            return OG_SUCCESS;
        }
    }
    OG_RETURN_IFERR(sql_add_row_limit_values(&values[0], &values[1], &total));
    if (sql_compare_row_limit_uint64(&total, OG_MAX_TOPN_THRESHOLD) > 0) {
        return OG_SUCCESS;
    }
    return cm_dec8_to_uint32(&total.value.v_dec, rownum_upper, ROUND_TRUNC);
}

status_t get_limit_total_value(sql_stmt_t *stmt, sql_query_t *query, uint32 *rownum_upper)
{
    variant_t limit_offset_var;
    variant_t limit_count_var;
    uint32 row_count = 0;

    if (query->limit.row_limit != NULL) {
        return sql_get_row_limit_topn(stmt, query, rownum_upper);
    }
    if (query->limit.count == NULL) {
        return OG_SUCCESS;
    }
    if (query->limit.offset != NULL) {
        expr_tree_t *limit_offset = (expr_tree_t *)query->limit.offset;
        if (!sql_is_const_expr_tree(limit_offset)) {
            return OG_SUCCESS;
        }

        OG_RETURN_IFERR(sql_exec_expr(stmt, limit_offset, &limit_offset_var));
        if (limit_offset_var.is_null) {
            OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "offset must not be null");
            return OG_ERROR;
        }

        OG_RETURN_IFERR(sql_convert_limit_num(&limit_offset_var));
        if (limit_offset_var.v_bigint < 0) {
            OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "offset must not be negative");
            return OG_ERROR;
        }
        if (limit_offset_var.v_bigint > OG_MAX_TOPN_THRESHOLD) {
            return OG_SUCCESS;
        }
        row_count += (uint32)limit_offset_var.v_bigint;
    }

    if (query->limit.count != NULL) {
        expr_tree_t *limit_count = (expr_tree_t *)query->limit.count;
        if (!sql_is_const_expr_tree(limit_count)) {
            return OG_SUCCESS;
        }
        OG_RETURN_IFERR(sql_exec_expr(stmt, limit_count, &limit_count_var));
        if (limit_count_var.is_null) {
            OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "limit must not be null");
            return OG_ERROR;
        }

        OG_RETURN_IFERR(sql_convert_limit_num(&limit_count_var));
        if (limit_count_var.v_bigint < 0) {
            OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "limit must not be negative");
            return OG_ERROR;
        }
        if (limit_count_var.v_bigint > OG_MAX_TOPN_THRESHOLD) {
            return OG_SUCCESS;
        }
        row_count += (uint32)limit_count_var.v_bigint;
    }
    *rownum_upper = row_count;
    return OG_SUCCESS;
}

bool32 if_parent_changes_rows_count(sql_query_t *query, uint32 *rownum_upper)
{
    if (query->tables.count != 1 || query->group_sets->count > 0 || query->connect_by_cond != NULL ||
        query->filter_cond != NULL || query->has_distinct || query->winsort_list->count > 0 ||
        query->aggrs->count > 0 || query->pivot_items != NULL || LIMIT_CLAUSE_OCCUR(&query->limit)) {
        return OG_TRUE;
    }

    if (query->cond == NULL || query->cond->root->type == COND_NODE_TRUE) {
        return OG_FALSE;
    }

    if (query->cond->root->type == COND_NODE_COMPARE && GET_MAX_ROWNUM(query->cond) != OG_INFINITE32) {
        *rownum_upper = query->cond->rownum_upper;
        return OG_FALSE;
    }
    return OG_TRUE;
}

static status_t calc_query_sort_rownum_upper(sql_stmt_t *stmt, sql_query_t *query, plan_node_t *sort_plan,
    uint32 *rownum_upper)
{
    *rownum_upper = OG_INFINITE32;
    if (query->calc_found_rows) {
        return OG_SUCCESS;
    }

    if (sort_plan->type != PLAN_NODE_QUERY_SORT) {
        return OG_SUCCESS;
    }

    if (LIMIT_CLAUSE_OCCUR(&query->limit)) {
        return get_limit_total_value(stmt, query, rownum_upper);
    }

    sql_query_t *parent = query->owner != NULL ? query->owner->parent : NULL;
    uint32 max_row = OG_INFINITE32;
    while (parent != NULL && !if_parent_changes_rows_count(parent, &max_row)) {
        if (max_row != OG_INFINITE32) {
            *rownum_upper = max_row;
            return OG_SUCCESS;
        }
        if (parent->owner == NULL) {
            break;
        }
        parent = parent->owner->parent;
    }
    return OG_SUCCESS;
}

/* First create the next plan. Then check whether need to create the sort plan, or use the index directly. */
static status_t sql_create_query_sort_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **sort_plan)
{
    plan_node_t *next_plan = NULL;
    uint32 plan_id = stmt->context->plan_count++;
    plan_ass->sort_items = query->sort_items;
    if (sql_create_query_plan_ex(stmt, query, plan_ass, &next_plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (if_sort_can_eliminated(stmt, query, query->sort_items, next_plan)) {
        *sort_plan = next_plan;
        return OG_SUCCESS;
    }

    if (sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)sort_plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    if (IS_SIBLINGS_SORT(query)) {
        (*sort_plan)->type = PLAN_NODE_QUERY_SIBL_SORT;
    } else {
        (*sort_plan)->type = PLAN_NODE_QUERY_SORT;
    }
    OG_RETURN_IFERR(calc_query_sort_rownum_upper(stmt, query, *sort_plan, &(*sort_plan)->query_sort.rownum_upper));
    (*sort_plan)->plan_id = plan_id;
    (*sort_plan)->query_sort.items = query->sort_items;
    (*sort_plan)->query_sort.select_columns = query->rs_columns;
    (*sort_plan)->query_sort.next = next_plan;
    set_filter_plan_pptr(plan_ass, &(*sort_plan)->query_sort.next, next_plan);

    // delete from order by
    if (query->rs_columns->count == 0) {
        OG_RETURN_IFERR(sql_create_rowid_rs_columns(stmt, query));
    }
    return sql_create_sort_plan_mtrl_columns(stmt, query->rs_columns, *sort_plan, query->sort_items,
        query->limit.row_limit);
}

static status_t sql_clone_join_root_table(void *ogx, sql_stmt_t *stmt, sql_join_node_t *src_join_root, sql_array_t **tables,
    ga_alloc_func_t alloc_mem_func)
{
    sql_table_t *table = NULL;
    sql_table_t *new_table = NULL;

    OG_RETURN_IFERR(sql_push(stmt, sizeof(sql_array_t), (void **)tables));
    OG_RETURN_IFERR(sql_array_init(*tables, OG_MAX_JOIN_TABLES, stmt, sql_stack_alloc));
    (*tables)->count = OG_MAX_JOIN_TABLES;
    for (uint32 i = 0; i < src_join_root->tables.count; i++) {
        table = (sql_table_t *)sql_array_get(&src_join_root->tables, i);
        OG_RETURN_IFERR(alloc_mem_func(ogx, sizeof(sql_table_t), (void **)&new_table));
        *new_table = *table;
        if (table->scan_part_info != NULL) {
            OG_RETURN_IFERR(alloc_mem_func(ogx, sizeof(scan_part_info_t), (void **)&new_table->scan_part_info));
            *new_table->scan_part_info = *table->scan_part_info;
        }
        OG_RETURN_IFERR(sql_array_set(*tables, new_table->id, new_table));
    }
    return OG_SUCCESS;
}

static status_t sql_clone_nl_full_opt_info(sql_stmt_t *stmt, void *ogx, sql_join_node_t *src_root,
    sql_join_node_t *dst_root, ga_alloc_func_t alloc_mem_func)
{
    if (src_root->oper == JOIN_OPER_NL_FULL) {
        dst_root->nl_full_opt_info.opt_type = src_root->nl_full_opt_info.opt_type;
        if (src_root->nl_full_opt_info.opt_type == NL_FULL_DUPL_DRIVE) {
            OG_RETURN_IFERR(sql_clone_join_root(stmt, ogx, src_root->nl_full_opt_info.r_drive_tree,
                &dst_root->nl_full_opt_info.r_drive_tree, NULL, alloc_mem_func));
        } else if (src_root->nl_full_opt_info.opt_type == NL_FULL_ROWID_MTRL) {
            OG_RETURN_IFERR(
                alloc_mem_func(ogx, sizeof(sql_table_t), (void **)&dst_root->nl_full_opt_info.r_drive_table));
            *dst_root->nl_full_opt_info.r_drive_table = *src_root->nl_full_opt_info.r_drive_table;
        }
    }
    return OG_SUCCESS;
}

status_t sql_clone_join_root(sql_stmt_t *stmt, void *ogx, sql_join_node_t *src_join_root,
    sql_join_node_t **dst_root, sql_array_t *tables, ga_alloc_func_t alloc_mem_func)
{
    OG_RETURN_IFERR(alloc_mem_func(ogx, sizeof(sql_join_node_t), (void **)dst_root));
    OG_RETURN_IFERR(sql_array_init(&(*dst_root)->tables, OG_MAX_JOIN_TABLES, ogx, alloc_mem_func));
    (*dst_root)->type = src_join_root->type;
    (*dst_root)->oper = src_join_root->oper;
    (*dst_root)->cost = src_join_root->cost;
    (*dst_root)->outer_rels = src_join_root->outer_rels;
    (*dst_root)->is_cartesian_join = src_join_root->is_cartesian_join;
    (*dst_root)->parent = src_join_root->parent;
    (*dst_root)->path_keys = src_join_root->path_keys;

    if (tables == NULL) {
        OG_RETURN_IFERR(sql_clone_join_root_table(ogx, stmt, src_join_root, &tables, alloc_mem_func));
    }

    for (uint32 i = 0; i < src_join_root->tables.count; ++i) {
        sql_table_t *table = (sql_table_t *)sql_array_get(&src_join_root->tables, i);
        OG_RETURN_IFERR(sql_array_put(&(*dst_root)->tables, sql_array_get(tables, table->id)));
    }

    if (src_join_root->type == JOIN_TYPE_NONE) {
        return OG_SUCCESS;
    }

    if (src_join_root->join_cond != NULL) {
        OG_RETURN_IFERR(
            sql_clone_cond_tree(ogx, src_join_root->join_cond, &(*dst_root)->join_cond, alloc_mem_func));
    }
    if (src_join_root->filter != NULL) {
        OG_RETURN_IFERR(sql_clone_cond_tree(ogx, src_join_root->filter, &(*dst_root)->filter, alloc_mem_func));
    }

    OG_RETURN_IFERR(sql_clone_nl_full_opt_info(stmt, ogx, src_join_root, *dst_root, alloc_mem_func));
    OG_RETURN_IFERR(
        sql_clone_join_root(stmt, ogx, src_join_root->left, &(*dst_root)->left, tables, alloc_mem_func));
    return sql_clone_join_root(stmt, ogx, src_join_root->right, &(*dst_root)->right, tables, alloc_mem_func);
}

static status_t sql_extract_prior_cmp_node(sql_stmt_t *stmt, cond_node_t *cond_node, cond_tree_t **dst_tree)
{
    if (!sql_cond_node_has_prior(cond_node)) {
        return OG_SUCCESS;
    }

    /* NULL means erase the prior cond */
    if (dst_tree == NULL) {
        cond_node->type = COND_NODE_TRUE;
        return OG_SUCCESS;
    }

    if (*dst_tree == NULL) {
        OG_RETURN_IFERR(sql_create_cond_tree(stmt->context, dst_tree));
    }
    cond_node_t *copy_cond = NULL;
    OG_RETURN_IFERR(sql_clone_cond_node(stmt->context, cond_node, &copy_cond, sql_alloc_mem));
    OG_RETURN_IFERR(sql_add_cond_node(*dst_tree, copy_cond));
    return OG_SUCCESS;
}

status_t sql_extract_prior_cond_node(sql_stmt_t *stmt, cond_node_t *cond_node, cond_tree_t **dst_tree)
{
    switch (cond_node->type) {
        case COND_NODE_AND:
            OG_RETURN_IFERR(sql_extract_prior_cond_node(stmt, cond_node->left, dst_tree));
            OG_RETURN_IFERR(sql_extract_prior_cond_node(stmt, cond_node->right, dst_tree));
            try_eval_logic_and(cond_node);
            break;

        case COND_NODE_COMPARE:
            OG_RETURN_IFERR(sql_extract_prior_cmp_node(stmt, cond_node, dst_tree));
            break;

        case COND_NODE_OR:
        default:
            break;
    }
    return OG_SUCCESS;
}

static status_t sql_extract_prior_expr(visit_assist_t *va, expr_node_t **node)
{
    if ((*node)->type == EXPR_NODE_PRIOR) {
        expr_node_t *dst_node = NULL;
        OG_RETURN_IFERR(sql_clone_expr_node(va->stmt->context, (*node)->right, &dst_node, sql_alloc_mem));
        OG_RETURN_IFERR(cm_galist_insert((galist_t *)va->param0, dst_node));
    }
    return OG_SUCCESS;
}

static status_t sql_create_connect_mtrl_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    connect_plan_t *conn_plan)
{
    plan_node_t *plan = NULL;
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)&plan));

    plan->type = PLAN_NODE_CONNECT_MTRL;
    plan->plan_id = stmt->context->plan_count++;
    plan->cb_mtrl.start_with_cond = query->start_with_cond;
    plan->cb_mtrl.connect_by_cond = query->connect_by_cond;
    plan->cb_mtrl.rs_tables = &query->tables;
    plan->cb_mtrl.prior_exprs = query->cb_mtrl_info->prior_exprs;
    plan->cb_mtrl.key_exprs = query->cb_mtrl_info->key_exprs;
    plan->cb_mtrl.cache_children = query->cb_mtrl_info->cache_children;
    plan->cb_mtrl.cycle_exprs = conn_plan->prior_exprs;

    visit_assist_t visit_ass;
    sql_init_visit_assist(&visit_ass, stmt, NULL);
    visit_ass.excl_flags = VA_EXCL_PRIOR;
    visit_ass.param0 = conn_plan->prior_exprs;
    for (uint32 i = 0; i < query->cb_mtrl_info->prior_exprs->count; ++i) {
        expr_tree_t *prior_expr = (expr_tree_t *)cm_galist_get(query->cb_mtrl_info->prior_exprs, i);
        OG_RETURN_IFERR(visit_expr_tree(&visit_ass, prior_expr, sql_extract_prior_expr));
    }

    if (!query->cb_mtrl_info->combine_sw) {
        plan_assist_t pa_bak;
        sql_init_plan_assist(stmt, &pa_bak, query->s_query, SQL_QUERY_NODE, plan_ass->parent);
        pa_bak.no_nl_batch = OG_TRUE;
        OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, pa_bak.query, &pa_bak, &conn_plan->next_start_with));
        plan->cb_mtrl.start_with_cond = NULL;
    } else {
        conn_plan->next_start_with = plan;
    }
    conn_plan->next_connect_by = plan;
    conn_plan->s_query = query->s_query;
    plan_ass->no_nl_batch = OG_TRUE;
    return sql_create_query_plan_ex(stmt, query, plan_ass, &plan->cb_mtrl.next);
}

static status_t sql_create_connect_plan(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass,
    plan_node_t **connect_plan)
{
    plan_node_t *plan = NULL;
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)connect_plan));

    plan = *connect_plan;
    plan->type = PLAN_NODE_CONNECT;
    plan->plan_id = stmt->context->plan_count++;
    plan->connect.start_with_cond = query->start_with_cond;
    plan->connect.connect_by_cond = query->connect_by_cond;
    plan->connect.path_func_nodes = query->path_func_nodes;

    OG_RETURN_IFERR(sql_create_list(stmt, &plan->connect.prior_exprs));

    // extract prior exprs for cycle checking
    visit_assist_t visit_ass;
    sql_init_visit_assist(&visit_ass, stmt, NULL);
    visit_ass.excl_flags = VA_EXCL_PRIOR;
    visit_ass.param0 = (void *)plan->connect.prior_exprs;
    OG_RETURN_IFERR(visit_cond_node(&visit_ass, query->connect_by_cond->root, sql_extract_prior_expr));

    // create connect by mtrl plan
    if (query->cb_mtrl_info != NULL) {
        plan->type = PLAN_NODE_CONNECT_HASH;
        return sql_create_connect_mtrl_plan(stmt, query, plan_ass, &plan->connect);
    }

    // generate sub-query for start with
    if (query->s_query == NULL) {
        OG_RETURN_IFERR(sql_generate_start_query(stmt, query));
    }
    plan->connect.s_query = query->s_query;

    // start with condition contains query->cond
    plan_assist_t pa_bak;
    sql_init_plan_assist(stmt, &pa_bak, query->s_query, SQL_QUERY_NODE, NULL);

    plan_ass->no_nl_batch = OG_TRUE;
    pa_bak.no_nl_batch = OG_TRUE;

    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, pa_bak.query, &pa_bak, &plan->connect.next_start_with));

    cond_tree_t *prior_cond = NULL;
    OG_RETURN_IFERR(sql_extract_prior_cond_node(plan_ass->stmt, query->connect_by_cond->root, &prior_cond));
    query->cond_has_acstor_col = sql_cond_has_acstor_col(stmt, plan_ass->cond, query);
    plan_ass->resv_outer_join = OG_TRUE;
    OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, plan_ass, &plan->connect.next_connect_by));
    if (prior_cond != NULL && query->join_root != NULL && sql_has_hash_join_oper(query->join_root)) {
        OG_RETURN_IFERR(sql_add_cond_node(query->connect_by_cond, prior_cond->root));
    }
    return OG_SUCCESS;
}

status_t sql_create_query_plan_ex(sql_stmt_t *stmt, sql_query_t *query, plan_assist_t *plan_ass, plan_node_t **plan)
{
    OG_RETURN_IFERR(sql_stack_safe(stmt));
    if (query->extra_flags & EX_QUERY_LIMIT) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_LIMIT);
        return sql_create_query_limit_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_SORT) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_SORT);
        return sql_create_query_sort_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_DISTINCT) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_DISTINCT);
        return sql_create_distinct_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_WINSORT) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_WINSORT);
        return sql_create_winsort_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_HAVING) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_HAVING);
        return sql_create_having_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_CUBE) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_CUBE);
        return sql_create_cube_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_PIVOT) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_AGGR);
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_PIVOT);
        return sql_create_pivot_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_UNPIVOT) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_UNPIVOT);
        return sql_create_unpivot_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_AGGR) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_AGGR);
        if (query->remote_keys != NULL) {
            return sql_create_hash_mtrl_plan(stmt, query, plan_ass, plan);
        } else if (query->group_sets->count != 0) {
            return sql_create_group_plan(stmt, query, plan_ass, plan);
        } else {
            return sql_create_aggr_plan(stmt, query, plan_ass, plan);
        }
    }

    if (query->extra_flags & EX_QUERY_FOR_UPDATE) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_FOR_UPDATE);
        return sql_create_for_update_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_ROWNUM) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_ROWNUM);
        return sql_create_rownum_plan(stmt, query, plan_ass, plan);
    }

    if (query->extra_flags & EX_QUERY_FILTER) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_FILTER);
        return sql_create_filter_plan(stmt, query, plan_ass, plan);
    }
    if (query->extra_flags & EX_QUERY_SIBL_SORT) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_SIBL_SORT);
        return sql_create_query_sort_plan(stmt, query, plan_ass, plan);
    }
    if (query->extra_flags & EX_QUERY_CONNECT) {
        CM_CLEAN_FLAG(query->extra_flags, EX_QUERY_CONNECT);
        return sql_create_connect_plan(stmt, query, plan_ass, plan);
    }

    return sql_create_query_scan_plan(stmt, plan_ass, plan);
}

void sql_prepare_query_plan(sql_stmt_t *stmt, plan_assist_t *plan_ass, sql_query_t *query, sql_node_type_t type,
    plan_assist_t *parent)
{
    sql_init_plan_assist(stmt, plan_ass, query, type, parent);

    query->has_filter_opt = OG_FALSE;
    query->extra_flags = 0;
    query->extra_flags = get_query_plan_flag(query);
}

status_t sql_create_query_plan(sql_stmt_t *stmt, sql_query_t *query, sql_node_type_t type, plan_node_t **query_plan,
    plan_assist_t *parent)
{
    plan_node_t *plan = NULL;
    plan_assist_t plan_ass;

    SET_NODE_STACK_CURR_QUERY(stmt, query);
    if (sql_alloc_mem(stmt->context, sizeof(plan_node_t), (void **)query_plan) != OG_SUCCESS) {
        return OG_ERROR;
    }

    plan = *query_plan;
    plan->type = PLAN_NODE_QUERY;
    plan->plan_id = stmt->context->plan_count++;
    plan->query.ref = query;

    sql_prepare_query_plan(stmt, &plan_ass, query, type, parent);

    if (query->extra_flags != 0) {
        bool32 has_filter_plan = (bool32)(query->extra_flags & EX_QUERY_FILTER);
        OG_RETURN_IFERR(sql_create_query_plan_ex(stmt, query, &plan_ass, &plan->query.next));
        if (has_filter_plan && query->has_filter_opt) {
            plan_node_t *filter_plan = *plan_ass.filter_node_pptr;
            *plan_ass.filter_node_pptr = filter_plan->filter.next;
        }
    } else {
        OG_RETURN_IFERR(sql_create_query_scan_plan(stmt, &plan_ass, &plan->query.next));
    }

    OG_RETURN_IFERR(sql_create_subselect_plan(stmt, query, &plan_ass));
    if (query->s_query != NULL) {
        OG_RETURN_IFERR(sql_create_subselect_plan(stmt, query->s_query, &plan_ass));
    }
    SQL_RESTORE_NODE_STACK(stmt);
    return OG_SUCCESS;
}

#ifdef __cplusplus
}
#endif

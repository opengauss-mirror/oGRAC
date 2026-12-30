%{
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

#include "gramparse.h"
#include "bison_gram_common.h"
#include "bison_syntax_error.h"
#include "table_parser.h"
#include "expr_parser.h"
#include "ogsql_hint_parser.h"
#include "ogsql_select_parser.h"
#include "ogsql_insert_parser.h"
#include "ogsql_update_parser.h"
#include "ogsql_merge_parser.h"
#include "ogsql_replace_parser.h"
#include "cond_parser.h"
#include "ogsql_json_table.h"
#include "pl_meta_common.h"
#include "ddl_table_attr_parser.h"
#include "ddl_table_parser.h"
#include "ddl_database_parser.h"
#include "ddl_user_parser.h"
#include "cm_interval.h"
#include "ddl_space_parser.h"
#include "ddl_view_parser.h"
#include "ddl_sequence_parser.h"
#include "ddl_column_parser.h"
#include "ddl_constraint_parser.h"
#include "ddl_privilege_parser.h"
#include "knl_privilege.h"
#include "ogsql_privilege.h"
#include "pl_ddl_parser.h"
#include "cm_utils.h"
#include "cm_dec8.h"
#include "decl.h"

/* Report a new grammar diagnosis; existing errors must not suppress this path. */
#define parser_yyerror(msg)             \
do {                                    \
    scanner_yyerror(msg, yyscanner);    \
    YYABORT;                            \
} while (0)

/* Preserve a callee's diagnosis; its semantic error need not belong to the last lookahead token. */
#define parser_abort_or_yyerror(msg)    \
do {                                    \
    if (cm_get_error_code() != 0) {     \
        YYABORT;                        \
    }                                   \
    parser_yyerror(msg);                \
} while (0)

#define BISON_MEM_STRDUP(dest, src)                                             \
do {                                                                            \
    size_t len = strlen(src) + 1;                                               \
    if (SECUREC_UNLIKELY(og_yyget_extra(yyscanner)->core_yy_extra.stmt->pl_context == NULL)) {    \
        if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,   \
            len, (void **)&dest) != OG_SUCCESS) {                                   \
            parser_abort_or_yyerror("alloc mem failed ");                                    \
        }                                                                           \
    } else if (pl_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->pl_context,            \
        len, (void **)&dest) != OG_SUCCESS) {                                   \
        parser_abort_or_yyerror("alloc mem failed ");                                    \
    }                                                                           \
    errno_t ret = memcpy_s(dest, len, src, len - 1);                            \
    knl_securec_check(ret);                                                     \
    dest[len - 1] = '\0';                                                       \
} while (0)

/* Preserve the source spelling when UPPER_CASE_TABLE_NAMES is FALSE. */
#define BISON_SQL_NAME(dest, parsed, offset, keyword_form)                      \
do {                                                                            \
    (dest) = bison_sql_name(yyscanner, (parsed), (offset), (keyword_form));     \
    if ((dest) == NULL) {                                                       \
        parser_abort_or_yyerror("copy identifier failed");                      \
    }                                                                           \
} while (0)

#define parser_errposition(pos)  scanner_errposition(pos, yyscanner)

#define BISON_JSON_COLUMN_PATH_CHECK(attr, path, column_start)                               \
do {                                                                                       \
    const char *error = (attr).func_name == NULL ? "json expected" : (path).error;             \
    lex_location_t target = (attr).func_name == NULL ? (path).keyword_loc : (path).loc;       \
    if ((attr).func_name == NULL && (attr).wrapper != JSON_FUNC_ATT_INVALID) {               \
        error = "unsupported json table column type";                                      \
        target = (attr).start;                                                              \
    }                                                                                      \
    if (error != NULL) {                                                                    \
        lex_location_t begin = (column_start).offset < 0 ? (path).keyword_loc : (column_start); \
        BISON_ABORT_IFERR(bison_json_column_error(yyscanner, begin, (attr).json_end, target, error)); \
    }                                                                                      \
} while (0)

static digitext_t g_pos_bigint_ceil = { "9223372036854775807",  19 };

typedef enum en_interval_unit_order {
    IUO_YEAR = 0,
    IUO_MONTH,
    IUO_DAY,
    IUO_HOUR,
    IUO_MINUTE,
    IUO_SECOND,
    /* add new value before this */
    IUO_MAX
} interval_unit_order_t;

typedef struct st_pl_bison_trigger_events {
    uint16 events;
    galist_t *columns;
} pl_bison_trigger_events_t;

static void base_yyerror(YYLTYPE *yylloc, core_yyscan_t yyscanner,
                         const char *msg);
static status_t bison_init_rank_sort_items(sql_stmt_t *stmt, expr_node_t *node);
static bool32 insert_column_matches_target(const column_parse_info *column, const sql_table_t *table);
static status_t column_list_to_column_pairs(sql_stmt_t *stmt, galist_t *colname_list, sql_insert_t *insert_ctx);
static status_t make_type_word(core_yyscan_t yyscanner, type_word_t **type, char *str,
    galist_t *typemode, source_location_t loc);
static status_t make_type_modifiers(core_yyscan_t yyscanner, galist_t **list, int64 val, source_location_t loc);
static bool check_in_rows_match(galist_t *rows, uint32 cols, expr_tree_t **expr);
static void bison_set_select_type(sql_select_t *select_ctx, select_type_t type);
static status_t bison_assign_select_limit(limit_item_t *target, const limit_item_t *source);
typedef struct st_bison_pivot_clause {
    pivot_items_t *items;
    sql_array_t *pending_ssa;
} bison_pivot_clause_t;

static status_t bison_apply_pivot_list(sql_stmt_t *stmt, sql_table_t *table, sql_query_t *query,
    galist_t *pivot_list);
static status_t bison_set_column_aliases(sql_stmt_t *stmt, sql_table_t *table, galist_t *aliases,
    source_location_t loc);
static status_t bison_create_pivot_clause(sql_stmt_t *stmt, source_location_t loc, pivot_type_t type,
    sql_array_t *pending_ssa, bison_pivot_clause_t **clause);
static status_t bison_apply_table_snapshot(core_yyscan_t yyscanner, int next_token, sql_table_t *table,
    sql_snapshot_type_t type, expr_tree_t *expr, source_location_t clause_loc, source_location_t end_loc);
static void bison_report_invalid_table_alias(core_yyscan_t yyscanner, lex_location_t alias_loc,
    lex_location_t next_loc);
static status_t bison_create_delete_target_table(sql_stmt_t *stmt, char *name, galist_t *indirection,
    sql_table_t **table);
static status_t bison_create_delete_object(sql_stmt_t *stmt, sql_table_t *table, bool32 only,
    source_location_t only_loc, del_object_t **delete_obj);
static void fix_type_for_select_node(expr_tree_t *expr, select_type_t type);
static void fix_type_for_compare_expr_list(expr_tree_t *expr);
static status_t convert_expr_tree_to_galist(sql_stmt_t *stmt, expr_tree_t *expr, galist_t **list);
static status_t attach_pending_subselects_to_query(sql_query_t *query, sql_array_t *pending);
static status_t sql_parse_table_cast_type(sql_stmt_t *stmt, expr_tree_t **expr, const name_with_owner *type_name);
static status_t bison_set_pl_param_range(core_yyscan_t yyscanner, expr_tree_t *expr, int offset,
    int next_token);
static void bison_keep_set_target(sql_stmt_t *stmt, expr_tree_t *expr);
static status_t bison_json_column_error(core_yyscan_t yyscanner, lex_location_t start, int json_end,
    lex_location_t target, const char *message);
static expr_tree_t *bison_cond_node_to_bare_expr(cond_node_t *node);
static expr_tree_t *bison_make_pl_cursor_attr_or_mod_expr(core_yyscan_t yyscanner, expr_tree_t *left,
    expr_tree_t *right, source_location_t attr_loc, source_location_t mod_loc);
static expr_tree_t *bison_make_oper_expr(core_yyscan_t yyscanner, expr_tree_t *left, expr_tree_t *right,
    expr_node_type_t node_type, source_location_t loc);
static cmp_type_t bison_cmpop_to_cmp_type(const char *op);
static cond_node_t *bison_make_null_cond(core_yyscan_t yyscanner, expr_tree_t *left, cmp_type_t cmp_type);
static cond_node_t *bison_make_compare_cond(core_yyscan_t yyscanner, expr_tree_t *left, expr_tree_t *right,
    cmp_type_t cmp_type, source_location_t loc);
static status_t bison_make_logic_cond(core_yyscan_t yyscanner, cond_node_type_t type, cond_node_t *left,
    cond_node_t *right, cond_node_t **node);
static status_t bison_make_current_of_cond(core_yyscan_t yyscanner, lex_location_t start, name_with_owner *cursor,
    int next_token, cond_node_t **node);
static cond_node_t *bison_make_in_select_cond(core_yyscan_t yyscanner, expr_tree_t *left, sql_select_t *select_ctx,
    cmp_type_t cmp_type, source_location_t loc);
static cond_node_t *bison_make_in_list_cond(core_yyscan_t yyscanner, expr_tree_t *left, expr_tree_t *expr_list,
    cmp_type_t cmp_type);
static char *bison_copy_token_text(core_yyscan_t yyscanner, int offset);
static char *bison_sql_name(core_yyscan_t yyscanner, const char *parsed_name, int offset, bool32 keyword_form);
static char *bison_sql_upper_name(core_yyscan_t yyscanner, char *parsed_name, int offset);
static bool32 bison_word_at(const char *source, size_t len, uint32 pos, const char *word);
static status_t sql_bison_add_obj_priv(sql_stmt_t *stmt, galist_t *list, uint32 priv_id, source_location_t loc);
static void sql_bison_sys_privilege_text(core_yyscan_t yyscanner, int start_offset, text_t *priv_name);
static bool32 sql_bison_lookup_role(sql_stmt_t *stmt, text_t *priv_name, char *role_buf, uint32 role_buf_len,
    uint32 *rid);
static status_t sql_bison_make_all_priv_list(sql_stmt_t *stmt, const char *name, source_location_t loc,
    galist_t **list);
static status_t sql_bison_copy_cstr_if_present(sql_stmt_t *stmt, char *src, text_t *dst);
static status_t sql_bison_copy_text_if_present(sql_stmt_t *stmt, text_t *src, text_t *dst);
static status_t strGetInt64ByLen(const char *str, size_t len, int64 *value);
static status_t strGetInt64(const char *str, int64 *value);
static status_t strGetSeqvalInt64(const char *str, bool32 is_neg, int64 *value);
static char* ds_unit_to_str(interval_unit_order_t order);
static interval_unit_t get_interval_unit(interval_unit_order_t order);
static interval_unit_t generate_interval_unit(interval_unit_order_t from, interval_unit_order_t to);
static status_t process_alter_index_action(sql_stmt_t *stmt, alter_index_action_t *alter_idx_act, knl_alindex_def_t *def);
static bool32 pl_bison_is_body_terminator_slash(const char *scanbuf, size_t scanbuflen, int offset);
static text_t *pl_prepend_body_start(core_yyscan_t yyscanner, text_t *body, int start_offset, source_location_t loc);
static text_t *pl_prepend_body_start_keep_semicolon(core_yyscan_t yyscanner, text_t *body, int start_offset,
    source_location_t loc);
static text_t *pl_wrap_statement_body(core_yyscan_t yyscanner, text_t *stmt_src);
static void pl_trim_statement_terminator(text_t *text);
static status_t pl_compile_anonymous_body(core_yyscan_t yyscanner, text_t *body);
static status_t pl_compile_stored_body_source(core_yyscan_t yyscanner, text_t *body, int start_offset,
    source_location_t loc, bool32 has_program_body);
static status_t pl_compile_stored_trigger_body_source(core_yyscan_t yyscanner,
    pl_bison_trigger_def_t *trigger_def);
static void pl_bison_begin_object_name(core_yyscan_t yyscanner, base_yy_pl_name_suffix_t suffix);
static bool32 pl_bison_is_identifier_char(char ch);
static status_t pl_bison_raw_quoted_name_end(const char *source, size_t source_len, size_t quote_offset,
    char quote, size_t *end_offset);
static bool32 pl_bison_is_scanner_whitespace(char ch);
static size_t pl_bison_skip_scanner_whitespace(const char *source, size_t source_len, size_t pos);
static void pl_bison_raw_unicode_name_end(const char *source, size_t source_len, size_t *end_offset);
static status_t pl_bison_raw_name_end(const base_yy_raw_parse_state_t *state, int name_offset, int *end_offset);
static status_t pl_bison_object_name_end(core_yyscan_t yyscanner, int name_offset, int *end_offset);
static status_t pl_bison_validate_object_name(core_yyscan_t yyscanner, int name_offset, source_location_t loc);
static bool32 pl_bison_object_name_is_quoted(const base_yy_raw_parse_state_t *state, int offset);
static status_t pl_bison_make_object_name_part(core_yyscan_t yyscanner, char *parsed_name, int offset,
    text_t *name, bool32 *sensitive, int *end_offset);
static status_t pl_bison_make_object_name(core_yyscan_t yyscanner, char *owner, char *name, int owner_offset,
    int name_offset, source_location_t loc, name_with_owner **object_name);
static status_t pl_bison_make_raw_object_name(core_yyscan_t yyscanner, char *owner, char *name, int owner_offset,
    int name_offset, name_with_owner **object_name);
static status_t pl_bison_preserve_type_name(core_yyscan_t yyscanner, type_word_t *type, int name_offset);
static status_t pl_bison_source_from_offset(core_yyscan_t yyscanner, int source_offset, text_t *source);
static status_t pl_bison_finish_create_source(core_yyscan_t yyscanner, int source_offset, text_t *source);
static status_t pl_bison_prepare_create_source(core_yyscan_t yyscanner, bool32 replace, bool32 if_not_exists,
    name_with_owner *object_name, uint32 type, bool32 force, int source_offset);
static status_t bison_parse_native_alter_table(core_yyscan_t yyscanner);
static status_t bison_parse_native_alter_database(core_yyscan_t yyscanner);
static status_t bison_prepare_withas_factor(core_yyscan_t yyscanner, char *name, sql_withas_factor_t **factor);
static status_t pl_bison_append_trigger_column(core_yyscan_t yyscanner, galist_t **columns, char *name,
    int name_offset, source_location_t loc);
static pl_bison_trigger_events_t *pl_bison_make_trigger_events(core_yyscan_t yyscanner, uint16 event,
    galist_t *columns);
static pl_bison_trigger_events_t *pl_bison_merge_trigger_events(core_yyscan_t yyscanner,
    pl_bison_trigger_events_t *left, pl_bison_trigger_events_t *right);
static pl_bison_trigger_def_t *pl_bison_make_trigger_def(core_yyscan_t yyscanner, trigger_type_t type,
    pl_bison_trigger_events_t *events, name_with_owner *table_name, bool32 for_each_row, text_t *body,
    source_location_t trigger_loc, source_location_t table_loc, source_location_t action_loc);
static pl_bison_program_body_t *pl_bison_make_program_body(core_yyscan_t yyscanner, text_t *body,
    pl_bison_language_def_t *language);
static pl_bison_language_def_t *pl_bison_make_language_def(core_yyscan_t yyscanner, char *func_name,
    name_with_owner *library);
static pl_bison_language_def_t *pl_bison_make_invalid_language_def(core_yyscan_t yyscanner,
    source_location_t error_loc);
static sql_array_t *bison_push_pending_ssa(core_yyscan_t yyscanner);
static void bison_pop_pending_ssa(core_yyscan_t yyscanner);
static sql_array_t *bison_current_pending_ssa(core_yyscan_t yyscanner);
static void bison_finish_select_tail(core_yyscan_t yyscanner, sql_select_t *select_ctx);

/* Please note that the following line will be replaced with the contents of given file name even if with starting with a comment */
/*$$include "gram-dialect-prologue.y.h"*/
%}

%code requires {
#include "dcl_alter_parser.h"

typedef struct st_pl_bison_program_body pl_bison_program_body_t;
typedef struct st_pl_bison_language_def pl_bison_language_def_t;
}

%define api.pure
%define parse.error custom
%define parse.lac full
%expect 0
%name-prefix "base_yy"
%locations

%parse-param {core_yyscan_t yyscanner}
%lex-param   {core_yyscan_t yyscanner}

%union
{
    core_YYSTYPE        core_yystype;
    /* these fields must match core_YYSTYPE: */
    int                 ival;
    char                *str;
    bool                boolean;
    int64               ival64;
    uint64              uval64;
    const char          *keyword;
    void                *res;
    galist_t            *list;
    struct {
        galist_t *pairs;
        galist_t *row;
    } values_row;
    expr_tree_t         *expr;
    sql_table_t         *table;
    case_pair_t         *case_pair;
    column_parse_info   *column;
    sort_item_t         *sortby;
    winsort_args_t      *winsort_args;
    windowing_args_t    *windowing_args;
    query_column_t      *query_column;
    windowing_border_t  *windowing_border;
    insert_all_t        *insert_all;
    sql_update_t        *update_ctx;
    column_value_pair_t *pair;
    del_object_t        *del_obj;
    cond_node_t         *cond_node;
    cmp_type_t          cmp_type;
    cond_tree_t         *cond_tree;
    type_word_t         *type_word;
    timezone_type_t     timezone_type;
    trim_list_t         *trim_list;
    extract_list_t      *extract_list;
    sql_join_node_t     *join_node;
    sql_join_type_t     join_type;
    rs_column_t         *rs_column;
    json_func_att_id_t  json_func_att_id;
    json_func_attr_t    json_func_attr;
    struct {
        char *func_name;
        json_func_att_id_t wrapper;
        lex_location_t start;
        int json_end;
    } json_table_column_attr;
    struct {
        char *text;
        const char *error;
        lex_location_t keyword_loc;
        lex_location_t loc;
    } json_table_column_path;
    interval_info_t     interval_info;
    json_array_returning_attr returning_attr;
    limit_item_t        *limit_item;
    sql_withas_factor_t *withas_factor;
    expr_with_alias     *expr_alias;
    struct st_bison_pivot_clause *pivot_item;
    expr_with_as_expr   *expr_alias_as;
    swcb_clause         *swcb;
    for_update_clause   *for_update;
    rowmark_type_t      rowmark_type;
    merge_when_clause   *merge_when;
    name_with_owner     *name_owner;
    createdb_opt        *db_opt;
    createdb_user_token *db_user_token;
    createts_opt        *ts_opt;
    knl_device_def_t    *dev_def;
    createdb_instance_node *inode;
    user_option_t       *user_opt;
    alter_index_action_t   *alter_idx_act;
    rebuild_index_def_t *rebuild_def;
    knl_index_col_def_t *index_col;
    createidx_opt       *idx_opt;
    index_partition_parse_info *part_parse_info;
    index_partition_opt *idx_part;
    knl_storage_def_t   *storage_def;
    storage_opt_t       *storage_opt;
    knl_part_def_t      *part_def;
    createseq_opt       *seq_opt;
    ctrlfile_opt        *ctrlfile_opt;
    backup_opt          *backup_opt;
    profile_limit_item_t *profile_limit_item;
    profile_limit_value_t *profile_limit_value;
    table_attr_t        *table_attr;
    column_attr_t       *column_attr;
    constraint_state    *cons_state;
    parse_constraint_t  *parse_cons;
    parse_column_t      *parse_col;
    parse_table_element_t *table_element;
    text_t              *text;
    bison_sys_param_value_t *sys_param_value;
    pl_bison_program_body_t *program_body;
    pl_bison_language_def_t *language_def;
    source_location_t   source_loc;
    sql_array_t         *array;
    alterts_opt         *alts_opt;
}

%type <res>    stmtblock stmtmulti stored_pl_source ExplainStmt explain_target_stmt explain_dml_stmt InsertStmt insert_body
               SelectStmt simple_select DeleteStmt select_with_parens select_no_parens
               UpdateStmt subquery_select subquery_no_parens select_clause select_clause_tail_head MergeStmt DropStmt merge_insert merge_when_insert_clause ReplaceStmt TruncateStmt
               FlashStmt CommentStmt AnalyzeStmt CreatedbStmt CreateUserStmt CreateRoleStmt CreateTenantStmt AlterUserStmt AlterTenantStmt AlterIndexStmt CreateTablespaceStmt
               CreateIndexStmt CreateIndexClusterStmt CreateSequenceStmt CreateViewStmt CreateSynonymStmt CreateProfileStmt CreateDirectoryStmt
               CreateLibraryStmt CreateCtrlfileStmt CreateTableStmt opt_as_select CreateProcedureStmt CreateFunctionStmt
               CreatePackageStmt CreateTypeStmt CreateTriggerStmt compileFunctionSource compileProcedureSource compileStoredBodySource
               GrantStmt RevokeStmt PurgeStmt AlterTableStmt AlterDatabaseStmt AlterSequenceStmt AlterTablespaceStmt
               AlterProfileStmt AlterTriggerStmt AlterFunctionStmt ddl_passthrough_tail index_cluster_item TransactionStmt
               RecoverStmt OgracStmt ShutdownStmt BuildStmt RepairStmt CheckPointStmt ValidateStmt SyncPointStmt PlAnonymousStmt
               LockTableStmt AlterSystemStmt AlterSessionStmt AlterSessionStmtValid XID LTID InternalReparseStmt pl_trigger_body pl_trigger_header
               trigger_event trigger_event_list
%type <values_row> ctext_expr_list
%type <list>   values_row_start indirection opt_indirection values_clause insert_column_list when_expr_clause_list
               when_cond_clause_list func_name within_group_clause sort_clause opt_sort_clause sortby_list opt_partition_clause
               expr_list target_list opt_target_list opt_type_modifiers opt_float opt_array_bounds createseq_opts opt_createseq_opts alterseq_opts opt_alterseq_opts
               profile_limit_list ctrlfile_opts opt_ctrlfile_opts ctrlfile_file_list ctrlfile_files OptTableElementList column_attrs
               opt_column_attrs table_attrs opt_table_attrs column_name_list opt_backup_opts backup_opts
               all_insert_into_list set_clause_list set_clause multiple_set_clause return_clause delete_target_list
               expr_list_with_select_rows json_column_list siblings_clause with_clause cte_list pivot_in_list pivot_clause_list
               select_pivot_clause unpivot_in_list expr_or_implicit_row_list cube_clause rollup_clause
               group_sets_item group_sets_list grouping_sets_clause group_by_cartesian_item group_by_list group_clause any_name_list
               locked_rels_list columnref_list opt_siblings_clause replace_set_clause_list index_cluster_list attrs
               opt_trigger_update_columns trigger_column_list
%type <expr>   ctext_expr a_expr c_expr AexprConst indirection_el columnref case_default case_expr func_application func_expr
               func_arg_expr func_arg_value func_arg_list expr_elem_list func_expr_common_subexpr substr_list multi_expr_list
               expr_or_implicit_row json_array_args json_array_arg_item json_object_args json_object_arg_item
               pl_call_expr
%type <table>  insert_target dml_target qualified_name delete_target_name delete_target_base relation_expr
               table_func json_table
%type <table>  snapshot_relation snapshot_table table_source pivot_table
%type <str> opt_snapshot_alias
%type <keyword> snapshot_alias_keyword
%type <boolean> snapshot_partition_for
%type <case_pair> when_expr_clause when_cond_clause
%type <list>   merge_column_list
%type <column> insert_column_item insert_target_column
%type <str>    using_name insert_using_alias
%type <cmp_type> quantified_compare_op
%type <table_attr> table_attr
%type <column_attr> column_attr_cons column_attr
%type <parse_col> columnDef
%type <parse_cons> TableConstraint ConstraintElem
%type <table_element> TableElement
%type <boolean> opt_ignore opt_varying opt_charbyte sub_type format_json json_on_error_or_null jsonb_table opt_found_rows opt_authid opt_delete_only opt_long_raw
                opt_distinct unpivot_include_or_exclude_nulls opt_nocycle opt_all opt_all_distinct opt_if_exists opt_drop_behavior
                opt_cascade opt_purge opt_temporary opt_public opt_force partition_or_subpartition
                opt_reuse opt_all_in_memory opt_encrypted ignore_nulls opt_orajoin on_or_off opt_undo opt_or_replace opt_signed
                opt_revoke_cascade opt_with_read_only alter_trigger_enable opt_package_body opt_type_body opt_type_force
%type <winsort_args> over_clause window_specification
%type <windowing_args> opt_frame_clause frame_extent
%type <boolean> frame_is_range
%type <query_column> target_el
%type <windowing_border> frame_bound
%type <array> select_scope
%type <insert_all> all_insert_into
%type <update_ctx> upsert_clause merge_when_update_clause merge_update
%type <pair> single_set_clause set_target_list
%type <del_obj> delete_target
%type <cond_node> cond_node positioned_cond
%type <cond_tree> where_clause where_or_current_clause cond_tree_expr having_clause opt_merge_where_condition
%type <type_word> GenericType Typename SimpleTypename Numeric NoSignedInteger Character CharacterWithLength CharacterWithoutLength DialectAType
                  ConstDatetime ConstInterval JsonType IntegerType SignedTypeAlias func_type
%type <type_word> opt_column_type
%type <timezone_type> opt_timezone
%type <trim_list> trim_list trim_args
%type <extract_list> extract_list
%type <expr> expr_with_select expr_list_with_select expr_list_with_select_row implicit_row parenthesized_bare_expr
             parenthesized_oper_expr opt_escape expr_list_with_paren hierarchical_unary_expr
             func_expr_windowless column_default_expr opt_column_on_update
%type <join_node> using_clause from_list comma_join_list table_ref joined_table from_clause
%type <join_type> join_type
%type <rs_column> json_column
%type <json_func_att_id> format_json_attr json_on_null json_array_wrapper json_on_error json_on_empty json_on_empty_null_or_error
%type <json_func_attr> json_attr_all
%type <json_table_column_attr> json_table_column_error
%type <json_table_column_path> json_table_column_path
%type <res> json_table_non_string_path
%type <returning_attr> json_returning
%type <withas_factor> common_table_expr cte_head
%type <expr_alias> pivot_in_item_list pivot_in_item pivot_in_list_element
%type <pivot_item> pivot_clause
%type <expr_alias_as> unpivot_in_list_element
%type <swcb> start_with_clause
%type <for_update> for_locking_clause for_locking_head
%type <rowmark_type> opt_nowait_or_skip
%type <merge_when> merge_when_list
%type <name_owner> any_name directory_priv_name on_list pl_object_name pl_trigger_table_name
%type <db_user_token> createdb_user_name
%type <db_opt> createdb_user_opt createdb_controlfile_opt createdb_charset_opt instance_node_opt createdb_instance_opt
               createdb_nologging_opt createdb_system_opt createdb_sysaux_opt createdb_default_opt createdb_maxinstance_opt
               createdb_opt createdb_archivelog_opt createdb_compatibility_opt
%type <backup_opt> backup_opt
%type <ctrlfile_opt> ctrlfile_opt
%type <list> files logfiles instance_node_opts instance_nodes createdb_opts opt_createdb_opts datafiles opt_user_options user_option_list alter_user_options
             tablespace_name_list createts_opts opt_createts_opts index_column_list createidx_opts opt_partition_index_def
             partition_index_list opt_part_options part_options subpartition_index_list opt_subpartition_index_def opt_createidx_opts
             opt_view_column_list view_column_list table_column_list opt_ref_columns
             opt_constraint_states constraint_states
             opt_lob_store_params lob_store_params range_partition_list range_partition_boundary_list range_subpartition_list
             list_subpartition_list hash_subpartition_list list_partition_list listValueList hash_partition_list
             opt_partition_store_in_clause tablespaceList opt_interval_tablespaceList func_args_with_defaults_list
             func_args_with_defaults proc_args grantee_list sys_priv_list obj_priv_list revokee_list
%type <ival64> num_size opt_blocksize next_size max_size extents_clause BigintOnly SignedIconst opt_punch_size opt_segments
%type <ival64> wait_integer wait_seconds
%type <ival64> auto_increment_start
%type <uval64> Uint64Only
%type <dev_def> logfile datafile ctrlfile_file
%type <inode> instance_node
%type <interval_info> interval_type
%type <str> pl_parameter_name
%type <str> profile_name tablespace_name user_name role_or_tenant_name opt_default_tablespace opt_alter_user_replace common_json_func_name
            json_set_func_name opt_subpart_tablespace_option opt_seg_name tablespace field_terminate opt_delimited
%type <user_opt> user_option alter_user_option
%type <ts_opt> createts_opt
%type <alts_opt> alterts_opt
%type <boolean> opt_unique opt_if_not_exists csf_or_asf opt_with_grant opt_with_admin opt_alter_ts_db
%type <ival> profile_parameter pl_extra_object_name_parts
%type <profile_limit_item> profile_limit_item
%type <profile_limit_value> profile_limit_value
%type <index_col> index_column table_column
%type <idx_opt> createidx_opt
%type <part_parse_info> partition_index_item
%type <idx_part> part_option
%type <storage_def> storage_opts
%type <storage_opt> storage_opt
%type <part_def> subpartition_index_item
%type <seq_opt> createseq_opt alterseq_opt
%type <cons_state> constraint_state
%type <res> lob_store_param table_partitioning_clause range_partitioning_clause list_partitioning_clause hash_partitioning_clause
            range_partition_item opt_subpartition_clause range_subpartition_item list_subpartition_item hash_subpartition_item
            list_partition_item hash_partition_item opt_interval_partition_clause subpartitioning_clause opt_subpartitions_num
            subpartitions_num partitions_num external_table func_arg_with_default func_arg
%type <keyword> unreserved_keyword
%type <keyword> col_name_keyword reserved_keyword case_bad_expr_start case_bad_cond_keyword
%type <str> ColId pl_object_name_part type_function_name alias_without_as target_alias_keyword param_name hint_string character character_national charset_collate_name opt_purge_partition
            opt_separator substr_func extract_arg alias_clause ColLabel UserId database_name plain_database_name user_password
            altsession_set_key alter_system_param_name alter_session_extra_token
            case_invalid_word

%type <sys_param_value> alter_system_param_value alter_system_arch_param_value alter_value

%type <ival> opt_asc_desc opt_nulls_order opt_ckpt_type opt_charset opt_collate opt_wait_time opt_truncate_options truncate_option truncate_options
             year_month_unit day_hour_minute_unit opt_year_month_unit row_or_page opt_compress_for opt_drop_tbsp no_arg_func_name_id delete_or_perserve
             opt_foreign_action partition_type grant_objtype sys_priv_spec obj_priv_spec user_priv_spec
             directory_priv_spec arg_class opt_compress_level compress_algo lock_mode opt_set_scope opt_arch_set_type create_table_prefix
             trigger_timing opt_trigger_for_each_row
%type <sortby>  sortby
%type <limit_item> opt_limit opt_select_limit limit_clause offset_clause select_limit
%type <expr> limit_expr table_cast_type
%type <alter_idx_act> alter_index_action
%type <rebuild_def> alter_index_rebuild_options
%type <text> subprogram_body pl_as_is_body pl_type_body pl_trigger_block opt_dump_to_file
%type <text> pl_program_source
%type <program_body> pl_program_body pl_program_body_complete
%type <language_def> pl_language_c_tail pl_language_c_invalid_tail
%type <source_loc> pl_program_body_end

%token <str>    IDENT FCONST SCONST XCONST Op CmpOp COMMENTSTRING SET_USER_IDENT SET_IDENT UNDERSCORE_CHARSET FCONST_F FCONST_D
                OPER_CAT OPER_LSHIFT OPER_RSHIFT
%token <ival>   ICONST PARAM
%type <ival>    subscript_iconst
%token <ival64> I64CONST

%token            LEX_ERROR_TOKEN
%token            BISON_PL_SOURCE
%token            BISON_PL_NAME_END
%token            TYPECAST ORA_JOINOP DOT_DOT COLON_EQUALS PARA_EQUALS SET_IDENT_SESSION SET_IDENT_GLOBAL NULLS_FIRST NULLS_LAST
%token <sys_param_value> ALTER_SYSTEM_VALUE
%token <str>      SIZE_B SIZE_KB SIZE_MB SIZE_GB SIZE_TB SIZE_PB SIZE_EB
%token            DIALECT_A_FORMAT_SQL
%token            DIALECT_B_FORMAT_SQL
%token            DIALECT_C_FORMAT_SQL

%token <keyword> ABORT_P ABSENT ABSOLUTE_P ACCESS ACCOUNT ACTION ADD_P ADMIN ADMINISTER AFTER
    AGGREGATE ALGORITHM ALL ALSO ALTER ALWAYS ANALYSE ANALYZE AND ANY APP APPEND APPENDONLY APPLY ARCHIVE_P ARCHIVE_SET ARCHIVELOG ARRAY AS ASC ASF ASN ASOF_P
        ASSERTION ASSIGNMENT ASYMMETRIC AT ATTRIBUTE AUDIT AUTHID AUTHORIZATION AUTOEXTEND AUTOMAPPED AUTOOFFLINE AUTOPURGE AUTO_INCREMENT AUTOALLOCATE

    BACKUP_P BACKUPSET BACKWARD BADBLOCK BARRIER BEFORE BEGIN_NON_ANOYBLOCK BEGIN_P BETWEEN BIGINT BINARY BINARY_BIGINT BINARY_DOUBLE BINARY_DOUBLE_INFINITY BINARY_DOUBLE_NAN BINARY_FLOAT BINARY_FLOAT_INFINITY BINARY_FLOAT_NAN BINARY_INTEGER BIT BLANKS
    BLOB_P BLOCKCHAIN BLOCKRECOVER OGRAC RECOVER BOLCKSIZE BODY_P BOGUS BOOLEAN_P BOTH BPCHAR BUCKETCNT BUCKETS BUFFER_P BUILD BY BYTE_P BYTEAWITHOUTORDER BYTEAWITHOUTORDERWITHEQUAL

    CACHE CALL CALLED CANCEL CANCELABLE CASCADE CASCADED CASE CAST CATALOG_P CATALOG_NAME CHAIN CHANGE CHAR_P
    CHARACTER CHARACTERISTICS CHARACTERSET CHARSET CHECK CHECKPOINT CLASS CLASS_ORIGIN CLEAN CLIENT CLIENT_MASTER_KEY CLIENT_MASTER_KEYS CLOB CLOSE
    CLUSTER_P CLUSTERED COALESCE COLLATE COLLATION COLUMN COLUMN_ENCRYPTION_KEY COLUMN_ENCRYPTION_KEYS COLUMN_NAME COLUMNS COMMENT COMMENTS COMMIT
    COMMITTED COMPACT COMPATIBLE_ILLEGAL_CHARS COMPILE COMPLETE COMPLETION COMPRESS COMPRESSED COMPUTE CONCURRENTLY CONDITION CONDITIONAL CONFIGURATION CONFIG CONNECTION CONSISTENT CONSTANT CONSTRAINT CONSTRAINT_CATALOG CONSTRAINT_NAME CONSTRAINT_SCHEMA CONSTRAINTS
    CONTENT_P CONTENTS CONTINUE_P CONTROLFILE CONTVIEW CONVERSION_P CONVERT_P CONNECT CONNECT_BY_ROOT COORDINATOR COORDINATORS COPY COPYCTRL COST CREATE CRMODE
    CROSS CSF CSN CSV CTRLFILE CUBE CUMULATIVE CURRENT_P
    COUNT CURRENT_CATALOG CURRENT_DATE CURRENT_ROLE CURRENT_SCHEMA
    CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER CURSOR CURSOR_NAME CYCLE
    SHRINK USE_P

    DATA_P DB_P DATABASE DATAFILE DATAFILES DATANODE DATANODES DATATYPE_CL DATE_P DATE_FORMAT_P DAY_P DAY_HOUR_P DAY_MINUTE_P DAY_SECOND_P DBA_RECYCLEBIN DBCOMPATIBILITY_P DEALLOCATE DEC DECIMAL_P DECLARE DECODE DEFAULT DEFAULTS
    DEFERRABLE DEFERRED DEFINER DELETE_P DELIMITED DELIMITER DELIMITERS DELTA DELTAMERGE DENSE_RANK DESC DETERMINISTIC
/* PGXC_BEGIN */
    DEBUG DIAGNOSTICS DICTIONARY DIRECT DIRECT_LOAD DIRECTORY DISABLE_P DISCARD DISTINCT DISTRIBUTE DISTRIBUTION DO DOCUMENT_P DOMAIN_P DOUBLE_P
/* PGXC_END */
    DROP DUPLICATE DISCONNECT DUMP DUMPFILE

    EACH ELASTIC ELSE EMPTY ENABLE_P ENCLOSED ENCODING ENCRYPTED ENCRYPTED_VALUE ENCRYPTION ENCRYPTION_TYPE END_P ENDS ENTRY ENFORCED ENUM_P ERROR_P ERRORS ESCAPE EOL ESCAPING ESTIMATE EXEMPT EVENT EVENTS EVERY EXCEPT EXCHANGE
    EXCLUDE EXCLUDED EXCLUDING EXCLUSIVE EXEC EXECUTE EXISTS EXPIRE EXPIRED_P EXPLAIN
    EXTENSION EXTENT EXTENTS EXTERNAL EXTRACT ESCAPED

    FALSE_P FAILED_LOGIN_ATTEMPTS_P FAMILY FAST FENCED FETCH FIELDS FILEHEADER_P FILEID FILENAME FILERECOVER FILL_MISSING_FIELDS FINISH FILLER FILTER FIRST_P FIXED_P FLASHBACK FLUSH FLUSHPAGE FLOAT_P FOLLOWING FOLLOWS_P FOR FORCE FOREIGN FORMAT FORMATTER FORWARD
    FEATURES // DB4AI
    FREEZE FROM FULL FUNCTION FUNCTIONS

    GENERATED GET GLOBAL GRANT GRANTED GREATEST GROUP_P GROUP_CONCAT GROUPING_P GROUPPARENT

    HANDLER HASH HAVING HBA HDFSDIRECTORY HEADER_P HOLD HOUR_P HOUR_MINUTE_P HOUR_SECOND_P

    IDENTIFIED IDENTITY_P IF_P IGNORE IGNORE_EXTRA_DATA ILIKE IMMEDIATE IMMUTABLE IMPLICIT_P IN_P INCLUDE IMCSTORED
    INCLUDING INCREMENT INCREMENTAL INDEX_P INDEXES INDEXCLUSTER INFILE INFINITE_P INHERIT INHERITS INIT INITIAL_P INITIALLY INITRANS INLINE_P

    INNER_P INOUT_P INPUT_P INSENSITIVE INSERT INSTANCE INSTEAD INT_P INTEGER INTERNAL
    INTERACTIVE INTERSECT_P INTERVAL INTO INVISIBLE INVOKER IP IS ISNULL ISOLATION

    JOIN JSON JSON_ARRAY JSON_EXISTS JSON_MERGEPATCH JSON_OBJECT JSON_QUERY JSON_SET JSON_VALUE JSON_TABLE_P JSONB JSONB_EXISTS JSONB_MERGEPATCH JSONB_QUERY JSONB_SET JSONB_VALUE JSONB_TABLE_P

    KEEP KEY KILL KEY_PATH KEY_STORE

    LABEL LANGUAGE LARGE_P LAST_P LATERAL_P LC_COLLATE_P LC_CTYPE_P LEADING LEAKPROOF LIBRARY LINES LINK
    LEAST LESS LEFT LEVEL LFN LIKE LIMIT LIST LISTEN LNNVL LOAD LOADER_P LOB LSNR_ADDR LOCAL LOCALTIME LOCALTIMESTAMP
    LOCATION LOCK_P LOCKED LOG_P LOGFILE LOGGING LOGIN_ANY LOGIN_FAILURE LOGIN_SUCCESS LOGOUT LONG_P LOOP LZ4
    MAPPING MANAGE MASKING MASTER MATCH MATERIALIZED MATCHED MAXEXTENTS MAXINSTANCES MAXSIZE MAXTRANS MAXVALUE MERGE MESSAGE_TEXT METHOD MINUS_P MINUTE_P MINUTE_SECOND_P MINVALUE MINEXTENTS MODE
    MODEL MODIFY_P MONTH_P MOVE MOVEMENT MYSQL_ERRNO
    // DB4AI
    NAME_P NAMES NAN_P NATIONAL NATURAL NCHAR NEWLINE NEXT NO NOARCHIVELOG NOCACHE NOCOMPRESS NOCYCLE NODE NOLOGGING NOMAXVALUE NOMINVALUE NONE NOORDER NORELY
    NOT NOTHING NOTIFY NOTNULL NOVALIDATE NOWAIT NTH_VALUE_P NULL_P NULLCOLS NULLIF NULLS_P NUMBER_P NUMERIC NUMSTR NVARCHAR NVARCHAR2 NVL

    OBJECT_P OF_P OFF OFFLINE OFFSET OIDS ON ONLINE ONLY OPERATIONS OPERATOR OPTIMIZATION OPTINFO_LOG OPTION OPTIONALLY OPTIONS OR
    ORDER OUT_P OUTER_P OVER OVERLAPS OVERLAY OWNED OWNER ORDINALITY ORGANIZATION OUTFILE

    PACKAGE PACKAGES PAGE PARALLEL PARALLELISM PARALLEL_ENABLE PARAMETERS PARSER PARTIAL PARTITION PARTITIONS PASSING PASSWORD
    PASSWORD_GRACE_TIME_P PASSWORD_LIFE_TIME_P PASSWORD_LOCK_TIME_P PASSWORD_MIN_LEN_P PASSWORD_REUSE_MAX_P PASSWORD_REUSE_TIME_P PATH PCTFREE PBL PER_P PERCENT PERFORMANCE PERM PERMANENT PLACING PLAN PLANS POLICY POSITION
    PIPELINED PIVOT
/* PGXC_BEGIN */
    POOL PRECEDING PRECISION
/* PGXC_END */
    PREDICT  // DB4AI
/* PGXC_BEGIN */
    PREFERRED PREFIX PRESERVE PREPARE PREPARED PRIMARY
/* PGXC_END */
    PRECEDES_P PRIVATE PRIOR PRIORER PRIVILEGES PRIVILEGE PROCEDURAL PROCEDURE PROCESS PROFILE PUBLIC PUBLICATION PUBLISH PURGE PUNCH

    QUERY QUOTE

    RANDOMIZED RANGE RATIO RAW READ REAL REASSIGN REBUILD RECHECK RECORDS RECURSIVE REDACTION RECYCLE RECYCLEBIN REDISANYVALUE REF REFERENCES REFRESH RELOAD REGEXP REGEXP_LIKE REINDEX REJECT_P
    RELATIVE_P RELEASE RELOPTIONS RELY REMOTE_P REMOVE RENAME REPAIR REPAIR_COPYCTRL REPAIR_PAGE REPEAT REPEATABLE REPLACE REPLICA REPLICATION_P REPORT
    RESET REWRITE RESIZE RESOURCE RESPECT_P RESTART RESTRICT RESTORE RETURN RETURNED_SQLSTATE RETURNING RETURNS REUSE REVERSE REVOKE RIGHT ROLE ROLES ROLLBACK ROLLUP ROTATE
    ROTATION ROW ROW_COUNT ROWID ROWNUM ROWS ROWSCN SHAREDPOOL ROWTYPE_P RULE

    SAMPLE SWITCH SAVEPOINT SCHEDULE SCHEMA SCHEMA_NAME SCN SCROLL SEARCH SECOND_P SECTION SECURITY SEGMENTS SELECT SEPARATOR_P SEQUENCE SEQUENCES SHARE_MEMORY
    SERIALIZABLE SERVER_P SESSION SESSION_USER SESSIONS_PER_USER_P SET SETS SETOF SHARE SHIPPABLE SHOW SCOPE SHUTDOWN SIBLINGS SIGNED STANDBY
    SIMILAR SIMPLE SIZE SKIP SLAVE SLICE SMALLDATETIME SMALLDATETIME_FORMAT_P SMALLINT SQLPOOL SNAPSHOT SOME SOURCE_P SPACE_P SPECIFICATION SPILL SPLIT STABLE STACKED_P STANDALONE_P START STARTS STARTWITH
    STATEMENT STATEMENT_ID STATISTICS STDIN STDOUT STOP STORAGE STORE_P STORED STRATIFY STREAM STRICT_P STRIP_P SUBCLASS_ORIGIN SUBPARTITION SUBPARTITIONS SUBSCRIPTION SUBSTR SUBSTRING
    SYMMETRIC SYNCPOINT SYNONYM SYSBACKUP_P SYSDBA_P SYSDATE SYSID SYSOPER_P SYSTEM_P SYS_REFCURSOR SYSAUX STARTING SQL_P

    SQL_CALC_FOUND_ROWS

    TABLE_P TABLE_NAME TABLES TABLESAMPLE TABLESPACE TABLESPACES TAG TARGET TEMP TEMPFILE TEMPLATE TEMPORARY TENANT TERMINATED TEXT_P THAN THEN THRESHOLD TIME TIME_FORMAT_P TIES TIMECAPSULE TIMESTAMP TIMESTAMP_FORMAT_P TIMESTAMPDIFF TIMEOUT TIMEZONE_HOUR_P TIMEZONE_MINUTE_P TINYINT
    TO TRAILING TRANSACTION TRANSFORM TREAT TRIGGER TRIGGERS TRIM TRUE_P
    TRUNCATE TRUSTED TSFIELD TSTAG TSTIME TYPE_P TYPES_P

    UNCONDITIONAL UNBOUNDED UNCOMMITTED UNENCRYPTED UNION UNIQUE UNKNOWN UNLIMITED UNLISTEN UNLOCK UNLOGGED UNPIVOT UNSIGNED UNIMCSTORED
    UNTIL UNUSABLE UPDATE USEEOF USER USING

    VACUUM VALID VALIDATE VALIDATION VALIDATOR VALUE_P VALUES VARCHAR VARCHAR2 VARIABLES VARIADIC VARRAY VARYING VCGROUP
    VERBOSE VERIFY VERSION_P VIEW VISIBLE VOLATILE

    WAIT WARNINGS WEAK WHEN WHERE WHILE_P WHITESPACE_P WINDOW WITH WITHIN WITHOUT WORK WORKLOAD WRAPPER WRITE

    XML_P XMLATTRIBUTES XMLCONCAT XMLELEMENT XMLEXISTS XMLFOREST XMLPARSE
    XMLPI XMLROOT XMLSERIALIZE

    YEAR_P YEAR_MONTH_P YES_P

    ZLIB ZSTD ZONE

%token <keyword> CONSTRUCTOR FINAL MAP MEMBER MEMORY RESULT SELF STATIC_P UNDER UNDO

/*
 * Multiword tokens for JSON functions - ERROR ON ERROR, ERROR ON EMPTY, NULL ON ERROR, etc.
 * These are created in base_yylex to avoid shift/reduce conflicts
 */
%token <keyword> ERROR_ON_EMPTY ERROR_ON_ERROR_P
%token <keyword> NULL_ON_ERROR_P NULL_ON_EMPTY
%token <keyword> EMPTY_ON_EMPTY EMPTY_ON_ERROR_P
%token <keyword> EMPTY_ARRAY_ON_EMPTY EMPTY_ARRAY_ON_ERROR_P
%token <keyword> EMPTY_OBJECT_P_ON_EMPTY EMPTY_OBJECT_P_ON_ERROR_P
/* OVER and WITHIN are names when the following tokens do not start a window clause. */
%token <keyword> OVER_ALIAS WITHIN_ALIAS

/*
 * The grammar thinks these are keywords, but they are not in the kwlist.h
 * list and so can never be entered directly.  The filter in parser.c
 * creates these tokens when required (based on looking one token ahead).
 *
 * NOT_LA exists so that productions such as NOT LIKE can be given the same
 * precedence as LIKE; otherwise they'd effectively have the same precedence
 * as NOT, at least with respect to their left-hand subexpression.
 * FORMAT_LA, NULLS_LA, WITH_XX, and WITHOUT_XX are needed to make the grammar
 * LALR(1).
 */
%token  WITH_TIME WITH_LOCAL WITHOUT_TIME WITHOUT_LOCAL PIVOT_TOK UNPIVOT_TOK UNPIVOT_INC UNPIVOT_EXC CONNECT_BY START_WITH
        PARTITION_FOR SUBPARTITION_FOR ORDER_SIBLINGS ABSENT_ON INNER_JOIN JOIN_KEY LEFT_KEY RIGHT_KEY FULL_KEY CROSS_JOIN
        PRIMARY_KEY FOREIGN_KEY EXECUTE_ON_DIRECTORY EXECUTE_KEY READ_ON_DIRECTORY READ_KEY

/* Precedence: lowest to highest */
%right       PRIOR
%left        UNION EXCEPT MINUS_P
%left        INTERSECT_P
%left        OR
%left        AND
%right        NOT
%nonassoc    IS ISNULL NOTNULL    /* IS sets precedence for IS NULL, etc */
%nonassoc    '<' '>' '='
%nonassoc    BETWEEN IN_P LIKE ILIKE SIMILAR
%nonassoc    ESCAPE            /* ESCAPE must be just above LIKE/ILIKE/SIMILAR */

/*
 * Sometimes it is necessary to assign precedence to keywords that are not
 * really part of the operator hierarchy, in order to resolve grammar
 * ambiguities.  It's best to avoid doing so whenever possible, because such
 * assignments have global effect and may hide ambiguities besides the one
 * you intended to solve.  (Attaching a precedence to a single rule with
 * %prec is far safer and should be preferred.)  If you must give precedence
 * to a new keyword, try very hard to give it the same precedence as IDENT.
 * If the keyword has IDENT's precedence then it clearly acts the same as
 * non-keywords and other similar keywords, thus reducing the risk of
 * unexpected precedence effects.
 *
 * We used to need to assign IDENT an explicit precedence just less than Op,
 * to support target_el without AS.  While that's not really necessary since
 * we removed postfix operators, we continue to do so because it provides a
 * reference point for a precedence level that we can assign to other
 * keywords that lack a natural precedence level.
 *
 * We need to do this for PARTITION, RANGE, ROWS, and GROUPS to support
 * opt_existing_window_name (see comment there).
 *
 * The frame_bound productions UNBOUNDED PRECEDING and UNBOUNDED FOLLOWING
 * are even messier: since UNBOUNDED is an unreserved keyword (per spec!),
 * there is no principled way to distinguish these from the productions
 * a_expr PRECEDING/FOLLOWING.  We hack this up by giving UNBOUNDED slightly
 * lower precedence than PRECEDING and FOLLOWING.  At present this doesn't
 * appear to cause UNBOUNDED to be treated differently from other unreserved
 * keywords anywhere else in the grammar, but it's definitely risky.  We can
 * blame any funny behavior of UNBOUNDED on the SQL standard, though.
 *
 * To support CUBE and ROLLUP in GROUP BY without reserving them, we give them
 * an explicit priority lower than '(', so that a rule with CUBE '(' will shift
 * rather than reducing a conflicting rule that takes CUBE as a function name.
 * Using the same precedence as IDENT seems right for the reasons given above.
 *
 * SET is likewise assigned the same precedence as IDENT, to support the
 * relation_expr_opt_alias production (see comment there).
 *
 * KEYS, OBJECT_P, SCALAR, VALUE_P, WITH, and WITHOUT are similarly assigned
 * the same precedence as IDENT.  This allows resolving conflicts in the
 * json_predicate_type_constraint and json_key_uniqueness_constraint_opt
 * productions (see comments there).
 *
 * Like the UNBOUNDED PRECEDING/FOLLOWING case, NESTED is assigned a lower
 * precedence than PATH to fix ambiguity in the json_table production.
 */
%nonassoc    PL_RAW_BODY
%nonassoc    LANGUAGE
%nonassoc    NAME_P LIBRARY ';'
%nonassoc    UNBOUNDED NESTED /* ideally would have same precedence as IDENT */
/* Continue a datatype suffix before considering the same keyword as an alias. */
%precedence  TYPE_NAME_END
%precedence  RAW
/* Prefer a TRIM direction before FROM or a signed expression, but allow TRIM(leading) as a column. */
%precedence  BOTH LEADING TRAILING
%precedence  FROM
%nonassoc    IDENT PARTITION RANGE ROWS GROUPS PRECEDING FOLLOWING CUBE ROLLUP
             SET KEYS OBJECT_P SCALAR VALUE_P WITH WITHOUT PATH FORMAT REGEXP
             SEPARATOR_P AUTO_INCREMENT COMMENT APPENDONLY CACHE CHARSET COMPRESS
             ENABLE_P DISABLE_P INITRANS LOB LOGGING MAXTRANS NOCACHE NOCOMPRESS
             PCTFREE STORAGE SYSTEM_P TABLESPACE CHARACTER
             DAY_P YEAR_P PRECISION SIGNED UNSIGNED VARYING

/* Please note that the following line will be replaced with the contents of given file name even if with starting with a comment */
/*$$include "gram-dialect-nonassoc-ident-tokens"*/

/* Plain JOIN is kept when the right table starts with '('; reduce the left table_ref first. */
%left        JOIN
%left        '|'    /* OPER_TYPE_BITOR */
%left        '^'    /* OPER_TYPE_BITXOR */
%left        '&'    /* OPER_TYPE_BITAND */
%left        OPER_LSHIFT OPER_RSHIFT /* << and >>, OPER_TYPE_LSHIFT, OPER_TYPE_RSHIFT */
%left        '+' '-' OPER_CAT   /* OPER_TYPE_ADD, OPER_TYPE_SUB, ||(OPER_TYPE_CAT) */
%left        '*' '/' '%'    /* OPER_TYPE_MUL, OPER_TYPE_DIV, OPER_TYPE_MOD */
/* Unary Operators */
%left        AT                /* sets precedence for AT TIME ZONE, AT LOCAL */
%left        COLLATE
%left        '[' ']'
%left        '(' ')'
%left        TYPECAST KEY
%right       UMINUS
/* Consume a table's PIVOT/UNPIVOT before reducing its FROM entry. */
%precedence  PIVOT_TOK UNPIVOT_TOK UNPIVOT_INC UNPIVOT_EXC
%left        '.'
/*
 * These might seem to be low-precedence, but actually they are not part
 * of the arithmetic hierarchy at all in their use as JOIN operators.
 * We make them high-precedence to support their use as function names.
 * They wouldn't be given a precedence at all, were it not that we need
 * left-associativity among the JOIN rules themselves.
 */
%left        NATURAL INNER_JOIN JOIN_KEY LEFT_KEY RIGHT_KEY FULL_KEY CROSS_JOIN
%nonassoc    ON RETURN SQL_CALC_FOUND_ROWS BODY_P IF_P NOLOGGING IGNORE   /* handle table_ref JOIN table_ref JOIN table_ref ON join_qual  */

/* Please note that the following line will be replaced with the contents of given file name even if with starting with a comment */
/*$$include "gram-dialect-decl.y"*/

%%
/*
 *    The target production for the whole parse.
 */
stmtblock:    stmtmulti
            {
                og_yyget_extra(yyscanner)->parsetree = $1;
            }
        | BISON_PL_SOURCE stored_pl_source
            {
                og_yyget_extra(yyscanner)->parsetree = $2;
            }
        ;

/* Only the stored-object loader can inject the PL source entry token. */
stored_pl_source:
        compileFunctionSource
        | compileProcedureSource
        | compileStoredBodySource
        ;

stmtmulti:
        InsertStmt
        | SelectStmt
        | DeleteStmt
        | UpdateStmt
        | MergeStmt
        | ReplaceStmt
        | ExplainStmt
        | DropStmt
        | TruncateStmt
        | FlashStmt
        | CommentStmt
        | AnalyzeStmt
        | CreatedbStmt
        | CreateUserStmt
        | CreateRoleStmt
        | CreateTenantStmt
        | AlterUserStmt
        | AlterTenantStmt
        | AlterIndexStmt
        | AlterTableStmt
        | AlterDatabaseStmt
        | CreateTablespaceStmt
        | CreateIndexStmt
        | CreateIndexClusterStmt
        | CreateSequenceStmt
        | CreateViewStmt
        | CreateSynonymStmt
        | CreateProfileStmt
        | CreateDirectoryStmt
        | CreateLibraryStmt
        | CreateCtrlfileStmt
        | CreateTableStmt
        | CreateProcedureStmt
        | CreateFunctionStmt
        | CreatePackageStmt
        | CreateTypeStmt
        | CreateTriggerStmt
        | PlAnonymousStmt
        | GrantStmt
        | RevokeStmt
        | PurgeStmt
        | AlterSequenceStmt
        | AlterTablespaceStmt
        | AlterProfileStmt
        | AlterTriggerStmt
        | AlterFunctionStmt
        | TransactionStmt
        | RecoverStmt
        | OgracStmt
        | ShutdownStmt
        | BuildStmt
        | RepairStmt
        | CheckPointStmt
        | ValidateStmt
        | SyncPointStmt
        | LockTableStmt
        | AlterSystemStmt
        | AlterSessionStmt
        | InternalReparseStmt
        | /*EMPTY*/ { $$ = NULL; }
    ;

/*
 * Internal-only parse entries used when catalog metadata is converted back to
 * expression trees.  These are not exposed as standalone SQL statements; the
 * callers in ogsql_stmt.c prepend the marker keywords to make the bison parser
 * reuse the same expression/condition grammar as CREATE TABLE.
 */
InternalReparseStmt:
        DEFAULT column_default_expr opt_column_on_update
            {
                galist_t *list = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create default expr list failed.");
                }
                if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                    parser_abort_or_yyerror("insert default expr failed.");
                }
                if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                    parser_abort_or_yyerror("insert default update expr failed.");
                }
                $$ = list;
            }
        | CHECK '(' cond_tree_expr ')'
            {
                $$ = $3;
            }
        | PROCEDURE pl_call_expr
            {
                $$ = $2;
            }
    ;

pl_call_expr:
        func_name '(' ')'
            {
                expr_tree_t *expr = NULL;
                if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &expr, $1, NULL, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init procedure call expr failed");
                }
                $$ = expr;
            }
        | func_name '(' func_arg_list ')'
            {
                expr_tree_t *expr = NULL;
                if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &expr, $1, $3, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init procedure call expr failed");
                }
                $$ = expr;
            }
        | columnref
            {
                $$ = $1;
            }
    ;

ExplainStmt:
        EXPLAIN opt_explain_plan_for explain_target_stmt
            {
                og_yyget_extra(yyscanner)->core_yy_extra.stmt->is_explain = OG_TRUE;
                $$ = $3;
            }
    ;

opt_explain_plan_for:
        PLAN FOR
        | /*EMPTY*/
    ;

explain_target_stmt:
        explain_dml_stmt
        | CreateTableStmt
        | CreateIndexStmt
        | CreateIndexClusterStmt
        | IDENT
            {
                OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "missing keyword");
                YYABORT;
            }
    ;

explain_dml_stmt:
        SelectStmt
            {
                og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_SELECT;
                $$ = $1;
            }
        | InsertStmt
            {
                og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_INSERT;
                $$ = $1;
            }
        | UpdateStmt
            {
                og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_UPDATE;
                $$ = $1;
            }
        | DeleteStmt
            {
                og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_DELETE;
                $$ = $1;
            }
        | MergeStmt
            {
                og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_MERGE;
                $$ = $1;
            }
        | ReplaceStmt
            {
                og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_REPLACE;
                $$ = $1;
            }
    ;

opt_into:
        INTO                            {}
        | /*EMPTY*/                     {}

opt_ignore:
        IGNORE                                  {  $$ = true; }
        | /*EMPTY*/         %prec UMINUS        {  $$ = false; }
        ;

ignore_nulls:
        IGNORE NULLS_P  {  $$ = true; }
        ;

hint_string:
        COMMENTSTRING
            {
                $$ = $1;
            }
        |
            {
                $$ = NULL;
            }
        ;

InsertStmt:
        insert_body
        {
            sql_insert_t *insert_context = $1;
            /* The source SELECT has closed its own scope. Remaining subqueries belong to the INSERT. */
            sql_array_t *pending = bison_current_pending_ssa(yyscanner);
            if (pending->count > 0) {
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                BISON_ABORT_IFERR(sql_create_array(stmt->context, &insert_context->ssa, "SUB-SELECT",
                    OG_MAX_SUBSELECT_EXPRS));
                BISON_ABORT_IFERR(sql_array_concat(&insert_context->ssa, pending));
                sql_array_reset(pending);
            }
            $$ = insert_context;
        }
    ;

insert_body:
        INSERT hint_string opt_ignore opt_into insert_target values_clause return_clause
        {
            sql_insert_t *insert_context = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(stmt, $2, &insert_context->hint_info);
            }
            if ($3) {
                insert_context->syntax_flag |= INSERT_IS_IGNORE;
            }
            insert_context->table = $5;
            insert_context->pairs = $6;
            insert_context->pairs_count = ((column_value_pair_t*)cm_galist_get(insert_context->pairs, 0))->exprs->count;
            insert_context->ret_columns = $7;
            $$ = insert_context;
        }
        | INSERT hint_string opt_ignore opt_into insert_target '(' insert_column_list ')' values_clause return_clause
        {
            sql_insert_t *insert_context = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(stmt, $2, &insert_context->hint_info);
            }
            if ($3) {
                insert_context->syntax_flag |= INSERT_IS_IGNORE;
            }
            insert_context->flags |= INSERT_COLS_SPECIFIED;
            insert_context->table = $5;
            insert_context->pairs = $9;
            column_value_pair_t *pair = NULL;
            galist_t *columns = $7;
            column_parse_info *column = NULL;
            if (insert_context->pairs->count != columns->count) {
                parser_yyerror("insert columns and values not matched");
            }
            for (uint32 i = 0; i < insert_context->pairs->count; i++) {
                column = (column_parse_info*)cm_galist_get(columns, i);
                if (!insert_column_matches_target(column, insert_context->table)) {
                    parser_yyerror("invalid column name");
                }

                pair = (column_value_pair_t*)cm_galist_get(insert_context->pairs, i);
                pair->column_name.value = column->col_name;
            }
            insert_context->pairs_count = ((column_value_pair_t*)cm_galist_get(insert_context->pairs, 0))->exprs->count;
            insert_context->ret_columns = $10;
            $$ = insert_context;
        }
        | INSERT hint_string opt_ignore opt_into insert_target subquery_select
        {
            sql_insert_t *insert_context = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(stmt, $2, &insert_context->hint_info);
            }
            if ($3) {
                insert_context->syntax_flag |= INSERT_IS_IGNORE;
            }
            insert_context->table = $5;
            insert_context->select_ctx = $6;
            insert_context->select_ctx->type = SELECT_AS_VALUES;
            if (sql_create_list(stmt, &insert_context->pairs) != OG_SUCCESS) {
                parser_abort_or_yyerror("create column pairs failed.");
            }
            $$ = insert_context;
        }
        | INSERT hint_string opt_ignore opt_into insert_target '(' insert_column_list ')' subquery_select
        {
            sql_insert_t *insert_context = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(stmt, $2, &insert_context->hint_info);
            }
            if ($3) {
                insert_context->syntax_flag |= INSERT_IS_IGNORE;
            }
            insert_context->flags |= INSERT_COLS_SPECIFIED;
            insert_context->table = $5;
            if (column_list_to_column_pairs(stmt, $7, insert_context)) {
                parser_abort_or_yyerror("create column pairs failed.");
            }
            insert_context->select_ctx = $9;
            insert_context->select_ctx->type = SELECT_AS_VALUES;
            $$ = insert_context;
        }
        | INSERT hint_string opt_ignore opt_into insert_target values_clause upsert_clause return_clause
        {
            sql_insert_t *insert_context = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(stmt, $2, &insert_context->hint_info);
            }
            if ($3) {
                insert_context->syntax_flag |= INSERT_IS_IGNORE;
            }
            insert_context->table = $5;
            insert_context->pairs = $6;
            insert_context->pairs_count = ((column_value_pair_t*)cm_galist_get(insert_context->pairs, 0))->exprs->count;
            insert_context->update_ctx = $7;
            if (sql_array_put(&insert_context->update_ctx->query->tables, insert_context->table) != OG_SUCCESS) {
                parser_abort_or_yyerror("put table into update_ctx failed.");
            }
            insert_context->ret_columns = $8;
            $$ = insert_context;
        }
        | INSERT hint_string opt_ignore opt_into insert_target '(' insert_column_list ')' values_clause upsert_clause return_clause
        {
            sql_insert_t *insert_context = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(stmt, $2, &insert_context->hint_info);
            }
            if ($3) {
                insert_context->syntax_flag |= INSERT_IS_IGNORE;
            }
            insert_context->flags |= INSERT_COLS_SPECIFIED;
            insert_context->table = $5;
            insert_context->pairs = $9;
            column_value_pair_t *pair = NULL;
            galist_t *columns = $7;
            column_parse_info *column = NULL;
            if (insert_context->pairs->count != columns->count) {
                parser_yyerror("insert columns and values not matched");
            }
            for (uint32 i = 0; i < insert_context->pairs->count; i++) {
                column = (column_parse_info*)cm_galist_get(columns, i);
                if (!insert_column_matches_target(column, insert_context->table)) {
                    parser_yyerror("invalid column name");
                }

                pair = (column_value_pair_t*)cm_galist_get(insert_context->pairs, i);
                pair->column_name.value = column->col_name;
            }
            insert_context->pairs_count = ((column_value_pair_t*)cm_galist_get(insert_context->pairs, 0))->exprs->count;
            insert_context->update_ctx = $10;
            if (sql_array_put(&insert_context->update_ctx->query->tables, insert_context->table) != OG_SUCCESS) {
                parser_abort_or_yyerror("put table into update_ctx failed.");
            }
            insert_context->ret_columns = $11;
            $$ = insert_context;
        }
        | INSERT hint_string ALL all_insert_into_list subquery_select
        {
            sql_insert_t *insert_context = NULL;
            BISON_ABORT_IFERR(sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(og_yyget_extra(yyscanner)->core_yy_extra.stmt, $2, &insert_context->hint_info);
            }
            insert_context->syntax_flag |= INSERT_IS_ALL;
            insert_context->into_list = $4;
            set_insert_ctx(insert_context, 0);
            insert_context->select_ctx = $5;
            insert_context->select_ctx->type = SELECT_AS_VALUES;
            $$ = insert_context;
        }
        | INSERT hint_string opt_ignore opt_into insert_target subquery_select upsert_clause return_clause
        {
            sql_insert_t *insert_context = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(stmt, $2, &insert_context->hint_info);
            }
            if ($3) {
                insert_context->syntax_flag |= INSERT_IS_IGNORE;
            }
            insert_context->table = $5;
            insert_context->select_ctx = $6;
            insert_context->select_ctx->type = SELECT_AS_VALUES;
            if (sql_create_list(stmt, &insert_context->pairs) != OG_SUCCESS) {
                parser_abort_or_yyerror("create column pairs failed.");
            }
            insert_context->update_ctx = $7;
            if (sql_array_put(&insert_context->update_ctx->query->tables, insert_context->table) != OG_SUCCESS) {
                parser_abort_or_yyerror("put table into update_ctx failed.");
            }
            insert_context->ret_columns = $8;
            $$ = insert_context;
        }
        | INSERT hint_string opt_ignore opt_into insert_target '(' insert_column_list ')' subquery_select upsert_clause return_clause
        {
            sql_insert_t *insert_context = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_context));
            if ($2) {
                og_get_hint_info(stmt, $2, &insert_context->hint_info);
            }
            if ($3) {
                insert_context->syntax_flag |= INSERT_IS_IGNORE;
            }
            insert_context->flags |= INSERT_COLS_SPECIFIED;
            insert_context->table = $5;
            if (column_list_to_column_pairs(stmt, $7, insert_context)) {
                parser_abort_or_yyerror("create column pairs failed.");
            }
            insert_context->select_ctx = $9;
            insert_context->select_ctx->type = SELECT_AS_VALUES;
            insert_context->update_ctx = $10;
            if (sql_array_put(&insert_context->update_ctx->query->tables, insert_context->table) != OG_SUCCESS) {
                parser_abort_or_yyerror("put table into update_ctx failed.");
            }
            insert_context->ret_columns = $11;
            $$ = insert_context;
        }
    ;

return_returning:
        RETURN
        | RETURNING
    ;

return_clause:
        return_returning target_list
        {
            $$ = $2;
        }
        | /* EMPTY */                    { $$ = NULL; }
    ;

upsert_clause:
        ON DUPLICATE KEY UPDATE set_clause_list
        {
            sql_update_t *update_context = NULL;
            BISON_ABORT_IFERR(sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                sizeof(sql_update_t), (void **)&update_context));
            if (sql_init_update(og_yyget_extra(yyscanner)->core_yy_extra.stmt, update_context) != OG_SUCCESS) {
                parser_abort_or_yyerror("init sql_update_t failed.");
            }
            BISON_ABORT_IFERR(cm_galist_copy(update_context->pairs, $5));
            $$ = update_context;
        }
        ;

set_clause_list:
            set_clause                          { $$ = $1; }
            | set_clause_list ',' set_clause
            {
                galist_t *list = $1;
                BISON_ABORT_IFERR(cm_galist_copy(list, $3));
                $$ = list;
            }
        ;

set_clause:
            single_set_clause
            {
                galist_t *list = NULL;
                if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create column pair list failed.");
                }
                BISON_ABORT_IFERR(cm_galist_insert(list, $1));
                $$ = list;
            }
            | multiple_set_clause                   { $$ = $1; }
        ;

single_set_clause:
            columnref '=' ctext_expr
                {
                    bison_keep_set_target(og_yyget_extra(yyscanner)->core_yy_extra.stmt, $1);
                    column_value_pair_t *pair = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(column_value_pair_t), (void **)&pair)) {
                        parser_abort_or_yyerror("init column pair failed");
                    }
                    pair->column_expr = $1;
                    BISON_ABORT_IFERR(sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &pair->exprs));
                    BISON_ABORT_IFERR(cm_galist_insert(pair->exprs, $3));
                    $$ = pair;
                }
        ;

multiple_set_clause:
            '(' set_target_list ')' '=' '(' subquery_select ')'
                {
                    galist_t *list = NULL;
                    expr_tree_t *expr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_select_t *select_ctx = $6;
                    bison_set_select_type(select_ctx, SELECT_AS_MULTI_VARIANT);
                    if (sql_create_select_expr(stmt, &expr, select_ctx, bison_current_pending_ssa(yyscanner),
                        @6.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init select expr failed");
                    }

                    if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create column pair list failed.");
                    }
                    column_value_pair_t *pair = $2;
                    BISON_ABORT_IFERR(sql_create_list(stmt, &pair->exprs));
                    BISON_ABORT_IFERR(cm_galist_insert(pair->exprs, expr));
                    BISON_ABORT_IFERR(cm_galist_insert(list, pair));

                    if (pair->column_expr->next != NULL) {
                        expr_tree_t *tmp_expr = pair->column_expr->next;
                        pair->column_expr->next = NULL;
                        int rs_no = 1;
                        pair->rs_no = rs_no = 1; // Ref to subquery rs_column, start with 1, 0 for non-multi set
                        while (tmp_expr != NULL) {
                            column_value_pair_t *next_pair = NULL;
                            BISON_ABORT_IFERR(cm_galist_new(list, sizeof(column_value_pair_t),
                                (pointer_t *)&next_pair));
                            BISON_ABORT_IFERR(sql_create_list(stmt, &next_pair->exprs));
                            BISON_ABORT_IFERR(cm_galist_insert(next_pair->exprs, expr));

                            next_pair->column_expr = tmp_expr;
                            tmp_expr = tmp_expr->next;
                            next_pair->column_expr->next = NULL;
                            ++rs_no;
                            next_pair->rs_no = rs_no;
                        }
                    }
                    $$ = list;
                }
        ;

set_target_list:
            columnref
            {
                bison_keep_set_target(og_yyget_extra(yyscanner)->core_yy_extra.stmt, $1);
                column_value_pair_t *pair = NULL;
                if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(column_value_pair_t), (void **)&pair)) {
                    parser_abort_or_yyerror("init column pair failed");
                }
                pair->column_expr = $1;
                $$ = pair;
            }
            | set_target_list ',' columnref
            {
                bison_keep_set_target(og_yyget_extra(yyscanner)->core_yy_extra.stmt, $3);
                column_value_pair_t *pair = $1;
                expr_tree_t *arg_tree = pair->column_expr;
                expr_tree_t **temp = &arg_tree->next;
                while (*temp != NULL) {
                    temp = &(*temp)->next;
                }
                *temp = $3;
                $$ = pair;
            }
        ;

all_insert_into_list:
        all_insert_into
        {
            galist_t *list = NULL;
            if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                parser_abort_or_yyerror("create all_insert_into list failed.");
            }
            if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                parser_abort_or_yyerror("insert all_insert_into list failed.");
            }
            $$ = list;
        }
        | all_insert_into_list all_insert_into
        {
            galist_t *list = $1;
            if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                parser_abort_or_yyerror("insert all_insert_into list failed.");
            }
            $$ = list;
        }
    ;


all_insert_into:
        INTO insert_target values_clause
        {
            insert_all_t *into_item = NULL;
            if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(insert_all_t), (void **)&into_item)) {
                parser_abort_or_yyerror("init insert_all_t failed");
            }
            into_item->table = $2;
            into_item->pairs = $3;
            into_item->pairs_count = ((column_value_pair_t*)cm_galist_get(into_item->pairs, 0))->exprs->count;
            $$ = into_item;
        }
        | INTO insert_target '(' insert_column_list ')' values_clause
        {
            insert_all_t *into_item = NULL;
            if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(insert_all_t), (void **)&into_item)) {
                parser_abort_or_yyerror("init insert_all_t failed");
            }
            into_item->flags |= INSERT_COLS_SPECIFIED;
            into_item->table = $2;
            into_item->pairs = $6;
            column_value_pair_t *pair = NULL;
            galist_t *columns = $4;
            column_parse_info *column = NULL;
            if (into_item->pairs->count != columns->count) {
                parser_yyerror("insert columns and values not matched");
            }
            for (uint32 i = 0; i < into_item->pairs->count; i++) {
                column = (column_parse_info*)cm_galist_get(columns, i);
                if (!insert_column_matches_target(column, into_item->table)) {
                    parser_yyerror("invalid column name");
                }

                pair = (column_value_pair_t*)cm_galist_get(into_item->pairs, i);
                pair->column_name.value = column->col_name;
            }
            into_item->pairs_count = ((column_value_pair_t*)cm_galist_get(into_item->pairs, 0))->exprs->count;
            $$ = into_item;
        }

insert_column_list:
        insert_target_column
        {
            galist_t *list = NULL;
            BISON_ABORT_IFERR(sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list));
            BISON_ABORT_IFERR(cm_galist_insert(list, $1));
            $$ = list;
        }
        | insert_column_list ',' insert_target_column
        {
            galist_t *list = $1;
            BISON_ABORT_IFERR(cm_galist_insert(list, $3));
            $$ = list;
        }
        ;

/* Only target column lists can qualify a column with the USING alias. */
insert_target_column:
        insert_column_item
        | using_name '.' ColId
        {
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            column_parse_info *column = NULL;
            BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(column_parse_info), (void **)&column));
            column->loc = @1.loc;
            BISON_ABORT_IFERR(sql_bison_copy_cstr_if_present(stmt, $1, &column->table));
            BISON_ABORT_IFERR(sql_bison_copy_cstr_if_present(stmt, $3, &column->col_name));
            $$ = column;
        }
        ;

insert_column_item:
            ColId opt_indirection
                {
                    column_parse_info *column = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(column_parse_info), (void **)&column) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init list failed");
                    }
                    column->loc = @1.loc;
                    if ($2 == NULL) {
                        if (sql_bison_copy_cstr_if_present(stmt, $1, &column->col_name) != OG_SUCCESS) {
                            parser_abort_or_yyerror("copy column name failed");
                        }
                    } else {
                        galist_t *list = $2;
                        switch (list->count) {
                            case 1:
                                if (sql_bison_copy_cstr_if_present(stmt, $1, &column->table) != OG_SUCCESS) {
                                    parser_abort_or_yyerror("copy column table name failed");
                                }

                                column->col_name = ((expr_tree_t*)cm_galist_get(list, 0))->root->value.v_text;
                                break;
                            case 2: {
                                text_t owner;
                                cm_str2text($1, &owner);
                                BISON_ABORT_IFERR(sql_copy_prefix_tenant(stmt, &owner, &column->owner, sql_copy_name));

                                column->table = ((expr_tree_t*)cm_galist_get(list, 0))->root->value.v_text;
                                column->col_name = ((expr_tree_t*)cm_galist_get(list, 1))->root->value.v_text;
                                break;
                            }
                            default:
                                parser_yyerror("improper column name (too many dotted names)");
                                break;
                        }
                    }
                    /* ColId already applies the identifier policy, including quoted names. */
                    $$ = column;
                }

indirection_el:
            '.' ColId
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_scanned_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $2, @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init const expr failed");
                    }
                    expr->root->ident_quoted =
                        pl_bison_object_name_is_quoted(&og_yyget_extra(yyscanner)->raw_parse, @2.offset);
                    $$ = expr;
                }
            | '.' DELETE_P
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr,
                        "DELETE", @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init const expr failed");
                    }
                    $$ = expr;
                }
            | '.' EXISTS
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr,
                        "EXISTS", @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init const expr failed");
                    }
                    $$ = expr;
                }
            | '.' LIMIT
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr,
                        "LIMIT", @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init const expr failed");
                    }
                    $$ = expr;
                }
            | '.' PRIOR
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr,
                        "PRIOR", @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init const expr failed");
                    }
                    $$ = expr;
                }
            | '.' ROWID
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, "ROWID", @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init const expr failed");
                    }
                    $$ = expr;
                }
            | '.' ROWSCN
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, "ROWSCN", @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init const expr failed");
                    }
                    $$ = expr;
                }
            | '.' '*'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_star_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, @2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init expr failed");
                    }
                    $$ = expr;
                }
            | '[' subscript_iconst ']'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_indices_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr,
                        $2, OG_INVALID_ID32, @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init array indices failed");
                    }
                    $$ = expr;
                }
            | '[' subscript_iconst ':' subscript_iconst ']'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_indices_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr,
                        $2, $4, @2.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init array indices failed");
                    }
                    $$ = expr;
                }
        ;

subscript_iconst:
            ICONST
                {
                    $$ = $1;
                }
            | '+' ICONST
                {
                    if ($2 <= 0) {
                        OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "invalid array subscript");
                        YYABORT;
                    }
                    $$ = $2;
                }
            | '-' ICONST
                {
                    $$ = 0;
                    OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "invalid array subscript");
                    YYABORT;
                }
        ;

indirection:
            indirection_el
                {
                    galist_t *list = NULL;
                    BISON_ABORT_IFERR(sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list));
                    BISON_ABORT_IFERR(cm_galist_insert(list, $1));
                    $$ = list;
                }
            | indirection indirection_el
                {
                    BISON_ABORT_IFERR(cm_galist_insert($1, $2));
                    $$ = $1;
                }
        ;

opt_indirection:
            /*EMPTY*/                           { $$ = NULL; }
            | opt_indirection indirection_el
            {
                galist_t *list = $1;
                if (list == NULL) {
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init list failed");
                    }
                }
                BISON_ABORT_IFERR(cm_galist_insert(list, $2));
                $$ = list;
            }
        ;

qualified_name:
            ColId
                {
                    sql_table_t *table = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_table_t), (void **)&table));
                    table->user.implicit = OG_TRUE;
                    table->user.loc = @1.loc;
                    table->name.loc = @1.loc;
                    table->name.value.str = $1;
                    table->name.value.len = strlen($1);
                    text_t user_name = { stmt->session->curr_schema, (uint32)strlen(stmt->session->curr_schema) };
                    if (IS_DUAL_TABLE_NAME(&table->name.value)) {
                        cm_text_upper(&table->name.value);
                    }

                    if (sql_copy_name(stmt->context, &user_name, (text_t *)&table->user) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy user name failed.");
                    }

                    bool32 is_withas_table = OG_FALSE;
                    if (sql_try_match_withas_table(stmt, table, &is_withas_table) != OG_SUCCESS) {
                        return OG_ERROR;
                    }
                    if (!is_withas_table) {
                        sql_regist_table(stmt, table);
                    }
                    $$ = table;
                }
            | ColId indirection
                {
                    sql_table_t *table = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_table_t), (void **)&table));

                    galist_t *list = $2;

                    switch (list->count)
                    {
                        case 1:
                            table->user.loc = @1.loc;
                            table->name.loc = ((expr_tree_t*)cm_galist_get(list, 0))->root->loc;
                            sql_text_t owner = {0};
                            owner.loc = @1.loc;
                            cm_str2text($1, &owner.value);
                            BISON_ABORT_IFERR(sql_copy_name_prefix_tenant_loc(stmt, &owner, &table->user));
                            table->name.value = ((expr_tree_t*)cm_galist_get(list, 0))->root->value.v_text;
                            if (cm_text_str_equal_ins(&table->user.value, "SYS") &&
                                IS_DUAL_TABLE_NAME(&table->name.value)) {
                                cm_text_upper(&table->name.value);
                            }
                            break;
                        default:
                            parser_yyerror("improper qualified name (too many dotted names)");
                            break;
                    }
                    bool32 is_withas_table = OG_FALSE;
                    if (sql_try_match_withas_table(stmt, table, &is_withas_table) != OG_SUCCESS) {
                        return OG_ERROR;
                    }
                    if (!is_withas_table) {
                        sql_regist_table(stmt, table);
                    }
                    $$ = table;
                }
        ;

alias_clause:
        alias_without_as
            {
                $$ = $1;
            }
        | AS ColId
            {
                $$ = $2;
            }
        ;

alias_without_as:
        IDENT                       { BISON_SQL_NAME($$, $1, @1.offset, OG_FALSE); }
        | unreserved_keyword        { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
        ;

/* MERGE needs USING to introduce its source, not to name its target. */
dml_target:
        qualified_name %prec UMINUS
        | qualified_name alias_clause
        {
            $1->alias.value.str = $2;
            $1->alias.value.len = strlen($2);
            $$ = $1;
        }
    ;

using_name:
        USING                       { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
    ;

insert_using_alias:
        using_name
        | AS using_name             { $$ = $2; }
    ;

insert_target:
        dml_target
        | qualified_name insert_using_alias
        {
            $1->alias.value.str = $2;
            $1->alias.value.len = strlen($2);
            $$ = $1;
        }
    ;

values_clause:
            ctext_expr_list ')'
                {
                    galist_t *pairs = $1.pairs;
                    galist_t *row = $1.row;
                    bool32 first = (pairs == NULL);
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (first) {
                        BISON_ABORT_IFERR(sql_create_list(stmt, &pairs));
                    } else if (row->count != pairs->count) {
                        OG_SRC_THROW_ERROR(@2.loc, ERR_SQL_SYNTAX_ERROR,
                            "number of arguments in expressions is not uniform");
                        YYABORT;
                    }
                    for (uint32 i = 0; i < row->count; i++) {
                        column_value_pair_t *pair = NULL;
                        if (first) {
                            BISON_ABORT_IFERR(cm_galist_new(pairs, sizeof(column_value_pair_t), (pointer_t *)&pair));
                            BISON_ABORT_IFERR(sql_create_list(stmt, &pair->exprs));
                        } else {
                            pair = (column_value_pair_t *)cm_galist_get(pairs, i);
                        }
                        BISON_ABORT_IFERR(cm_galist_insert(pair->exprs, cm_galist_get(row, i)));
                    }
                    $$ = pairs;
                }
        ;

values_row_start:
            VALUES '('                  { $$ = NULL; }
            | values_clause ',' '('     { $$ = $1; }
        ;

ctext_expr_list:
            values_row_start ctext_expr
                {
                    $$.pairs = $1;
                    BISON_ABORT_IFERR(sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &$$.row));
                    BISON_ABORT_IFERR(cm_galist_insert($$.row, $2));
                }
            | ctext_expr_list ',' ctext_expr
                {
                    if ($1.pairs != NULL && $1.row->count == $1.pairs->count) {
                        OG_SRC_THROW_ERROR(@2.loc, ERR_SQL_SYNTAX_ERROR,
                            "number of arguments in expressions is not uniform");
                        YYABORT;
                    }
                    BISON_ABORT_IFERR(cm_galist_insert($1.row, $3));
                    $$ = $1;
                }
        ;

ctext_expr:
            c_expr    { $$ = $1; }
            | DEFAULT
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_reserved_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, RES_WORD_DEFAULT, OG_FALSE, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init DEFAULT reserved expr failed");
                    }
                    $$ = expr;
                }
            | ctext_expr TYPECAST Typename
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_cast_convert_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $1, $3, "cast", @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create cast func expr failed");
                    }
                    $$ = expr;
                }
            | '+' ctext_expr %prec UMINUS
                {
                    $$ = $2;
                }
            | '-' ctext_expr %prec UMINUS
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_negative_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $2->root, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create negative expr failed");
                    }
                    $$ = expr;
                }
            | ctext_expr '+' ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_ADD, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr '-' ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_SUB, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr '*' ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_MUL, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr '/' ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_DIV, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr '%' ctext_expr
                {
                    $$ = bison_make_pl_cursor_attr_or_mod_expr(yyscanner, $1, $3, @1.loc, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create pl attr or mod expr failed");
                    }
                }
            | ctext_expr '|' ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_BITOR, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr OPER_CAT ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_CAT, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr '&' ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_BITAND, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr '^' ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_BITXOR, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr OPER_LSHIFT ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_LSHIFT, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
            | ctext_expr OPER_RSHIFT ctext_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_RSHIFT, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create operator expr failed");
                    }
                }
        ;

multi_expr_list:    expr_list_with_select ',' expr_with_select
                {
                    expr_tree_t *expr = $1;
                    expr_tree_t *temp = sql_expr_list_last(expr);
                    temp->next = $3;
                    $$ = expr;
                }

expr_list:  a_expr
                {
                    galist_t* e_list = NULL;
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &e_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create expr list failed.");
                    }
                    if (cm_galist_insert(e_list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert expr list failed.");
                    }
                    $$ = e_list;
                }
            | expr_list ',' a_expr
                {
                    galist_t* e_list = $1;
                    if (cm_galist_insert(e_list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert expr list failed.");
                    }
                    $$ = e_list;
                }
        ;

with_clause:
            WITH cte_list
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_withas_t *withas = (sql_withas_t *)stmt->context->withas_entry;
                    withas->cur_match_idx = OG_INVALID_ID32;
                    obj_stack_push(&og_yyget_extra(yyscanner)->core_yy_extra.withas_stack, $2);
                    $$ = $2;
                }
        ;

cte_list:
            common_table_expr
                {
                    galist_t* cte_list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &cte_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create expr list failed.");
                    }
                    if (cm_galist_insert(cte_list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert cte list failed.");
                    }
                    $$ = cte_list;
                }
            | cte_list ','
                {
                    galist_t* cte_list = $1;
                    og_yyget_extra(yyscanner)->core_yy_extra.pending_prev_cte =
                        cte_list->count > 0 ? (sql_withas_factor_t *)cm_galist_get(cte_list, cte_list->count - 1) : NULL;
                }
              common_table_expr
                {
                    galist_t* cte_list = $1;
                    sql_withas_factor_t *factor = $4;
                    if (cm_galist_insert(cte_list, factor) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert cte list failed.");
                    }
                    $$ = cte_list;
                }
        ;

common_table_expr:
            cte_head subquery_select ')'
                {
                    sql_withas_factor_t *factor = $1;
                    bison_set_select_type((sql_select_t *)$2, SELECT_AS_TABLE);
                    factor->subquery_ctx = $2;

                    $$ = factor;
                }
        ;

cte_head:
            ColId AS '('
                {
                    sql_withas_factor_t *factor = NULL;
                    if (bison_prepare_withas_factor(yyscanner, $1, &factor) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare common table expression failed.");
                    }
                    factor->prev_factor = og_yyget_extra(yyscanner)->core_yy_extra.pending_prev_cte;
                    og_yyget_extra(yyscanner)->core_yy_extra.pending_prev_cte = NULL;
                    factor->name.loc = @1.loc;

                    $$ = factor;
                }
        ;

SelectStmt: select_no_parens            %prec UMINUS
            | select_with_parens        %prec UMINUS
        ;

subquery_select:
            subquery_no_parens          %prec UMINUS
            | select_with_parens        %prec UMINUS
        ;

/* A locking clause belongs to the result SELECT, never to an embedded SELECT. */
subquery_no_parens:
            select_no_parens %prec UMINUS
                {
                    sql_select_t *select_ctx = $1;
                    if (select_ctx->for_update) {
                        OG_SRC_THROW_ERROR(og_yyget_extra(yyscanner)->raw_parse.for_update_loc,
                            ERR_FOR_UPDATE_NOT_ALLOWED);
                        YYABORT;
                    }
                    $$ = select_ctx;
                }
        ;

select_with_parens:
            '(' subquery_no_parens ')'              { $$ = $2; }
            | '(' select_with_parens ')'            { $$ = $2; }
        ;

select_no_parens:
            simple_select                           { $$ = $1; }
            | with_clause select_clause
                {
                    sql_select_t *select_ctx = $2;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_withas_factor_t *factor = NULL;
                    if (select_ctx->withass == NULL && sql_create_list(stmt, &select_ctx->withass) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create withass failed");
                    }

                    for (uint32 i = 0; i < $1->count; i++) {
                        factor = (sql_withas_factor_t*)cm_galist_get($1, i);
                        factor->owner = select_ctx;
                        BISON_ABORT_IFERR(cm_galist_insert(select_ctx->withass, factor));
                    }
                    (void)obj_stack_pop(&og_yyget_extra(yyscanner)->core_yy_extra.withas_stack);
                    $$ = select_ctx;
                }
            | select_clause_tail_head sort_clause
                {
                    sql_select_t *select_ctx = $1;
                    bison_finish_select_tail(yyscanner, select_ctx);
                    galist_t **sort_items = NULL;
                    if (select_ctx->root->type == SELECT_NODE_QUERY) {
                        sort_items = &select_ctx->first_query->sort_items;
                    } else {
                        sort_items = &select_ctx->sort_items;
                    }
                    if (cm_galist_copy(*sort_items, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse order by failed");
                    }
                    $$ = select_ctx;
                }
            | select_clause_tail_head opt_sort_clause opt_select_limit for_locking_clause
                {
                    sql_select_t *select_ctx = $1;
                    bison_finish_select_tail(yyscanner, select_ctx);
                    galist_t **sort_items = NULL;
                    limit_item_t *limit = NULL;
                    if (select_ctx->root->type == SELECT_NODE_QUERY) {
                        sort_items = &select_ctx->first_query->sort_items;
                        limit = &select_ctx->first_query->limit;
                    } else {
                        sort_items = &select_ctx->sort_items;
                        limit = &select_ctx->limit;
                    }
                    if ($2 && cm_galist_copy(*sort_items, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse order by failed");
                    }
                    if ($3) {
                        BISON_ABORT_IFERR(bison_assign_select_limit(limit, $3));
                    }
                    select_ctx->for_update = OG_TRUE;
                    select_ctx->for_update_cols = $4->for_update_cols;
                    select_ctx->for_update_params = $4->for_update_params;
                    $$ = select_ctx;
                }
            | select_clause_tail_head opt_sort_clause select_limit
                {
                    sql_select_t *select_ctx = $1;
                    bison_finish_select_tail(yyscanner, select_ctx);
                    galist_t **sort_items = NULL;
                    limit_item_t *limit = NULL;
                    if (select_ctx->root->type == SELECT_NODE_QUERY) {
                        sort_items = &select_ctx->first_query->sort_items;
                        limit = &select_ctx->first_query->limit;
                    } else {
                        sort_items = &select_ctx->sort_items;
                        limit = &select_ctx->limit;
                    }
                    if ($2 && cm_galist_copy(*sort_items, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse order by failed");
                    }
                    BISON_ABORT_IFERR(bison_assign_select_limit(limit, $3));
                    $$ = select_ctx;
                }
            | select_clause_tail_head sort_clause sort_clause
                {
                    bison_finish_select_tail(yyscanner, $1);
                    OG_SRC_THROW_ERROR(@3.loc, ERR_SQL_SYNTAX_ERROR, "INVALID ORDER");
                    YYABORT;
                }
            | select_clause_tail_head opt_sort_clause limit_clause limit_clause
                {
                    bison_finish_select_tail(yyscanner, $1);
                    OG_SRC_THROW_ERROR(@4.loc, ERR_SQL_SYNTAX_ERROR, "INVALID LIMIT");
                    YYABORT;
                }
            | select_clause_tail_head sort_clause set_operator select_clause
                {
                    bison_finish_select_tail(yyscanner, $1);
                    OG_SRC_THROW_ERROR(@3.loc, ERR_SQL_SYNTAX_ERROR,
                        "\"LIMIT\" clause or \"ORDER BY\" clause of "
                        "the subset should be placed inside the parentheses that enclose the SELECT");
                    YYABORT;
                }
            | select_clause_tail_head opt_sort_clause select_limit set_operator select_clause
                {
                    bison_finish_select_tail(yyscanner, $1);
                    OG_SRC_THROW_ERROR(@4.loc, ERR_SQL_SYNTAX_ERROR,
                        "\"LIMIT\" clause or \"ORDER BY\" clause of "
                        "the subset should be placed inside the parentheses that enclose the SELECT");
                    YYABORT;
                }
            | with_clause select_clause_tail_head sort_clause
                {
                    sql_select_t *select_ctx = $2;
                    bison_finish_select_tail(yyscanner, select_ctx);
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_withas_factor_t *factor = NULL;
                    if (select_ctx->withass == NULL && sql_create_list(stmt, &select_ctx->withass) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create withass failed");
                    }

                    for (uint32 i = 0; i < $1->count; i++) {
                        factor = (sql_withas_factor_t*)cm_galist_get($1, i);
                        factor->owner = select_ctx;
                        BISON_ABORT_IFERR(cm_galist_insert(select_ctx->withass, factor));
                    }
                    (void)obj_stack_pop(&og_yyget_extra(yyscanner)->core_yy_extra.withas_stack);

                    galist_t **sort_items = NULL;
                    if (select_ctx->root->type == SELECT_NODE_QUERY) {
                        sort_items = &select_ctx->first_query->sort_items;
                    } else {
                        sort_items = &select_ctx->sort_items;
                    }
                    if (cm_galist_copy(*sort_items, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse order by failed");
                    }
                    $$ = select_ctx;
                }
            | with_clause select_clause_tail_head opt_sort_clause opt_select_limit for_locking_clause
                {
                    sql_select_t *select_ctx = $2;
                    bison_finish_select_tail(yyscanner, select_ctx);
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_withas_factor_t *factor = NULL;
                    if (select_ctx->withass == NULL && sql_create_list(stmt, &select_ctx->withass) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create withass failed");
                    }

                    for (uint32 i = 0; i < $1->count; i++) {
                        factor = (sql_withas_factor_t*)cm_galist_get($1, i);
                        factor->owner = select_ctx;
                        BISON_ABORT_IFERR(cm_galist_insert(select_ctx->withass, factor));
                    }
                    (void)obj_stack_pop(&og_yyget_extra(yyscanner)->core_yy_extra.withas_stack);

                    galist_t **sort_items = NULL;
                    limit_item_t *limit = NULL;
                    if (select_ctx->root->type == SELECT_NODE_QUERY) {
                        sort_items = &select_ctx->first_query->sort_items;
                        limit = &select_ctx->first_query->limit;
                    } else {
                        sort_items = &select_ctx->sort_items;
                        limit = &select_ctx->limit;
                    }
                    if ($3 && cm_galist_copy(*sort_items, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse order by failed");
                    }
                    if ($4) {
                        BISON_ABORT_IFERR(bison_assign_select_limit(limit, $4));
                    }
                    select_ctx->for_update = OG_TRUE;
                    select_ctx->for_update_cols = $5->for_update_cols;
                    select_ctx->for_update_params = $5->for_update_params;
                    $$ = select_ctx;
                }
            | with_clause select_clause_tail_head opt_sort_clause select_limit
                {
                    sql_select_t *select_ctx = $2;
                    bison_finish_select_tail(yyscanner, select_ctx);
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_withas_factor_t *factor = NULL;
                    if (select_ctx->withass == NULL && sql_create_list(stmt, &select_ctx->withass) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create withass failed");
                    }

                    for (uint32 i = 0; i < $1->count; i++) {
                        factor = (sql_withas_factor_t*)cm_galist_get($1, i);
                        factor->owner = select_ctx;
                        BISON_ABORT_IFERR(cm_galist_insert(select_ctx->withass, factor));
                    }
                    (void)obj_stack_pop(&og_yyget_extra(yyscanner)->core_yy_extra.withas_stack);

                    galist_t **sort_items = NULL;
                    limit_item_t *limit = NULL;
                    if (select_ctx->root->type == SELECT_NODE_QUERY) {
                        sort_items = &select_ctx->first_query->sort_items;
                        limit = &select_ctx->first_query->limit;
                    } else {
                        sort_items = &select_ctx->sort_items;
                        limit = &select_ctx->limit;
                    }
                    if ($3 && cm_galist_copy(*sort_items, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse order by failed");
                    }
                    BISON_ABORT_IFERR(bison_assign_select_limit(limit, $4));
                    $$ = select_ctx;
                }
        ;

wait_integer:
            ICONST                              { $$ = $1; }
            | I64CONST                          { $$ = $1; }
        ;

wait_seconds:
            wait_integer
            | '+' wait_integer
                {
                    if (@2.offset != @1.offset + 1) {
                        OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "unsigned integer expected");
                        YYABORT;
                    }
                    $$ = $2;
                }
            | invalid_wait_number
                {
                    OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "unsigned integer expected");
                    YYABORT;
                }
        ;

/* FCONST also represents integer literals too large for I64CONST. */
invalid_wait_number:
            FCONST
            | '+' FCONST
        ;

opt_nowait_or_skip:
            NOWAIT                              { $$ = ROWMARK_NOWAIT; }
            | SKIP LOCKED                       { $$ = ROWMARK_SKIP_LOCKED; }
            | /* EMPTY */                       { $$ = ROWMARK_WAIT_BLOCK; }
        ;

columnref_list:
            columnref
                {
                    galist_t* e_list = NULL;
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &e_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create columnref list failed.");
                    }
                    if (cm_galist_insert(e_list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert columnref list failed.");
                    }
                    $$ = e_list;
                }
            | columnref_list ',' columnref
                {
                    galist_t* e_list = $1;
                    if (cm_galist_insert(e_list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert columnref list failed.");
                    }
                    $$ = e_list;
                }
        ;

locked_rels_list:
            OF_P columnref_list                        { $$ = $2; }
            | /* EMPTY */                       { $$ = NULL; }
        ;

for_locking_head:
            FOR UPDATE locked_rels_list
                {
                    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
                    if (extra->raw_parse.in_view_query) {
                        OG_SRC_THROW_ERROR(@1.loc, ERR_FOR_UPDATE_NOT_ALLOWED);
                        YYABORT;
                    }
                    extra->raw_parse.for_update_loc = @1.loc;
                    for_update_clause *for_update = NULL;
                    if (sql_alloc_mem(extra->core_yy_extra.stmt->context,
                        sizeof(for_update_clause), (void **)&for_update) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    for_update->for_update_cols = $3;
                    $$ = for_update;
                }
        ;

for_locking_clause:
            for_locking_head WAIT wait_seconds
                {
                    if ($3 > OG_MAX_UINT32) {
                        OG_SRC_THROW_ERROR(@3.loc, ERR_SQL_SYNTAX_ERROR, "unsigned integer expected");
                        YYABORT;
                    }
                    $1->for_update_params.type = ROWMARK_WAIT_SECOND;
                    $1->for_update_params.wait_seconds = (uint32)$3;
                    $$ = $1;
                }
            | for_locking_head opt_nowait_or_skip
                {
                    $1->for_update_params.type = $2;
                    $$ = $1;
                }
        ;

select_limit:
            limit_clause                            { $$ = $1; }
            | offset_clause                         { $$ = $1; }
/*$$include "gram-dialect-select-limit.y"*/
        ;

opt_select_limit:
            select_limit                            { $$ = $1; }
            | /* EMPTY */                           { $$ = NULL; }
        ;

select_clause:
            simple_select                           { $$ = $1; }
            | select_with_parens                    { $$ = $1; }
        ;

select_clause_tail_head:
            select_clause
                {
                    sql_select_t *select_ctx = $1;
                    if (select_ctx->root->type == SELECT_NODE_QUERY) {
                        sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                        BISON_ABORT_IFERR(SQL_SSA_PUSH(stmt, &select_ctx->first_query->ssa));
                    }
                    $$ = select_ctx;
                }
        ;

opt_found_rows:
            SQL_CALC_FOUND_ROWS                     { $$ = true; }
            | /* EMPTY */          %prec UMINUS     { $$ = false; }
        ;

opt_distinct:
            DISTINCT                                { $$ = true; }
            | /* EMPTY */                           { $$ = false; }
        ;

pivot_in_list:
            pivot_in_list_element
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | pivot_in_list ',' pivot_in_list_element
                {
                    galist_t* list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert target list failed.");
                    }
                    $$ = list;
                }
        ;

pivot_in_item_list:
            pivot_in_item
                {
                    $$ = $1;
                }
            | pivot_in_item_list ',' pivot_in_item
                {
                    expr_with_alias *pivot_expr = $1;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    char temp_str[OG_MAX_NAME_LEN] = { 0 };
                    text_t tmp_alias;
                    tmp_alias.str = temp_str;
                    tmp_alias.len = 0;

                    (sql_expr_list_last(pivot_expr->expr))->next = $3->expr;
                    if (cm_text_copy(&tmp_alias, OG_MAX_NAME_LEN, &pivot_expr->alias) != OG_SUCCESS) {
                        parser_abort_or_yyerror("cm_text_copy failed");
                    }
                    char *pos = tmp_alias.str + tmp_alias.len;
                    if (tmp_alias.len != 0 && tmp_alias.len < OG_MAX_NAME_LEN) {
                        *pos++ = '_';
                        tmp_alias.len++;
                    }

                    text_t to_be_added = $3->alias;
                    to_be_added.len = MIN(OG_MAX_NAME_LEN - tmp_alias.len, to_be_added.len);
                    if (to_be_added.len > 0) {
                        errno_t ret = memcpy_sp(pos, OG_MAX_NAME_LEN - tmp_alias.len, to_be_added.str, to_be_added.len);
                        if (ret != EOK) {
                            parser_yyerror("memcpy failed");
                        }
                        tmp_alias.len = MIN(tmp_alias.len + to_be_added.len, OG_MAX_NAME_LEN);
                    }
                    if (sql_copy_text(stmt->context, &tmp_alias, &pivot_expr->alias) != OG_SUCCESS) {
                        parser_abort_or_yyerror("sql_copy_text failed");
                    }
                    $$ = pivot_expr;
                }
        ;

pivot_in_item:
            a_expr    %prec UMINUS
            {
                expr_with_alias *pivot_expr = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(expr_with_alias), (void **)&pivot_expr) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                pivot_expr->expr = $1;
                pivot_expr->alias.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @1.offset;
                pivot_expr->alias.len = yylloc.offset == @1.offset ? strlen(pivot_expr->alias.str) : yylloc.offset - @1.offset;
                $$ = pivot_expr;
            }
        ;

pivot_in_list_element:
            '(' pivot_in_item_list ')' AS ColLabel
                {
                    expr_with_alias *pivot_expr = $2;
                    text_t alias;
                    alias.str = $5;
                    alias.len = strlen($5);

                    if (sql_copy_name(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, &alias, &pivot_expr->alias) != OG_SUCCESS) {
                        parser_abort_or_yyerror("sql_copy_name failed");
                    }
                    $$ = pivot_expr;
                }
            | '(' pivot_in_item_list ')' IDENT
                {
                    expr_with_alias *pivot_expr = $2;
                    text_t alias;
                    alias.str = $4;
                    alias.len = strlen($4);

                    if (sql_copy_name(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, &alias, &pivot_expr->alias) != OG_SUCCESS) {
                        parser_abort_or_yyerror("sql_copy_name failed");
                    }
                    $$ = pivot_expr;
                }
            | '(' pivot_in_item_list ')'
                {
                    $$ = $2;
                }
        ;

unpivot_in_list:
            unpivot_in_list_element
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | unpivot_in_list ',' unpivot_in_list_element
                {
                    galist_t* list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert target list failed.");
                    }
                    $$ = list;
                }

unpivot_in_list_element:
            '(' pivot_in_item_list ')' AS implicit_row
                {
                    expr_with_as_expr *unpivot_expr_with_as = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(expr_with_as_expr), (void **)&unpivot_expr_with_as) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    unpivot_expr_with_as->expr_alias = $2;
                    unpivot_expr_with_as->as_expr = $5;
                    $$ = unpivot_expr_with_as;
                }
            | '(' pivot_in_item_list ')' AS expr_with_select
                {
                    expr_with_as_expr *unpivot_expr_with_as = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(expr_with_as_expr), (void **)&unpivot_expr_with_as) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    unpivot_expr_with_as->expr_alias = $2;
                    unpivot_expr_with_as->as_expr = $5;
                    $$ = unpivot_expr_with_as;
                }
            | '(' pivot_in_item_list ')'
                {
                    expr_with_as_expr *unpivot_expr_with_as = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(expr_with_as_expr), (void **)&unpivot_expr_with_as) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    unpivot_expr_with_as->expr_alias = $2;
                    $$ = unpivot_expr_with_as;
                }
            | pivot_in_item AS expr_with_select
                {
                    expr_with_as_expr *unpivot_expr_with_as = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(expr_with_as_expr), (void **)&unpivot_expr_with_as) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    unpivot_expr_with_as->expr_alias = $1;
                    unpivot_expr_with_as->as_expr = $3;
                    $$ = unpivot_expr_with_as;
                }
            | pivot_in_item
                {
                    expr_with_as_expr *unpivot_expr_with_as = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(expr_with_as_expr), (void **)&unpivot_expr_with_as) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    unpivot_expr_with_as->expr_alias = $1;
                    $$ = unpivot_expr_with_as;
                }
        ;

/* Give each PIVOT its own SSA before parsing its aggregate arguments. */
pivot_clause:
            PIVOT_TOK select_scope target_list FOR expr_list_with_select IN_P '(' target_list ')' ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    bison_pop_pending_ssa(yyscanner);
                    BISON_ABORT_IFERR(bison_create_pivot_clause(stmt, @1.loc, PIVOT_TYPE, $2, &$$));
                    pivot_items_t *pivot_items = $$->items;
                    if (sql_parse_pivot_aggr_list($3, &pivot_items->aggr_expr, pivot_items->aggr_alias, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse pivot aggr list failed");
                    }
                    pivot_items->for_expr = $5;
                    if (sql_parse_pivot_aggr_list($8, &pivot_items->in_expr, pivot_items->alias, OG_TRUE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse pivot in list failed");
                    }
                }
            | PIVOT_TOK select_scope target_list FOR '(' multi_expr_list ')' IN_P '(' pivot_in_list ')' ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    bison_pop_pending_ssa(yyscanner);
                    BISON_ABORT_IFERR(bison_create_pivot_clause(stmt, @1.loc, PIVOT_TYPE, $2, &$$));
                    pivot_items_t *pivot_items = $$->items;
                    if (sql_parse_pivot_aggr_list($3, &pivot_items->aggr_expr, pivot_items->aggr_alias, OG_FALSE)  != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse pivot aggr list failed");
                    }
                    pivot_items->for_expr = $6;
                    if (sql_parse_pivot_in_list(pivot_items, $10) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse pivot in list failed");
                    }
                }
            | unpivot_include_or_exclude_nulls expr_list_with_paren FOR expr_list_with_paren IN_P '(' unpivot_in_list ')' ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(bison_create_pivot_clause(stmt, @1.loc, UNPIVOT_TYPE, NULL, &$$));
                    pivot_items_t *pivot_items = $$->items;

                    pivot_items->include_nulls = $1;

                    if (sql_parse_unpivot_data_rs(stmt, pivot_items->unpivot_data_rs, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse unpivot unpivot_data_rs failed");
                    }

                    if (sql_parse_unpivot_data_rs(stmt, pivot_items->unpivot_alias_rs, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse unpivot unpivot_alias_rs failed");
                    }

                    if (sql_parse_unpivot_in_list(stmt, pivot_items, $7) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse unpivot in list failed");
                    }
                }
        ;

unpivot_include_or_exclude_nulls:
            UNPIVOT_INC NULLS_P '('                 { $$ = true; }
            | UNPIVOT_EXC NULLS_P '('               { $$ = false; }
            | UNPIVOT_TOK                           { $$ = false; }
        ;

expr_list_with_paren:
            a_expr                      { $$ = $1; }
            | '(' multi_expr_list ')'   { $$ = $2; }
        ;

pivot_clause_list:
            pivot_clause
                {
                    galist_t *pivot_list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &pivot_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create expr list failed.");
                    }
                    BISON_ABORT_IFERR(cm_galist_insert(pivot_list, $1));
                    $$ = pivot_list;
                }
            | pivot_clause_list pivot_clause
                {
                    galist_t *pivot_list = $1;
                    BISON_ABORT_IFERR(cm_galist_insert(pivot_list, $2));
                    $$ = pivot_list;
                }
        ;

select_pivot_clause:
            pivot_clause_list                   { $$ = $1; }
            | /* EMPTY */                       { $$ = NULL; }
        ;

expr_or_implicit_row_list:
            expr_or_implicit_row
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | expr_or_implicit_row_list ',' expr_or_implicit_row
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
        ;

expr_or_implicit_row:
            a_expr                              { $$ = $1; }
            | implicit_row                      { $$ = $1; }
        ;

cube_clause:
            CUBE '(' expr_or_implicit_row_list ')'
                {
                    galist_t *group_sets = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &group_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (sql_extract_group_cube(og_yyget_extra(yyscanner)->core_yy_extra.stmt, $3, group_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("extract group cube failed.");
                    }
                    $$ = group_sets;
                }
        ;

rollup_clause:
            ROLLUP '(' expr_or_implicit_row_list ')'
                {
                    galist_t *group_sets = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &group_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (sql_extract_group_rollup(og_yyget_extra(yyscanner)->core_yy_extra.stmt, $3, group_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("extract group cube failed.");
                    }
                    $$ = group_sets;
                }
        ;

group_sets_item:
            a_expr
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *group_sets = NULL;
                    group_set_t *group_set = NULL;

                    if (sql_create_list(stmt, &group_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_new(group_sets, sizeof(group_set_t), (void **)&group_set) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new group_set_t failed.");
                    }
                    if (sql_create_list(stmt, &group_set->items) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(group_set->items, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = group_sets;
                }
            | '(' expr_list ',' a_expr ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *group_sets = NULL;
                    group_set_t *group_set = NULL;

                    if (sql_create_list(stmt, &group_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_new(group_sets, sizeof(group_set_t), (void **)&group_set) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new group_set_t failed.");
                    }
                    group_set->items = $2;
                    if (cm_galist_insert(group_set->items, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = group_sets;
                }
            | cube_clause                           { $$ = $1; }
            | rollup_clause                         { $$ = $1; }
            | '(' ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *group_sets = NULL;
                    group_set_t *group_set = NULL;

                    if (sql_create_list(stmt, &group_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_new(group_sets, sizeof(group_set_t), (void **)&group_set) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new group_set_t failed.");
                    }
                    if (sql_create_list(stmt, &group_set->items) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    $$ = group_sets;
                }
        ;

group_sets_list:
            group_sets_item                                   { $$ = $1; }
            | group_sets_list ',' group_sets_item
                {
                    galist_t *list = $1;
                    if (cm_galist_copy(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy list failed");
                    }
                    $$ = list;
                }
        ;

grouping_sets_clause:
            GROUPING_P SETS '(' group_sets_list ')'
                {
                    $$ = $4;
                }
        ;

group_by_cartesian_item:
            grouping_sets_clause                        { $$ = $1; }
            | cube_clause                               { $$ = $1; }
            | rollup_clause                             { $$ = $1; }
        ;

group_by_list:
            /* Finish a parenthesized expression before reducing the group list. */
            a_expr      %prec IDENT
                {
                    galist_t *group_sets = NULL;
                    group_set_t *group_set = NULL;
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &group_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_new(group_sets, sizeof(group_set_t), (void **)&group_set) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new group_set_t failed.");
                    }
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &group_set->items) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create group_set items failed.");
                    }
                    if (cm_galist_insert(group_set->items, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = group_sets;
                }
            | group_by_cartesian_item
                {
                    $$ = $1;
                }
            | group_by_list ',' a_expr
                {
                    galist_t *group_sets = $1;
                    group_set_t *group_set = NULL;

                    for (uint32 i = 0; i < group_sets->count; i++) {
                        group_set = (group_set_t *)cm_galist_get(group_sets, i);
                        if (cm_galist_insert(group_set->items, $3) != OG_SUCCESS) {
                            parser_abort_or_yyerror("insert group_sets failed.");
                        }
                    }
                    $$ = group_sets;
                }
            | group_by_list ',' group_by_cartesian_item
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *new_grp_sets = NULL;
                    galist_t *group_sets = $1;
                    group_set_t *group_set = NULL;

                    if (sql_create_temp_list(stmt, &new_grp_sets) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }

                    for (uint32 i = 0; i < $3->count; i++) {
                        group_set = (group_set_t *)cm_galist_get($3, i);
                        if (sql_cartesin_one_group_set(stmt, group_sets, group_set, new_grp_sets) != OG_SUCCESS) {
                            parser_abort_or_yyerror("cartesin group set failed.");
                        }
                    }
                    $$ = new_grp_sets;
                }
        ;

group_clause:
            GROUP_P BY group_by_list                        { $$ = $3; }
            | GROUP_P BY '(' group_by_list ')'              { $$ = $4; }
            | /* EMPTY */                                   { $$ = NULL; }
        ;

having_clause:
            HAVING cond_tree_expr                           { $$ = $2; }
            | /* EMPTY */                                   { $$ = NULL; }
        ;

select_scope:
            /* EMPTY */
                {
                    if (og_yyget_extra(yyscanner)->core_yy_extra.in_limit_expr) {
                        parser_yyerror("subquery is not allowed in a row limit expression");
                    }
                    $$ = bison_push_pending_ssa(yyscanner);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("create pending subselect scope failed");
                    }
                }
        ;

simple_select:
        SELECT select_scope hint_string opt_found_rows opt_distinct opt_target_list from_clause
        select_pivot_clause where_clause start_with_clause group_clause having_clause
        opt_siblings_clause
            {
                sql_select_t *select_ctx = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_build_select_context(stmt, &select_ctx, $6, $7, @1.loc, @7.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("build select context failed");
                }
                if ($3) {
                    og_get_hint_info(stmt, $3, &select_ctx->first_query->hint_info);
                }
                select_ctx->calc_found_rows = select_ctx->first_query->calc_found_rows = $4;
                select_ctx->first_query->has_distinct = $5;

                if (bison_apply_pivot_list(stmt, NULL, select_ctx->first_query, $8) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create pivot subselect failed");
                }

                select_ctx->first_query->cond = $9;

                if ($10) {
                    select_ctx->first_query->start_with_cond = $10->start_with_cond;
                    select_ctx->first_query->connect_by_cond = $10->connect_by_cond;
                    select_ctx->first_query->connect_by_nocycle = $10->connect_by_nocycle;
                }
                if ($11 && cm_galist_copy(select_ctx->first_query->group_sets, $11) != OG_SUCCESS) {
                    parser_abort_or_yyerror("parse group by failed");
                }
                select_ctx->first_query->having_cond = $12;
                if ($13) {
                    if (select_ctx->first_query->connect_by_cond == NULL ||
                        select_ctx->first_query->group_sets->count > 0 ||
                        select_ctx->first_query->having_cond != NULL) {
                        OG_SRC_THROW_ERROR(@13.loc, ERR_SQL_SYNTAX_ERROR, "ORDER SIBLINGS BY clause not allowed here.");
                        YYABORT;
                    }
                    select_ctx->first_query->order_siblings = OG_TRUE;
                    BISON_ABORT_IFERR(cm_galist_copy(select_ctx->first_query->sort_items, $13));
                }
                if (attach_pending_subselects_to_query(select_ctx->first_query, $2) != OG_SUCCESS) {
                    parser_abort_or_yyerror("attach subselects failed");
                }
                bison_pop_pending_ssa(yyscanner);
                $$ = select_ctx;
            }
        | select_clause UNION opt_all select_clause
            {
                sql_select_t *select_ctx = NULL;
                if (sql_build_set_select_context(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &select_ctx,
                    $1, $4, $3 ? SELECT_NODE_UNION_ALL : SELECT_NODE_UNION) != OG_SUCCESS) {
                    parser_abort_or_yyerror("build set query failed");
                }
                $$ = select_ctx;
            }
        | select_clause INTERSECT_P opt_all_distinct select_clause
            {
                sql_select_t *select_ctx = NULL;
                if (sql_build_set_select_context(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &select_ctx,
                    $1, $4, $3 ? SELECT_NODE_INTERSECT_ALL : SELECT_NODE_INTERSECT) != OG_SUCCESS) {
                    parser_abort_or_yyerror("build set query failed");
                }
                $$ = select_ctx;
            }
        | select_clause EXCEPT opt_all_distinct select_clause
            {
                sql_select_t *select_ctx = NULL;
                if (sql_build_set_select_context(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &select_ctx,
                    $1, $4, $3 ? SELECT_NODE_EXCEPT_ALL : SELECT_NODE_EXCEPT) != OG_SUCCESS) {
                    parser_abort_or_yyerror("build set query failed");
                }
                $$ = select_ctx;
            }
        | select_clause MINUS_P select_clause
            {
                sql_select_t *select_ctx = NULL;
                if (sql_build_set_select_context(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &select_ctx,
                    $1, $3, SELECT_NODE_MINUS) != OG_SUCCESS) {
                    parser_abort_or_yyerror("build set query failed");
                }
                $$ = select_ctx;
            }
    ;

opt_all:
            ALL                         { $$ = true; }
            | /* EMPTY */               { $$ = false; }

opt_all_distinct:
            opt_all                     { $$ = $1; }
            | DISTINCT                  { $$ = false; }
        ;

set_operator:
            UNION opt_all
            | INTERSECT_P opt_all_distinct
            | EXCEPT opt_all_distinct
            | MINUS_P
        ;

opt_nocycle:
            NOCYCLE                     { $$ = true; }
            | /* EMPTY */               { $$ = false; }
        ;

start_with_clause:
            START_WITH cond_tree_expr CONNECT_BY opt_nocycle cond_tree_expr
                {
                    swcb_clause *swcb = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(swcb_clause), (void **)&swcb) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    swcb->start_with_cond = $2;
                    swcb->connect_by_cond = $5;
                    swcb->connect_by_nocycle = $4;
                    $$ = swcb;
                }
            | CONNECT_BY opt_nocycle cond_tree_expr START_WITH cond_tree_expr
                {
                    swcb_clause *swcb = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(swcb_clause), (void **)&swcb) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    swcb->start_with_cond = $5;
                    swcb->connect_by_cond = $3;
                    swcb->connect_by_nocycle = $2;
                    $$ = swcb;
                }
            | CONNECT_BY opt_nocycle cond_tree_expr
                {
                    swcb_clause *swcb = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(swcb_clause), (void **)&swcb) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    swcb->connect_by_cond = $3;
                    swcb->connect_by_nocycle = $2;
                    $$ = swcb;
                }
            | /* EMPTY */
                {
                    $$ = NULL;
                }
        ;

cond_tree_expr:     cond_node
                    {
                        cond_tree_t *cond = NULL;
                        sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                        if (sql_create_cond_tree(stmt->context, &cond) != OG_SUCCESS) {
                            parser_abort_or_yyerror("alloc cond tree failed");
                        }
                        sql_add_cond_node(cond, $1);
                        $$ = cond;
                    }
            ;

cond_node:
            a_expr %prec UMINUS
            {
                cond_node_t *node = NULL;
                if (sql_expr_tree_to_cond_node(og_yyget_extra(yyscanner)->core_yy_extra.stmt, $1, &node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("transform expr tree to cond node failed");
                }
                $$ = node;
            }
            | '(' cond_node ')'
            {
                $$ = $2;
            }
            | NOT cond_node
            {
                cond_node_t *node = $2;
                if (sql_conver_not_node(og_yyget_extra(yyscanner)->core_yy_extra.stmt, node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("convert not cond failed");
                }
                $$ = node;
            }
            | cond_node AND cond_node
            {
                BISON_ABORT_IFERR(bison_make_logic_cond(yyscanner, COND_NODE_AND, $1, $3, &$$));
            }
            | cond_node OR cond_node
            {
                BISON_ABORT_IFERR(bison_make_logic_cond(yyscanner, COND_NODE_OR, $1, $3, &$$));
            }
            | expr_with_select '=' expr_with_select
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_EQUAL;
                node->cmp->left = $1;
                node->cmp->right = $3;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | expr_with_select '>' expr_with_select
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_GREAT;
                node->cmp->left = $1;
                node->cmp->right = $3;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | expr_with_select '<' expr_with_select
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_LESS;
                node->cmp->left = $1;
                node->cmp->right = $3;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | expr_with_select CmpOp expr_with_select
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                if (strcmp($2, "<>") == 0) {
                    node->cmp->type = CMP_TYPE_NOT_EQUAL;
                } else if (strcmp($2, ">=") == 0) {
                    node->cmp->type = CMP_TYPE_GREAT_EQUAL;
                } else if (strcmp($2, "<=") == 0) {
                    node->cmp->type = CMP_TYPE_LESS_EQUAL;
                } else if (strcmp($2, "<=>") == 0) {
                    node->cmp->type = CMP_TYPE_NULL_CMP_OP;
                }

                node->cmp->left = $1;
                node->cmp->right = $3;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | parenthesized_oper_expr '=' expr_with_select
            {
                cond_node_t *node = bison_make_compare_cond(yyscanner, $1, $3, CMP_TYPE_EQUAL, @2.loc);
                if (node == NULL) {
                    parser_abort_or_yyerror("init compare cond failed");
                }
                $$ = node;
            }
            | parenthesized_oper_expr '>' expr_with_select
            {
                cond_node_t *node = bison_make_compare_cond(yyscanner, $1, $3, CMP_TYPE_GREAT, @2.loc);
                if (node == NULL) {
                    parser_abort_or_yyerror("init compare cond failed");
                }
                $$ = node;
            }
            | parenthesized_oper_expr '<' expr_with_select
            {
                cond_node_t *node = bison_make_compare_cond(yyscanner, $1, $3, CMP_TYPE_LESS, @2.loc);
                if (node == NULL) {
                    parser_abort_or_yyerror("init compare cond failed");
                }
                $$ = node;
            }
            | parenthesized_oper_expr CmpOp expr_with_select
            {
                cond_node_t *node = bison_make_compare_cond(yyscanner, $1, $3,
                    bison_cmpop_to_cmp_type($2), @2.loc);
                if (node == NULL) {
                    parser_abort_or_yyerror("init compare cond failed");
                }
                $$ = node;
            }
            | parenthesized_oper_expr quantified_compare_op select_with_parens
            {
                $$ = bison_make_in_select_cond(yyscanner, $1, $3, $2, @3.loc);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("init quantified comparison failed");
                }
            }
            | parenthesized_oper_expr quantified_compare_op '(' expr_list_with_select ')'
            {
                $$ = bison_make_in_list_cond(yyscanner, $1, $4, $2);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("init quantified comparison failed");
                }
            }
            | expr_with_select '=' sub_type select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = $3 ? CMP_TYPE_EQUAL_ANY : CMP_TYPE_EQUAL_ALL;
                node->cmp->left = $1;
                if (sql_create_select_expr(stmt, &node->cmp->right, $4, bison_current_pending_ssa(yyscanner),
                    @4.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
            | expr_with_select '=' sub_type '(' expr_list_with_select ')'
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = $3 ? CMP_TYPE_EQUAL_ANY : CMP_TYPE_EQUAL_ALL;
                node->cmp->left = $1;
                node->cmp->right = $5;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_compare_expr_list(node->cmp->right);
                $$ = node;
            }
            | expr_with_select '>' sub_type select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = $3 ? CMP_TYPE_GREAT_ANY : CMP_TYPE_GREAT_ALL;
                node->cmp->left = $1;
                if (sql_create_select_expr(stmt, &node->cmp->right, $4, bison_current_pending_ssa(yyscanner),
                    @4.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
            | expr_with_select '>' sub_type '(' expr_list_with_select ')'
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = $3 ? CMP_TYPE_GREAT_ANY : CMP_TYPE_GREAT_ALL;
                node->cmp->left = $1;
                node->cmp->right = $5;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_compare_expr_list(node->cmp->right);
                $$ = node;
            }
            | expr_with_select '<' sub_type select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = $3 ? CMP_TYPE_LESS_ANY : CMP_TYPE_LESS_ALL;
                node->cmp->left = $1;
                if (sql_create_select_expr(stmt, &node->cmp->right, $4, bison_current_pending_ssa(yyscanner),
                    @4.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
            | expr_with_select '<' sub_type '(' expr_list_with_select ')'
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = $3 ? CMP_TYPE_LESS_ANY : CMP_TYPE_LESS_ALL;
                node->cmp->left = $1;
                node->cmp->right = $5;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_compare_expr_list(node->cmp->right);
                $$ = node;
            }
            | expr_with_select CmpOp sub_type select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                if (strcmp($2, "<>") == 0) {
                    node->cmp->type = $3 ? CMP_TYPE_NOT_EQUAL_ANY : CMP_TYPE_NOT_EQUAL_ALL;
                } else if (strcmp($2, ">=") == 0) {
                    node->cmp->type = $3 ? CMP_TYPE_GREAT_EQUAL_ANY : CMP_TYPE_GREAT_EQUAL_ALL;
                } else if (strcmp($2, "<=") == 0) {
                    node->cmp->type = $3 ? CMP_TYPE_LESS_EQUAL_ANY : CMP_TYPE_LESS_EQUAL_ALL;
                } else if (strcmp($2, "<=>") == 0) {
                    node->cmp->type = CMP_TYPE_NULL_CMP_OP;
                }

                node->cmp->left = $1;
                if (sql_create_select_expr(stmt, &node->cmp->right, $4, bison_current_pending_ssa(yyscanner),
                    @4.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
            | expr_with_select CmpOp sub_type '(' expr_list_with_select ')'
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                if (strcmp($2, "<>") == 0) {
                    node->cmp->type = $3 ? CMP_TYPE_NOT_EQUAL_ANY : CMP_TYPE_NOT_EQUAL_ALL;
                } else if (strcmp($2, ">=") == 0) {
                    node->cmp->type = $3 ? CMP_TYPE_GREAT_EQUAL_ANY : CMP_TYPE_GREAT_EQUAL_ALL;
                } else if (strcmp($2, "<=") == 0) {
                    node->cmp->type = $3 ? CMP_TYPE_LESS_EQUAL_ANY : CMP_TYPE_LESS_EQUAL_ALL;
                } else if (strcmp($2, "<=>") == 0) {
                    node->cmp->type = CMP_TYPE_NULL_CMP_OP;
                }

                node->cmp->left = $1;
                node->cmp->right = $5;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_compare_expr_list(node->cmp->right);
                $$ = node;
            }
            | expr_with_select IN_P select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_IN;
                node->cmp->left = $1;
                if (sql_create_select_expr(stmt, &node->cmp->right, $3, bison_current_pending_ssa(yyscanner),
                    @3.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
            | parenthesized_oper_expr IN_P select_with_parens
            {
                cond_node_t *node = bison_make_in_select_cond(yyscanner, $1, $3, CMP_TYPE_IN, @3.loc);
                if (node == NULL) {
                    parser_abort_or_yyerror("init in cond failed");
                }
                $$ = node;
            }
            | parenthesized_oper_expr IN_P '(' expr_list_with_select ')'
            {
                cond_node_t *node = bison_make_in_list_cond(yyscanner, $1, $4, CMP_TYPE_IN);
                if (node == NULL) {
                    parser_abort_or_yyerror("init in cond failed");
                }
                $$ = node;
            }
            | expr_with_select IN_P '(' expr_list_with_select ')'
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_IN;
                node->cmp->left = $1;
                node->cmp->right = $4;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_compare_expr_list(node->cmp->right);
                $$ = node;
            }
            | implicit_row IN_P select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_IN;
                node->cmp->left = $1;
                if (sql_create_select_expr(stmt, &node->cmp->right, $3, bison_current_pending_ssa(yyscanner),
                    @3.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
            | implicit_row IN_P '(' expr_list_with_select_rows ')'
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_IN;
                node->cmp->left = $1;
                if (!check_in_rows_match($4, sql_expr_list_len($1), &node->cmp->right)) {
                    parser_yyerror("not enough values");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_compare_expr_list(node->cmp->right);
                $$ = node;
            }
            | expr_with_select NOT IN_P select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_NOT_IN;
                node->cmp->left = $1;
                if (sql_create_select_expr(stmt, &node->cmp->right, $4, bison_current_pending_ssa(yyscanner),
                    @4.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
            | parenthesized_oper_expr NOT IN_P select_with_parens
            {
                cond_node_t *node = bison_make_in_select_cond(yyscanner, $1, $4, CMP_TYPE_NOT_IN, @4.loc);
                if (node == NULL) {
                    parser_abort_or_yyerror("init not in cond failed");
                }
                $$ = node;
            }
            | parenthesized_oper_expr NOT IN_P '(' expr_list_with_select ')'
            {
                cond_node_t *node = bison_make_in_list_cond(yyscanner, $1, $5, CMP_TYPE_NOT_IN);
                if (node == NULL) {
                    parser_abort_or_yyerror("init not in cond failed");
                }
                $$ = node;
            }
            | expr_with_select NOT IN_P '(' expr_list_with_select ')'
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_NOT_IN;
                node->cmp->left = $1;
                node->cmp->right = $5;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_compare_expr_list(node->cmp->right);
                $$ = node;
            }
            | implicit_row NOT IN_P select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_NOT_IN;
                node->cmp->left = $1;
                if (sql_create_select_expr(stmt, &node->cmp->right, $4, bison_current_pending_ssa(yyscanner),
                    @4.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
            | implicit_row NOT IN_P '(' expr_list_with_select_rows ')'
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_NOT_IN;
                node->cmp->left = $1;
                if (!check_in_rows_match($5, sql_expr_list_len($1), &node->cmp->right)) {
                    parser_yyerror("not enough values");
                }
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_compare_expr_list(node->cmp->right);
                $$ = node;
            }
            | expr_with_select IS NULL_P
            {
                $$ = bison_make_null_cond(yyscanner, $1, CMP_TYPE_IS_NULL);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("alloc null condition failed");
                }
            }
            | expr_with_select IS NOT NULL_P
            {
                $$ = bison_make_null_cond(yyscanner, $1, CMP_TYPE_IS_NOT_NULL);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("alloc null condition failed");
                }
            }
            | parenthesized_oper_expr IS NULL_P
            {
                $$ = bison_make_null_cond(yyscanner, $1, CMP_TYPE_IS_NULL);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("alloc null condition failed");
                }
            }
            | parenthesized_oper_expr IS NOT NULL_P
            {
                $$ = bison_make_null_cond(yyscanner, $1, CMP_TYPE_IS_NOT_NULL);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("alloc null condition failed");
                }
            }
            | expr_with_select IS JSON
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_IS_JSON;
                node->cmp->left = $1;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                $$ = node;
            }
            | expr_with_select IS NOT JSON
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_IS_NOT_JSON;
                node->cmp->left = $1;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                $$ = node;
            }
            | expr_with_select LIKE expr_with_select opt_escape
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_LIKE;
                node->cmp->left = $1;
                node->cmp->right = $3;
                node->cmp->right->next = $4;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | expr_with_select NOT LIKE expr_with_select opt_escape
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_NOT_LIKE;
                node->cmp->left = $1;
                node->cmp->right = $4;
                node->cmp->right->next = $5;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | parenthesized_oper_expr LIKE expr_with_select opt_escape
            {
                cond_node_t *node = bison_make_compare_cond(yyscanner, $1, $3, CMP_TYPE_LIKE, @2.loc);
                if (node == NULL) {
                    parser_abort_or_yyerror("init like cond failed");
                }
                node->cmp->right->next = $4;
                $$ = node;
            }
            | parenthesized_oper_expr NOT LIKE expr_with_select opt_escape
            {
                cond_node_t *node = bison_make_compare_cond(yyscanner, $1, $4, CMP_TYPE_NOT_LIKE, @3.loc);
                if (node == NULL) {
                    parser_abort_or_yyerror("init not like cond failed");
                }
                node->cmp->right->next = $5;
                $$ = node;
            }
            | expr_with_select REGEXP expr_with_select
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_REGEXP;
                node->cmp->left = $1;
                node->cmp->right = $3;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | expr_with_select NOT REGEXP expr_with_select
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_NOT_REGEXP;
                node->cmp->left = $1;
                node->cmp->right = $4;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | expr_with_select BETWEEN expr_with_select AND expr_with_select
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_BETWEEN;
                node->cmp->left = $1;
                node->cmp->right = $3;
                node->cmp->right->next = $5;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | parenthesized_oper_expr BETWEEN expr_with_select AND expr_with_select
            {
                $3->next = $5;
                $$ = bison_make_compare_cond(yyscanner, $1, $3, CMP_TYPE_BETWEEN, @2.loc);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("init between cond failed");
                }
            }
            | expr_with_select NOT BETWEEN expr_with_select AND expr_with_select
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_NOT_BETWEEN;
                node->cmp->left = $1;
                node->cmp->right = $4;
                node->cmp->right->next = $6;
                fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
                fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
                $$ = node;
            }
            | parenthesized_oper_expr NOT BETWEEN expr_with_select AND expr_with_select
            {
                $4->next = $6;
                $$ = bison_make_compare_cond(yyscanner, $1, $4, CMP_TYPE_NOT_BETWEEN, @3.loc);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("init not between cond failed");
                }
            }
            | EXISTS select_with_parens
            {
                cond_node_t *node = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cond node failed");
                }
                node->type = COND_NODE_COMPARE;
                if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc cmp node failed");
                }
                node->cmp->type = CMP_TYPE_EXISTS;
                if (sql_create_select_expr(stmt, &node->cmp->right, $2, bison_current_pending_ssa(yyscanner),
                    @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init select expr failed");
                }
                fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
                $$ = node;
            }
        ;

quantified_compare_op:
            '=' sub_type    { $$ = $2 ? CMP_TYPE_EQUAL_ANY : CMP_TYPE_EQUAL_ALL; }
            | '>' sub_type  { $$ = $2 ? CMP_TYPE_GREAT_ANY : CMP_TYPE_GREAT_ALL; }
            | '<' sub_type  { $$ = $2 ? CMP_TYPE_LESS_ANY : CMP_TYPE_LESS_ALL; }
            | CmpOp sub_type
            {
                if (strcmp($1, "<>") == 0) {
                    $$ = $2 ? CMP_TYPE_NOT_EQUAL_ANY : CMP_TYPE_NOT_EQUAL_ALL;
                } else if (strcmp($1, ">=") == 0) {
                    $$ = $2 ? CMP_TYPE_GREAT_EQUAL_ANY : CMP_TYPE_GREAT_EQUAL_ALL;
                } else if (strcmp($1, "<=") == 0) {
                    $$ = $2 ? CMP_TYPE_LESS_EQUAL_ANY : CMP_TYPE_LESS_EQUAL_ALL;
                } else {
                    OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "invalid quantified comparison operator");
                    YYABORT;
                }
            }
        ;

sub_type:   ANY                                     { $$ = true; }
            | SOME                                  { $$ = true; }
            | ALL                                   { $$ = false; }
        ;

implicit_row:	'(' expr_list_with_select ',' expr_with_select ')'
            {
                expr_tree_t *expr = $2;
                expr_tree_t **temp = &expr->next;
                while (*temp != NULL) {
                    temp = &(*temp)->next;
                }
                *temp = $4;
                $$ = expr;
            }
        ;

parenthesized_bare_expr:
            '(' cond_node ')'
            {
                $$ = bison_cond_node_to_bare_expr($2);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("invalid parenthesized expression");
                }
            }
        ;

parenthesized_oper_expr:
            parenthesized_bare_expr                      { $$ = $1; }
            /* Keep continuations here so normal operator precedence can reduce the left expression. */
            | parenthesized_oper_expr '+' a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_ADD, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr '-' a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_SUB, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr '*' a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_MUL, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr '/' a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_DIV, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr '%' a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_MOD, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr OPER_CAT a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_CAT, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr '|' a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_BITOR, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr '^' a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_BITXOR, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr '&' a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_BITAND, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr OPER_LSHIFT a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_LSHIFT, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
            | parenthesized_oper_expr OPER_RSHIFT a_expr
                {
                    $$ = bison_make_oper_expr(yyscanner, $1, $3, EXPR_NODE_RSHIFT, @2.loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("init operator expr failed");
                    }
                }
        ;

expr_list_with_select_rows:
        expr_list_with_select_row
            {
                galist_t *list = NULL;
                if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr list failed.");
                }
                BISON_ABORT_IFERR(cm_galist_insert(list, $1));
                $$ = list;
            }
        | expr_list_with_select_rows ',' expr_list_with_select_row
            {
                galist_t *list = $1;
                BISON_ABORT_IFERR(cm_galist_insert(list, $3));
                $$ = list;
            }
        ;

expr_list_with_select_row: '(' expr_list_with_select ')'                { $$ = $2; }
        ;

expr_list_with_select:
        expr_with_select
            {
                $$ = $1;
            }
        | expr_list_with_select ',' expr_with_select
            {
                expr_tree_t *expr = $1;
                expr_tree_t **temp = &expr->next;
                while (*temp != NULL) {
                    temp = &(*temp)->next;
                }
                *temp = $3;
                $$ = expr;
            }
        ;

expr_with_select:
        a_expr
            {
                $$ = $1;
            }
        ;

opt_escape:
        ESCAPE SCONST
            {
                expr_tree_t *escape_expr = NULL;
                if (sql_create_scanned_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &escape_expr, $2, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                variant_t *escape_var = &escape_expr->root->value;
                char escape_char;
                if (lex_check_asciichar(&escape_var->v_text, &(@2.loc), &escape_char, OG_FALSE) != OG_SUCCESS) {
                    parser_abort_or_yyerror("invalid escape character");
                }
                escape_var->v_text.str[0] = escape_char;
                escape_var->v_text.len = 1;
                $$ = escape_expr;

            }
        | ESCAPE PARAM
            {
                expr_tree_t *expr = NULL;
                if (sql_create_paramref_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &expr, $2, @2) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init paramref expr failed");
                }
                $$ = expr;
            }
        | /* EMPTY */                       { $$ = NULL; }
        ;

where_clause:
            WHERE cond_tree_expr
                {
                    $$ = $2;
                }
            | /*EMPTY*/                         { $$ = NULL; }
        ;

where_or_current_clause:
            where_clause
            | WHERE positioned_cond
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_create_cond_tree(stmt->context, &$$));
                    sql_add_cond_node($$, $2);
                }
        ;

/* A positioned UPDATE or DELETE can combine one cursor reference with ordinary predicates. */
positioned_cond:
            CURRENT_P OF_P any_name
                {
                    BISON_ABORT_IFERR(bison_make_current_of_cond(yyscanner, @1, $3, yychar, &$$));
                }
            | NOT positioned_cond
                {
                    BISON_ABORT_IFERR(sql_conver_not_node(og_yyget_extra(yyscanner)->core_yy_extra.stmt, $2));
                    $$ = $2;
                }
            | positioned_cond AND cond_node
                {
                    BISON_ABORT_IFERR(bison_make_logic_cond(yyscanner, COND_NODE_AND, $1, $3, &$$));
                }
            | cond_node AND positioned_cond
                {
                    BISON_ABORT_IFERR(bison_make_logic_cond(yyscanner, COND_NODE_AND, $1, $3, &$$));
                }
            | positioned_cond OR cond_node
                {
                    BISON_ABORT_IFERR(bison_make_logic_cond(yyscanner, COND_NODE_OR, $1, $3, &$$));
                }
            | cond_node OR positioned_cond
                {
                    BISON_ABORT_IFERR(bison_make_logic_cond(yyscanner, COND_NODE_OR, $1, $3, &$$));
                }
        ;

DeleteStmt: DELETE_P hint_string FROM delete_target_list using_clause
            where_or_current_clause opt_sort_clause opt_limit return_clause
            {
                sql_delete_t *delete_ctx = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(sql_delete_t), (void **)&delete_ctx) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc delete context failed");
                }
                if ($2) {
                    og_get_hint_info(stmt, $2, &delete_ctx->hint_info);
                }

                BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_query_t), (void **)&delete_ctx->query));
                sql_init_query(stmt, NULL, @1.loc, delete_ctx->query);
                sql_copy_str(stmt->context, "DEL$1", &delete_ctx->query->block_info->origin_name);
                delete_ctx->plan = NULL;
                delete_ctx->ret_columns = NULL;
                delete_ctx->hint_info = NULL;

                delete_ctx->objects = $4;
                sql_join_node_t *join_node = $5;
                if (delete_ctx->objects->count > 1 && join_node == NULL) {
                    parser_yyerror("USING expected");
                }

                if (join_node != NULL) {
                    sql_array_concat(&delete_ctx->query->tables, &join_node->tables);
                    if (join_node->type != JOIN_TYPE_NONE) {
                        delete_ctx->query->join_assist.join_node = join_node;
                        delete_ctx->query->join_assist.outer_node_count = sql_outer_join_count(join_node);
                        if (delete_ctx->query->join_assist.outer_node_count > 0) {
                            sql_parse_join_set_table_nullable(delete_ctx->query->join_assist.join_node);
                        }
                        sql_remove_join_table(stmt, delete_ctx->query);
                    }
                } else {
                    sql_table_t *table = ((del_object_t *)cm_galist_get(delete_ctx->objects, 0))->table;
                    if (sql_regist_table(stmt, table) != OG_SUCCESS) {
                        parser_abort_or_yyerror("register delete target failed");
                    }
                    sql_array_put(&delete_ctx->query->tables, table);
                }

                if (bison_current_pending_ssa(yyscanner)->count > 0) {
                    if (attach_pending_subselects_to_query(delete_ctx->query,
                        bison_current_pending_ssa(yyscanner)) != OG_SUCCESS) {
                        parser_abort_or_yyerror("attach subselects failed");
                    }
                }

                delete_ctx->query->cond = $6;

                if (delete_ctx->query->tables.count > 1 && $7 != NULL) {
                    parser_yyerror("multi delete do not support order by");
                }
                if ($7 != NULL) {
                    BISON_ABORT_IFERR(cm_galist_copy(delete_ctx->query->sort_items, $7));
                }

                if (delete_ctx->query->tables.count > 1 && $8 != NULL) {
                    parser_yyerror("multi delete do not support limit");
                }
                if ($8) {
                    delete_ctx->query->limit = *$8;
                }

                delete_ctx->ret_columns = $9;
                if (sql_set_table_qb_name(stmt, delete_ctx->query) != OG_SUCCESS) {
                    parser_abort_or_yyerror("sql_set_table_qb_name failed ");
                }
                $$ = delete_ctx;
            }
            | DELETE_P hint_string delete_target_list from_clause
              where_or_current_clause opt_sort_clause opt_limit return_clause
            {
                sql_delete_t *delete_ctx = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(sql_delete_t), (void **)&delete_ctx) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc delete context failed");
                }
                if ($2) {
                    og_get_hint_info(stmt, $2, &delete_ctx->hint_info);
                }

                BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_query_t), (void **)&delete_ctx->query));
                sql_init_query(stmt, NULL, @1.loc, delete_ctx->query);
                sql_copy_str(stmt->context, "DEL$1", &delete_ctx->query->block_info->origin_name);
                delete_ctx->plan = NULL;
                delete_ctx->ret_columns = NULL;
                delete_ctx->hint_info = NULL;

                delete_ctx->objects = $3;
                sql_join_node_t *join_node = $4;
                if (delete_ctx->objects->count > 1 && join_node == NULL) {
                    parser_yyerror("FROM expected");
                }

                if (join_node != NULL) {
                    sql_array_concat(&delete_ctx->query->tables, &join_node->tables);
                    if (join_node->type != JOIN_TYPE_NONE) {
                        delete_ctx->query->join_assist.join_node = join_node;
                        delete_ctx->query->join_assist.outer_node_count = sql_outer_join_count(join_node);
                        if (delete_ctx->query->join_assist.outer_node_count > 0) {
                            sql_parse_join_set_table_nullable(delete_ctx->query->join_assist.join_node);
                        }
                        sql_remove_join_table(stmt, delete_ctx->query);
                    }
                } else {
                    sql_table_t *table = ((del_object_t *)cm_galist_get(delete_ctx->objects, 0))->table;
                    if (sql_regist_table(stmt, table) != OG_SUCCESS) {
                        parser_abort_or_yyerror("register delete target failed");
                    }
                    sql_array_put(&delete_ctx->query->tables, table);
                }

                if (bison_current_pending_ssa(yyscanner)->count > 0) {
                    if (attach_pending_subselects_to_query(delete_ctx->query,
                        bison_current_pending_ssa(yyscanner)) != OG_SUCCESS) {
                        parser_abort_or_yyerror("attach subselects failed");
                    }
                }

                delete_ctx->query->cond = $5;
                if (delete_ctx->query->tables.count > 1 && $6 != NULL) {
                    parser_yyerror("multi delete do not support order by");
                }
                if ($6 != NULL) {
                    BISON_ABORT_IFERR(cm_galist_copy(delete_ctx->query->sort_items, $6));
                }

                if (delete_ctx->query->tables.count > 1 && $7 != NULL) {
                    parser_yyerror("multi delete do not support limit");
                }

                if ($7) {
                    delete_ctx->query->limit = *$7;
                }

                delete_ctx->ret_columns = $8;
                if (sql_set_table_qb_name(stmt, delete_ctx->query) != OG_SUCCESS) {
                    parser_abort_or_yyerror("sql_set_table_qb_name failed ");
                }
                $$ = delete_ctx;
            }
    ;

delete_target_list:
        delete_target
        {
            galist_t *list = NULL;
            if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                parser_abort_or_yyerror("create delete objects failed");
            }
            BISON_ABORT_IFERR(cm_galist_insert(list, $1));
            $$ = list;

        }
        | delete_target_list ',' delete_target
        {
            galist_t *list = $1;
            del_object_t *delete_obj = $3;
            del_object_t *prev_obj = NULL;
            for (uint32 i = 0; i < list->count; i++) {
                prev_obj = (del_object_t *)cm_galist_get(list, i);
                if (cm_text_equal((text_t *)&prev_obj->user, (text_t *)&delete_obj->user) &&
                    cm_text_equal((text_t *)&prev_obj->name, (text_t *)&delete_obj->name)) {
                    parser_yyerror("duplicated object found");
                }
            }
            BISON_ABORT_IFERR(cm_galist_insert(list, delete_obj));
            $$ = list;
        }
    ;

delete_target:
        delete_target_name opt_delete_only
        {
            sql_table_t *table = $1;
            del_object_t *delete_obj = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            if (bison_create_delete_object(stmt, table, $2, @2.loc, &delete_obj) != OG_SUCCESS) {
                parser_abort_or_yyerror("create delete object failed");
            }
            $$ = delete_obj;
        }
    ;

delete_target_name:
        delete_target_base %prec UMINUS
        {
            sql_table_t *table = $1;
            $$ = table;
        }
        | delete_target_base alias_without_as
        {
            sql_table_t *table = $1;
            table->alias.value.str = $2;
            table->alias.value.len = strlen($2);
            $$ = table;
        }
        | delete_target_base AS ColId
        {
            sql_table_t *table = $1;
            table->alias.value.str = $3;
            table->alias.value.len = strlen($3);
            $$ = table;
        }
    ;

delete_target_base:
        ColId
        {
            sql_table_t *table = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            if (bison_create_delete_target_table(stmt, $1, NULL, &table) != OG_SUCCESS) {
                parser_abort_or_yyerror("create delete target failed");
            }
            $$ = table;
        }
        | ColId indirection
        {
            sql_table_t *table = NULL;
            sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
            if (bison_create_delete_target_table(stmt, $1, $2, &table) != OG_SUCCESS) {
                parser_abort_or_yyerror("create delete target failed");
            }
            $$ = table;
        }
    ;

opt_delete_only:
        ONLY                                            { $$ = true; }
        | /* EMPTY */                                   { $$ = false; }
    ;

/*****************************************************************************
 *
 *    target list for SELECT
 *
 *****************************************************************************/

opt_target_list: target_list                         { $$ = $1; }
        ;

target_list:
            target_el
                {
                    galist_t* t_list = NULL;
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &t_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create target list failed.");
                    }
                    if (cm_galist_insert(t_list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert target list failed.");
                    }
                    $$ = t_list;
                }
            | target_list ',' target_el
                {
                    galist_t* t_list = $1;
                    if (cm_galist_insert(t_list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert target list failed.");
                    }
                    $$ = t_list;
                }
        ;

target_el:  a_expr AS ColLabel
            {
                query_column_t *query_column = NULL;
                if (sql_create_target_entry(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &query_column, $1, $3, strlen($3), false) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create target entry failed.");
                }
                $$ = query_column;
            }
            | a_expr IDENT
            {
                char *alias_name = NULL;
                query_column_t *query_column = NULL;
                BISON_SQL_NAME(alias_name, $2, @2.offset, OG_FALSE);
                if (sql_create_target_entry(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &query_column, $1, alias_name, strlen(alias_name), false) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create target entry failed.");
                }
                $$ = query_column;
            }
            | a_expr target_alias_keyword
            {
                char *alias_name = NULL;
                query_column_t *query_column = NULL;
                BISON_SQL_NAME(alias_name, $2, @2.offset, OG_TRUE);
                if (sql_create_target_entry(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &query_column, $1, alias_name, strlen(alias_name), false) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create target entry failed.");
                }
                $$ = query_column;
            }
            | a_expr
            {
                uint32 alias_len = yylloc.offset == @1.offset ? 1 : yylloc.offset - @1.offset;
                query_column_t *query_column = NULL;
                if (sql_create_target_entry(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &query_column, $1, og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @1.offset,
                    alias_len, true) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create target entry failed.");
                }
                $$ = query_column;
            }
            | '*'
            {
                expr_tree_t *expr = NULL;
                query_column_t *query_column = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_create_star_expr(stmt, &expr, @1) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create star expr failed.");
                }
                if (sql_alloc_mem(stmt->context, sizeof(query_column_t), (void **)&query_column) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create target entry failed.");
                }
                query_column->expr = expr;
                $$ = query_column;
            }
        ;

target_alias_keyword:
            BLOB_P        { $$ = "BLOB"; }
            | BOOLEAN_P   { $$ = "BOOLEAN"; }
            | BOTH        { $$ = "BOTH"; }
            | CLOB        { $$ = "CLOB"; }
            | COLUMNS     { $$ = "COLUMNS"; }
            | COUNT       { $$ = "COUNT"; }
            | DENSE_RANK  { $$ = "DENSE_RANK"; }
            | END_P       { $$ = "END"; }
            | ESCAPE      { $$ = "ESCAPE"; }
            | FOLLOWING   { $$ = "FOLLOWING"; }
            | FORMAT      { $$ = "FORMAT"; }
            | INT_P       { $$ = "INT"; }
            | INTERVAL    { $$ = "INTERVAL"; }
            | IP          { $$ = "IP"; }
            | JOIN        { $$ = "JOIN"; }
            | JOIN_KEY    { $$ = "JOIN"; }
            | MONTH_P     { $$ = "MONTH"; }
            | DAY_P       { $$ = "DAY"; }
            | HOUR_P      { $$ = "HOUR"; }
            | MINUTE_P    { $$ = "MINUTE"; }
            | SECOND_P    { $$ = "SECOND"; }
            | VALUE_P     { $$ = "VALUE"; }
            | JSON        { $$ = "JSON"; }
            | JSONB       { $$ = "JSONB"; }
            | KEY         { $$ = "KEY"; }
            | LEADING     { $$ = "LEADING"; }
            | NAME_P      { $$ = "NAME"; }
            | OVER_ALIAS  { $$ = "OVER"; }
            | OWNER       { $$ = "OWNER"; }
            | PARTITION   { $$ = "PARTITION"; }
            | PATH        { $$ = "PATH"; }
            | PERCENT     { $$ = "PERCENT"; }
            | POSITION    { $$ = "POSITION"; }
            | PRECEDING   { $$ = "PRECEDING"; }
            | PRECISION   { $$ = "PRECISION"; }
            | RANGE       { $$ = "RANGE"; }
            | RESULT      { $$ = "RESULT"; }
            | TEXT_P      { $$ = "TEXT"; }
            | TIME        { $$ = "TIME"; }
            | TIMESTAMP   { $$ = "TIMESTAMP"; }
            | TRAILING    { $$ = "TRAILING"; }
            | TYPE_P      { $$ = "TYPE"; }
            | YEAR_P      { $$ = "YEAR"; }
        ;

/*****************************************************************************
 *
 *    clauses common to all Optimizable Stmts:
 *        from_clause        - allow list of both JOIN expressions and table names
 *        where_clause    - qualifications for joins or restrictions
 *
 *****************************************************************************/

from_clause:
            FROM from_list
                {
                    $$ = $2;
                }
            | /*EMPTY*/
                {
                    $$ = NULL;
                }
        ;
using_clause:
                USING from_list
                {
                    $$ = $2;
                }
            | /*EMPTY*/                         { $$ = NULL; }
        ;

from_list:
            table_ref
                {
                    $$ = $1;
                }
            | comma_join_list
                {
                    $$ = $1;
                }
        ;

/* Require a comma so table groups do not overlap single-table or subquery parentheses. */
comma_join_list:
            from_list ',' table_ref
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_COMMA, NULL, NULL, $1, $3, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
        ;

/*
 * Keep bare relations in table_ref so AS aliases and AS OF share their prefix.
 * Other sources are built before applying PIVOT/UNPIVOT and the result alias.
 */
table_source:
            '(' relation_expr ')'
                {
                    $$ = $2;
                }
            | '(' '(' relation_expr ')' ')'
                {
                    $$ = $3;
                }
            | select_with_parens %prec UMINUS
                {
                    sql_table_t *table = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_table_t), (void **)&table));
                    text_t curr_schema;
                    cm_str2text(stmt->session->curr_schema, &curr_schema);
                    table->user.value = curr_schema;
                    table->user.loc = @1.loc;
                    table->type = SUBSELECT_AS_TABLE;
                    table->select_ctx = $1;
                    bison_set_select_type(table->select_ctx, SELECT_AS_TABLE);
                    $$ = table;
                }
            | relation_expr PARTITION '(' ColId ')'
                {
                    sql_table_t *table = $1;
                    table->part_info.is_subpart = OG_FALSE;
                    table->part_info.type = SPECIFY_PART_NAME;
                    table->part_info.part_name.str = $4;
                    table->part_info.part_name.len = strlen($4);
                    $$ = table;
                }
            | relation_expr SUBPARTITION '(' ColId ')'
                {
                    sql_table_t *table = $1;
                    table->part_info.is_subpart = OG_TRUE;
                    table->part_info.type = SPECIFY_PART_NAME;
                    table->part_info.part_name.str = $4;
                    table->part_info.part_name.len = strlen($4);
                    $$ = table;
                }
            | relation_expr PARTITION_FOR '(' expr_list_with_select ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_table_t *table = $1;
                    table->part_info.is_subpart = OG_FALSE;
                    table->part_info.type = SPECIFY_PART_VALUE;
                    BISON_ABORT_IFERR(convert_expr_tree_to_galist(stmt, $4, &table->part_info.values));
                    $$ = table;
                }
            | relation_expr SUBPARTITION_FOR '(' expr_list_with_select ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_table_t *table = $1;
                    table->part_info.is_subpart = OG_TRUE;
                    table->part_info.type = SPECIFY_PART_VALUE;
                    BISON_ABORT_IFERR(convert_expr_tree_to_galist(stmt, $4, &table->part_info.values));
                    $$ = table;
                }
        ;

pivot_table:
            relation_expr pivot_clause_list %prec UMINUS
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(bison_apply_pivot_list(stmt, $1, NULL, $2));
                    $$ = $1;
                }
            | table_source pivot_clause_list %prec UMINUS
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(bison_apply_pivot_list(stmt, $1, NULL, $2));
                    $$ = $1;
                }
        ;

/*
 * table_ref is where an alias clause can be attached.
 */
table_ref:
            snapshot_table
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, $1, NULL, NULL, NULL, &$$) != OG_SUCCESS) {
                        YYABORT;
                    }
                }
            | '(' snapshot_table ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, $2, NULL, NULL, NULL, &$$) != OG_SUCCESS) {
                        YYABORT;
                    }
                }
            | '(' snapshot_table ')' alias_without_as
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if ($2->alias.value.len != 0) {
                        /* Native alias parsing reports the token following the duplicate alias. */
                        if (yychar == YYEMPTY) {
                            yychar = YYLEX;
                        }
                        if (yychar != LEX_ERROR_TOKEN && cm_get_error_code() == 0) {
                            bison_report_invalid_table_alias(yyscanner, @4, yylloc);
                        }
                        YYABORT;
                    }
                    $2->alias.value.str = $4;
                    $2->alias.value.len = strlen($4);
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, $2, NULL, NULL, NULL, &$$) != OG_SUCCESS) {
                        YYABORT;
                    }
                }
            | '(' '(' snapshot_table ')' ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, $3, NULL, NULL, NULL, &$$) != OG_SUCCESS) {
                        YYABORT;
                    }
                }
            | '(' '(' snapshot_table ')' ')' alias_without_as
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if ($3->alias.value.len != 0) {
                        /* Native alias parsing reports the token following the duplicate alias. */
                        if (yychar == YYEMPTY) {
                            yychar = YYLEX;
                        }
                        if (yychar != LEX_ERROR_TOKEN && cm_get_error_code() == 0) {
                            bison_report_invalid_table_alias(yyscanner, @6, yylloc);
                        }
                        YYABORT;
                    }
                    $3->alias.value.str = $6;
                    $3->alias.value.len = strlen($6);
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, $3, NULL, NULL, NULL, &$$) != OG_SUCCESS) {
                        YYABORT;
                    }
                }
            | relation_expr           %prec UMINUS
                {
                    sql_table_t *table = $1;
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | relation_expr alias_clause
                {
                    sql_table_t *table = $1;
                    table->alias.value.str = $2;
                    table->alias.value.len = strlen($2);

                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | relation_expr IDENT '(' view_column_list ')'
                {
                    sql_table_t *table = $1;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(bison_set_column_aliases(stmt, table, $4, @4.loc));
                    table->alias.value.str = $2;
                    table->alias.value.len = strlen($2);
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &$$));
                }
            | relation_expr AS ColId '(' view_column_list ')'
                {
                    sql_table_t *table = $1;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(bison_set_column_aliases(stmt, table, $5, @5.loc));
                    table->alias.value.str = $3;
                    table->alias.value.len = strlen($3);
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &$$));
                }
            | pivot_table %prec UMINUS
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, $1, NULL, NULL, NULL, &$$));
                }
            | pivot_table alias_clause
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    $1->alias.value.str = $2;
                    $1->alias.value.len = strlen($2);
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, $1, NULL, NULL, NULL, &$$));
                }
            | table_source %prec UMINUS
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, $1, NULL, NULL, NULL, &$$));
                }
            | table_source alias_clause opt_view_column_list
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(bison_set_column_aliases(stmt, $1, $3, @3.loc));
                    $1->alias.value.str = $2;
                    $1->alias.value.len = strlen($2);
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, $1, NULL, NULL, NULL, &$$));
                }
            | '(' pivot_table ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, $2, NULL, NULL, NULL, &$$));
                }
            | '(' pivot_table ')' alias_clause
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    $2->alias.value.str = $4;
                    $2->alias.value.len = strlen($4);
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, $2, NULL, NULL, NULL, &$$));
                }
            | '(' pivot_table alias_clause ')'
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    $2->alias.value.str = $3;
                    $2->alias.value.len = strlen($3);
                    BISON_ABORT_IFERR(sql_create_join_node(stmt, JOIN_TYPE_NONE, $2, NULL, NULL, NULL, &$$));
                }
            | '(' relation_expr alias_clause ')'
                {
                    sql_table_t *table = $2;
                    table->alias.value.str = $3;
                    table->alias.value.len = strlen($3);

                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | '(' '(' relation_expr alias_clause ')' ')'
                {
                    sql_table_t *table = $3;
                    table->alias.value.str = $4;
                    table->alias.value.len = strlen($4);

                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | joined_table
                {
                    $$ = $1;
                }
            | '(' table_source alias_clause ')'
                {
                    sql_table_t *table = $2;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    table->alias.value.str = $3;
                    table->alias.value.len = strlen($3);

                    sql_join_node_t *join_node = NULL;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_func                %prec UMINUS
                {
                    sql_table_t *table = $1;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_join_node_t *join_node = NULL;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_func alias_clause
                {
                    sql_table_t *table = $1;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    table->alias.value.str = $2;
                    table->alias.value.len = strlen($2);
                    sql_join_node_t *join_node = NULL;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | json_table                %prec UMINUS
                {
                    sql_table_t *table = $1;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    sql_join_node_t *join_node = NULL;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | json_table alias_clause
                {
                    sql_table_t *table = $1;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    table->alias.value.str = $2;
                    table->alias.value.len = strlen($2);
                    sql_join_node_t *join_node = NULL;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, table, NULL, NULL, NULL, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
        ;

table_func:  TABLE_P '(' func_name '(' expr_list_with_select ')' ')'
            {
                sql_table_t *table = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_table_t), (void **)&table));
                galist_t *func_name = $3;
                var_word_t word;
                if (sql_expr_list_as_func(stmt, func_name, &word) != OG_SUCCESS) {
                    parser_abort_or_yyerror("parse function name failed.");
                }
                table->func.user = word.func.user.value;
                table->func.package = word.func.pack.value;
                table->func.name = word.func.name.value;
                if (table->func.user.len == 0) {
                    text_t schema;
                    cm_str2text(stmt->session->curr_schema, &schema);
                    table->func.user = schema;
                }
                table->func.args = $5;
                table->user.value.str = stmt->session->curr_schema;
                table->user.value.len = (uint32)strlen(stmt->session->curr_schema);
                table->user.loc = @1.loc;
                table->type = FUNC_AS_TABLE;
                $$ = table;
            }
            | TABLE_P '(' CAST '(' expr_with_select AS table_cast_type ')' ')'
            {
                sql_table_t *table = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                BISON_ABORT_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_table_t), (void **)&table));
                table->func.name.str = "cast";
                table->func.name.len = 4;
                text_t schema;
                cm_str2text(stmt->session->curr_schema, &schema);
                table->func.user = schema;

                table->func.args = $5;
                table->func.args->next = $7;
                table->user.value.str = stmt->session->curr_schema;
                table->user.value.len = (uint32)strlen(stmt->session->curr_schema);
                table->user.loc = @1.loc;
                table->type = FUNC_AS_TABLE;
                $$ = table;
            }
        ;

table_cast_type:
            Typename
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    name_with_owner type_name = { .loc = @1.loc };
                    cm_str2text($1->str, &type_name.name);
                    BISON_ABORT_IFERR(sql_parse_table_cast_type(stmt, &$$, &type_name));
                }
            | type_function_name '.' ColId
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    name_with_owner *type_name = NULL;
                    BISON_ABORT_IFERR(pl_bison_make_raw_object_name(yyscanner, $1, $3, @1.offset, @3.offset,
                        &type_name));
                    BISON_ABORT_IFERR(sql_parse_table_cast_type(stmt, &$$, type_name));
                }
        ;

format_json: FORMAT JSON                            { $$ = true; }
            | /* EMPTY */                           { $$ = false; }
        ;

json_on_error_or_null:
            ERROR_ON_ERROR_P                                 { $$ = true; }
            | NULL_ON_ERROR_P                                { $$ = false; }
            | /* EMPTY */                                    { $$ = false; }
        ;

format_json_attr:
            WITH WRAPPER                            { $$ = JSON_FUNC_ATT_WITH_WRAPPER; }
            | WITHOUT ARRAY WRAPPER                 { $$ = JSON_FUNC_ATT_WITHOUT_WRAPPER; }
            | WITHOUT WRAPPER                       { $$ = JSON_FUNC_ATT_WITHOUT_WRAPPER; }
        ;

json_table_column_error:
            EXISTS
            {
                $$.func_name = "JSON_EXISTS";
                $$.wrapper = JSON_FUNC_ATT_INVALID;
                $$.start = @1;
                $$.json_end = -1;
            }
            | FORMAT JSON json_array_wrapper
            {
                $$.func_name = "JSON_QUERY";
                $$.wrapper = $3;
                $$.start = @1;
                $$.json_end = @2.offset + sizeof("JSON") - 1;
            }
            | FORMAT
            {
                $$.func_name = NULL;
                $$.wrapper = JSON_FUNC_ATT_INVALID;
                $$.start = @1;
                $$.json_end = -1;
            }
            | format_json_attr
            {
                /* A wrapper without FORMAT JSON is not a JSON_TABLE column type. */
                $$.func_name = NULL;
                $$.wrapper = $1;
                $$.start = @1;
                $$.json_end = -1;
            }
            | /* EMPTY */
            {
                $$.func_name = "JSON_VALUE";
                $$.wrapper = JSON_FUNC_ATT_INVALID;
                $$.start = @0;
                $$.start.offset = -1;
                $$.json_end = -1;
            }
        ;

json_table_column_path:
            PATH SCONST
            {
                $$.text = $2;
                $$.error = $2[0] == '\0' ? "json table column path cannot be empty" : NULL;
                $$.keyword_loc = @1;
                $$.loc = @2;
            }
            | PATH json_table_non_string_path
            {
                $$.text = NULL;
                $$.error = "json path expression must be string";
                $$.keyword_loc = @1;
                $$.loc = @2;
            }
            | SCONST
            {
                $$.text = $1;
                $$.error = "path expected";
                $$.keyword_loc = @1;
                $$.loc = @1;
            }
        ;

json_table_non_string_path:
            ICONST                                   { $$ = NULL; }
            | I64CONST                               { $$ = NULL; }
            | FCONST                                 { $$ = NULL; }
            | NULL_P                                 { $$ = NULL; }
            | TRUE_P                                 { $$ = NULL; }
            | FALSE_P                                { $$ = NULL; }
            | IDENT                                  { $$ = NULL; }
        ;

json_column:
            insert_column_item FOR ORDINALITY
            {
                rs_column_t *new_col = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(rs_column_t), (void **)&new_col) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                if (sql_create_expr(stmt, &new_col->expr) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }

                column_parse_info *column_info = $1;
                new_col->expr->root->word.column.user.value = column_info->owner;
                new_col->expr->root->word.column.table.value = column_info->table;
                new_col->expr->root->word.column.name.value = column_info->col_name;

                new_col->name = new_col->expr->root->word.column.name.value;
                new_col->type = RS_COL_CALC;
                OG_BIT_SET(new_col->rs_flag, RS_NULLABLE);

                new_col->expr->loc = @1.loc;
                new_col->expr->root->owner = new_col->expr;
                new_col->expr->root->loc = @1.loc;
                new_col->expr->root->dis_info.need_distinct = OG_FALSE;
                new_col->expr->root->dis_info.idx = OG_INVALID_ID32;
                new_col->expr->root->format_json = OG_FALSE;
                new_col->expr->root->json_func_attr = (json_func_attr_t) { 0, 0 };
                new_col->expr->root->typmod.is_array = OG_FALSE;

                new_col->expr->root->type = EXPR_NODE_CONST;
                new_col->expr->root->value.type = OG_TYPE_BIGINT;
                new_col->expr->root->value.v_bigint = 0;
                new_col->expr->root->value.is_null = OG_FALSE;

                $$ = new_col;
            }
            | insert_column_item json_table_column_error json_table_column_path json_on_error
            {
                BISON_JSON_COLUMN_PATH_CHECK($2, $3, $2.start);
                rs_column_t *new_col = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(rs_column_t), (void **)&new_col) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                if (sql_create_expr(stmt, &new_col->expr) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }

                column_parse_info *column_info = $1;
                new_col->expr->root->word.column.user.value = column_info->owner;
                new_col->expr->root->word.column.table.value = column_info->table;
                new_col->expr->root->word.column.name.value = column_info->col_name;

                new_col->name = new_col->expr->root->word.column.name.value;
                new_col->type = RS_COL_CALC;
                OG_BIT_SET(new_col->rs_flag, RS_NULLABLE);

                new_col->expr->loc = @1.loc;
                new_col->expr->root->owner = new_col->expr;
                new_col->expr->root->loc = @1.loc;
                new_col->expr->root->dis_info.need_distinct = OG_FALSE;
                new_col->expr->root->dis_info.idx = OG_INVALID_ID32;
                new_col->expr->root->format_json = OG_FALSE;
                new_col->expr->root->json_func_attr = (json_func_attr_t) { 0, 0 };
                new_col->expr->root->typmod.is_array = OG_FALSE;

                expr_node_t *func_node = new_col->expr->root;
                text_t func_name = { $2.func_name, strlen($2.func_name) };
                if (sql_init_json_table_func_node_bison(stmt, func_node, &func_name) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init json table function failed");
                }
                func_node->json_func_attr.ids |= $2.wrapper;
                func_node->json_func_attr.return_size = JSON_FUNC_LEN_DEFAULT;
                func_node->json_func_attr.ids |= JSON_FUNC_ATT_RETURNING_VARCHAR2;

                if (sql_create_expr(stmt, &func_node->argument) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&func_node->argument->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                func_node->argument->root->value.type = OG_TYPE_INTEGER;
                func_node->argument->root->value.v_int = 0;
                func_node->argument->root->value.is_null = OG_FALSE;
                func_node->argument->root->type = EXPR_NODE_CONST;
                if (sql_create_expr(stmt, &func_node->argument->next) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context,
                    sizeof(expr_node_t), (void **)&new_col->expr->root->argument->next->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                expr_node_t *path_node = new_col->expr->root->argument->next->root;
                path_node->type = EXPR_NODE_CONST;
                path_node->value.type = OG_TYPE_STRING;

                char *path = $3.text;
                size_t len = strlen(path);
                if (len > OG_SHARED_PAGE_SIZE) {
                    parser_yyerror("current json table column path is longer than the maximum 16K");
                }
                path_node->value.v_text.str = path;
                path_node->value.v_text.len = len;

                func_node->json_func_attr.ids |= $4;
                $$ = new_col;
            }
            | insert_column_item CLOB json_table_column_error json_table_column_path json_on_error
            {
                BISON_JSON_COLUMN_PATH_CHECK($3, $4, @2);
                rs_column_t *new_col = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(rs_column_t), (void **)&new_col) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                if (sql_create_expr(stmt, &new_col->expr) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }

                column_parse_info *column_info = $1;
                new_col->expr->root->word.column.user.value = column_info->owner;
                new_col->expr->root->word.column.table.value = column_info->table;
                new_col->expr->root->word.column.name.value = column_info->col_name;

                new_col->name = new_col->expr->root->word.column.name.value;
                new_col->type = RS_COL_CALC;
                OG_BIT_SET(new_col->rs_flag, RS_NULLABLE);

                new_col->expr->loc = @1.loc;
                new_col->expr->root->owner = new_col->expr;
                new_col->expr->root->loc = @1.loc;
                new_col->expr->root->dis_info.need_distinct = OG_FALSE;
                new_col->expr->root->dis_info.idx = OG_INVALID_ID32;
                new_col->expr->root->format_json = OG_FALSE;
                new_col->expr->root->json_func_attr = (json_func_attr_t) { 0, 0 };
                new_col->expr->root->typmod.is_array = OG_FALSE;

                expr_node_t *func_node = new_col->expr->root;
                text_t func_name = { $3.func_name, strlen($3.func_name) };
                if (sql_init_json_table_func_node_bison(stmt, func_node, &func_name) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init json table function failed");
                }
                func_node->json_func_attr.ids |= $3.wrapper;
                func_node->json_func_attr.ids |= JSON_FUNC_ATT_RETURNING_CLOB;

                if (sql_create_expr(stmt, &func_node->argument) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&func_node->argument->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                func_node->argument->root->value.type = OG_TYPE_INTEGER;
                func_node->argument->root->value.v_int = 0;
                func_node->argument->root->value.is_null = OG_FALSE;
                func_node->argument->root->type = EXPR_NODE_CONST;
                if (sql_create_expr(stmt, &func_node->argument->next) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root->argument->next->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                expr_node_t *path_node = new_col->expr->root->argument->next->root;
                path_node->type = EXPR_NODE_CONST;
                path_node->value.type = OG_TYPE_STRING;

                char *path = $4.text;
                size_t len = strlen(path);
                if (len > OG_SHARED_PAGE_SIZE) {
                    parser_yyerror("current json table column path is longer than the maximum 16K");
                }
                path_node->value.v_text.str = path;
                path_node->value.v_text.len = len;

                func_node->json_func_attr.ids |= $5;
                $$ = new_col;
            }
            | insert_column_item JSONB json_table_column_error json_table_column_path json_on_error
            {
                BISON_JSON_COLUMN_PATH_CHECK($3, $4, @2);
                rs_column_t *new_col = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(rs_column_t), (void **)&new_col) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                if (sql_create_expr(stmt, &new_col->expr) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }

                column_parse_info *column_info = $1;
                new_col->expr->root->word.column.user.value = column_info->owner;
                new_col->expr->root->word.column.table.value = column_info->table;
                new_col->expr->root->word.column.name.value = column_info->col_name;

                new_col->name = new_col->expr->root->word.column.name.value;
                new_col->type = RS_COL_CALC;
                OG_BIT_SET(new_col->rs_flag, RS_NULLABLE);

                new_col->expr->loc = @1.loc;
                new_col->expr->root->owner = new_col->expr;
                new_col->expr->root->loc = @1.loc;
                new_col->expr->root->dis_info.need_distinct = OG_FALSE;
                new_col->expr->root->dis_info.idx = OG_INVALID_ID32;
                new_col->expr->root->format_json = OG_FALSE;
                new_col->expr->root->json_func_attr = (json_func_attr_t) { 0, 0 };
                new_col->expr->root->typmod.is_array = OG_FALSE;

                expr_node_t *func_node = new_col->expr->root;
                text_t func_name = { $3.func_name, strlen($3.func_name) };
                if (sql_init_json_table_func_node_bison(stmt, func_node, &func_name) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init json table function failed");
                }
                func_node->json_func_attr.ids |= $3.wrapper;
                func_node->json_func_attr.ids |= JSON_FUNC_ATT_RETURNING_JSONB;

                if (sql_create_expr(stmt, &func_node->argument) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&func_node->argument->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                func_node->argument->root->value.type = OG_TYPE_INTEGER;
                func_node->argument->root->value.v_int = 0;
                func_node->argument->root->value.is_null = OG_FALSE;
                func_node->argument->root->type = EXPR_NODE_CONST;
                if (sql_create_expr(stmt, &func_node->argument->next) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root->argument->next->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                expr_node_t *path_node = new_col->expr->root->argument->next->root;
                path_node->type = EXPR_NODE_CONST;
                path_node->value.type = OG_TYPE_STRING;

                char *path = $4.text;
                size_t len = strlen(path);
                if (len > OG_SHARED_PAGE_SIZE) {
                    parser_yyerror("current json table column path is longer than the maximum 16K");
                }
                path_node->value.v_text.str = path;
                path_node->value.v_text.len = len;

                func_node->json_func_attr.ids |= $5;
                $$ = new_col;
            }
            | insert_column_item VARCHAR2 json_table_column_error json_table_column_path json_on_error
            {
                BISON_JSON_COLUMN_PATH_CHECK($3, $4, @2);
                rs_column_t *new_col = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(rs_column_t), (void **)&new_col) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                if (sql_create_expr(stmt, &new_col->expr) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }

                column_parse_info *column_info = $1;
                new_col->expr->root->word.column.user.value = column_info->owner;
                new_col->expr->root->word.column.table.value = column_info->table;
                new_col->expr->root->word.column.name.value = column_info->col_name;

                new_col->name = new_col->expr->root->word.column.name.value;
                new_col->type = RS_COL_CALC;
                OG_BIT_SET(new_col->rs_flag, RS_NULLABLE);

                new_col->expr->loc = @1.loc;
                new_col->expr->root->owner = new_col->expr;
                new_col->expr->root->loc = @1.loc;
                new_col->expr->root->dis_info.need_distinct = OG_FALSE;
                new_col->expr->root->dis_info.idx = OG_INVALID_ID32;
                new_col->expr->root->format_json = OG_FALSE;
                new_col->expr->root->json_func_attr = (json_func_attr_t) { 0, 0 };
                new_col->expr->root->typmod.is_array = OG_FALSE;

                expr_node_t *func_node = new_col->expr->root;
                text_t func_name = { $3.func_name, strlen($3.func_name) };
                if (sql_init_json_table_func_node_bison(stmt, func_node, &func_name) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init json table function failed");
                }
                func_node->json_func_attr.ids |= $3.wrapper;
                func_node->json_func_attr.return_size = JSON_FUNC_LEN_DEFAULT;
                func_node->json_func_attr.ids |= JSON_FUNC_ATT_RETURNING_VARCHAR2;

                if (sql_create_expr(stmt, &func_node->argument) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&func_node->argument->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                func_node->argument->root->value.type = OG_TYPE_INTEGER;
                func_node->argument->root->value.v_int = 0;
                func_node->argument->root->value.is_null = OG_FALSE;
                func_node->argument->root->type = EXPR_NODE_CONST;
                if (sql_create_expr(stmt, &func_node->argument->next) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root->argument->next->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                expr_node_t *path_node = new_col->expr->root->argument->next->root;
                path_node->type = EXPR_NODE_CONST;
                path_node->value.type = OG_TYPE_STRING;

                char *path = $4.text;
                size_t len = strlen(path);
                if (len > OG_SHARED_PAGE_SIZE) {
                    parser_yyerror("current json table column path is longer than the maximum 16K");
                }
                path_node->value.v_text.str = path;
                path_node->value.v_text.len = len;

                func_node->json_func_attr.ids |= $5;
                $$ = new_col;
            }
            | insert_column_item VARCHAR2 '(' ICONST ')' json_table_column_error json_table_column_path json_on_error
            {
                BISON_JSON_COLUMN_PATH_CHECK($6, $7, @2);
                rs_column_t *new_col = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(rs_column_t), (void **)&new_col) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                if (sql_create_expr(stmt, &new_col->expr) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }

                column_parse_info *column_info = $1;
                new_col->expr->root->word.column.user.value = column_info->owner;
                new_col->expr->root->word.column.table.value = column_info->table;
                new_col->expr->root->word.column.name.value = column_info->col_name;

                new_col->name = new_col->expr->root->word.column.name.value;
                new_col->type = RS_COL_CALC;
                OG_BIT_SET(new_col->rs_flag, RS_NULLABLE);

                new_col->expr->loc = @1.loc;
                new_col->expr->root->owner = new_col->expr;
                new_col->expr->root->loc = @1.loc;
                new_col->expr->root->dis_info.need_distinct = OG_FALSE;
                new_col->expr->root->dis_info.idx = OG_INVALID_ID32;
                new_col->expr->root->format_json = OG_FALSE;
                new_col->expr->root->json_func_attr = (json_func_attr_t) { 0, 0 };
                new_col->expr->root->typmod.is_array = OG_FALSE;

                expr_node_t *func_node = new_col->expr->root;
                text_t func_name = { $6.func_name, strlen($6.func_name) };
                if (sql_init_json_table_func_node_bison(stmt, func_node, &func_name) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init json table function failed");
                }
                func_node->json_func_attr.ids |= $6.wrapper;
                if ($4 <= 0 || $4 > JSON_MAX_STRING_LEN) {
                    parser_yyerror("specified length invalid for its datatype");
                }
                func_node->json_func_attr.return_size = $4;
                func_node->json_func_attr.ids |= JSON_FUNC_ATT_RETURNING_VARCHAR2;

                if (sql_create_expr(stmt, &func_node->argument) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&func_node->argument->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                func_node->argument->root->value.type = OG_TYPE_INTEGER;
                func_node->argument->root->value.v_int = 0;
                func_node->argument->root->value.is_null = OG_FALSE;
                func_node->argument->root->type = EXPR_NODE_CONST;
                if (sql_create_expr(stmt, &func_node->argument->next) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create expr failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&new_col->expr->root->argument->next->root) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                expr_node_t *path_node = new_col->expr->root->argument->next->root;
                path_node->type = EXPR_NODE_CONST;
                path_node->value.type = OG_TYPE_STRING;

                char *path = $7.text;
                size_t len = strlen(path);
                if (len > OG_SHARED_PAGE_SIZE) {
                    parser_yyerror("current json table column path is longer than the maximum 16K");
                }
                path_node->value.v_text.str = path;
                path_node->value.v_text.len = len;

                func_node->json_func_attr.ids |= $8;
                $$ = new_col;
            }
        ;

json_column_list:
            json_column
            {
                galist_t *list = NULL;
                if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create column pair list failed.");
                }
                BISON_ABORT_IFERR(cm_galist_insert(list, $1));
                $$ = list;
            }
            | json_column_list ',' json_column
            {
                galist_t *list = $1;
                BISON_ABORT_IFERR(cm_galist_insert(list, $3));
                $$ = list;
            }
        ;

jsonb_table: JSON_TABLE_P                               { $$ = false; }
            | JSONB_TABLE_P                             { $$ = true; }
        ;

json_table: jsonb_table '(' expr_with_select format_json ',' SCONST json_on_error_or_null COLUMNS '(' json_column_list ')' ')'
            {
                sql_table_t *table = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                if (sql_alloc_mem(stmt->context, sizeof(sql_table_t), (void **)&table) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(json_table_info_t), (void **)&table->json_table_info) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                sql_init_json_table_info(stmt, table->json_table_info);

                table->json_table_info->data_expr = $3;
                table->json_table_info->data_expr->root->format_json = $4;
                table->json_table_info->basic_path_loc = @5.loc;

                char *path = $6;
                size_t len = strlen(path);
                if (len > OG_SHARED_PAGE_SIZE) {
                    parser_yyerror("current json table column path is longer than the maximum 16K");
                } else if (len == 0) {
                    parser_yyerror("json table column path cannot be empty");
                }
                table->json_table_info->basic_path_txt.str = path;
                table->json_table_info->basic_path_txt.len = len;
                table->json_table_info->json_error_info.type = $7 ? JSON_RETURN_ERROR : JSON_RETURN_NULL;

                BISON_ABORT_IFERR(cm_galist_copy(&table->json_table_info->columns, $10));
                rs_column_t *new_col = NULL;
                expr_node_t *func_node = NULL;
                for (uint32 i = 0; i < table->json_table_info->columns.count; i++) {
                    new_col = (rs_column_t *)cm_galist_get(&table->json_table_info->columns, i);
                    func_node = new_col->expr->root;
                    if (!JSON_FUNC_ATT_HAS_ON_ERROR(func_node->json_func_attr.ids)) {
                        set_json_func_default_error_type(func_node, table->json_table_info->json_error_info.type);
                    }
                }
                table->type = JSON_TABLE;
                table->is_jsonb_table = $1;
                $$ = table;
            }
            | jsonb_table '(' expr_with_select format_json ',' SCONST DEFAULT a_expr ON ERROR_P COLUMNS '(' json_column_list ')' ')'
            {
                sql_table_t *table = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(sql_table_t), (void **)&table) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                if (sql_alloc_mem(stmt->context, sizeof(json_table_info_t), (void **)&table->json_table_info) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                sql_init_json_table_info(stmt, table->json_table_info);

                table->json_table_info->data_expr = $3;
                table->json_table_info->data_expr->root->format_json = $4;
                table->json_table_info->basic_path_loc = @5.loc;

                char *path = $6;
                size_t len = strlen(path);
                if (len > OG_SHARED_PAGE_SIZE) {
                    parser_yyerror("current json table column path is longer than the maximum 16K");
                } else if (len == 0) {
                    parser_yyerror("json table column path cannot be empty");
                }
                table->json_table_info->basic_path_txt.str = path;
                table->json_table_info->basic_path_txt.len = len;
                table->json_table_info->json_error_info.type = JSON_RETURN_DEFAULT;
                table->json_table_info->json_error_info.default_value = $8;

                BISON_ABORT_IFERR(cm_galist_copy(&table->json_table_info->columns, $13));
                rs_column_t *new_col = NULL;
                expr_node_t *func_node = NULL;
                for (uint32 i = 0; i < table->json_table_info->columns.count; i++) {
                    new_col = (rs_column_t *)cm_galist_get(&table->json_table_info->columns, i);
                    func_node = new_col->expr->root;
                    if (!JSON_FUNC_ATT_HAS_ON_ERROR(func_node->json_func_attr.ids)) {
                        set_json_func_default_error_type(func_node, table->json_table_info->json_error_info.type);
                    }
                }
                table->type = JSON_TABLE;
                table->is_jsonb_table = $1;
                $$ = table;
            }
        ;

join_type:	FULL_KEY join_outer                         { $$ = JOIN_TYPE_FULL; }
            | LEFT_KEY join_outer                       { $$ = JOIN_TYPE_LEFT; }
            | RIGHT_KEY join_outer                      { $$ = JOIN_TYPE_RIGHT; }
        ;

join_outer: OUTER_P
            | /*EMPTY*/
        ;

joined_table:
            '(' joined_table ')'
                {
                    $$ = $2;
                }
            | '(' comma_join_list ')'
                {
                    $$ = $2;
                }
            | table_ref CROSS_JOIN table_ref
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_CROSS, NULL, NULL, $1, $3, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_ref join_type JOIN_KEY table_ref ON cond_tree_expr
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, $2, NULL, $6, $1, $4, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_ref join_type JOIN table_ref ON cond_tree_expr
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, $2, NULL, $6, $1, $4, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_ref INNER_JOIN table_ref ON cond_tree_expr
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_INNER, NULL, $5, $1, $3, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_ref INNER_JOIN table_ref
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_INNER, NULL, NULL, $1, $3, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_ref JOIN_KEY table_ref ON cond_tree_expr
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_INNER, NULL, $5, $1, $3, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_ref JOIN table_ref ON cond_tree_expr
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_INNER, NULL, $5, $1, $3, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_ref JOIN_KEY table_ref
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_INNER, NULL, NULL, $1, $3, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
            | table_ref JOIN table_ref
                {
                    sql_join_node_t *join_node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_join_node(stmt, JOIN_TYPE_INNER, NULL, NULL, $1, $3, &join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    $$ = join_node;
                }
        ;

relation_expr:
            qualified_name
                {
                    $$ = $1;
                }
        ;

snapshot_relation:
            relation_expr AS OF_P SCN a_expr
                {
                    if (bison_apply_table_snapshot(yyscanner, yychar, $1, SCN_VERSION, $5,
                        @2.loc, yylloc.loc) != OG_SUCCESS) {
                        YYABORT;
                    }
                    $$ = $1;
                }
            | relation_expr AS OF_P TIMESTAMP a_expr
                {
                    if (bison_apply_table_snapshot(yyscanner, yychar, $1, TIMESTAMP_VERSION, $5,
                        @2.loc, yylloc.loc) != OG_SUCCESS) {
                        YYABORT;
                    }
                    $$ = $1;
                }
        ;

snapshot_table:
            snapshot_relation opt_snapshot_alias
                {
                    if ($2 != NULL) {
                        $1->alias.value.str = $2;
                        $1->alias.value.len = strlen($2);
                    }
                    $$ = $1;
                }
            | snapshot_relation partition_or_subpartition '(' ColId ')' opt_snapshot_alias
                {
                    $1->part_info.is_subpart = !$2;
                    $1->part_info.type = SPECIFY_PART_NAME;
                    $1->part_info.part_name.str = $4;
                    $1->part_info.part_name.len = strlen($4);
                    if ($6 != NULL) {
                        $1->alias.value.str = $6;
                        $1->alias.value.len = strlen($6);
                    }
                    $$ = $1;
                }
            | snapshot_relation snapshot_partition_for '(' expr_list_with_select ')' opt_snapshot_alias
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    $1->part_info.is_subpart = $2;
                    $1->part_info.type = SPECIFY_PART_VALUE;
                    BISON_ABORT_IFERR(convert_expr_tree_to_galist(stmt, $4, &$1->part_info.values));
                    if ($6 != NULL) {
                        $1->alias.value.str = $6;
                        $1->alias.value.len = strlen($6);
                    }
                    $$ = $1;
                }
        ;

snapshot_partition_for:
            PARTITION_FOR                  { $$ = false; }
            | SUBPARTITION_FOR              { $$ = true; }
        ;

opt_snapshot_alias:
            IDENT                          { BISON_SQL_NAME($$, $1, @1.offset, OG_FALSE); }
            | snapshot_alias_keyword       { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
            | AS ColId                     { $$ = $2; }
            | /*EMPTY*/ %prec UMINUS        { $$ = NULL; }
        ;
/*****************************************************************************
 *
 *     expression grammar
 *
 *****************************************************************************/

/*
 * Define SQL-style CASE clause.
 * - Full specification
 *    CASE WHEN a = b THEN c ... ELSE d END
 * - Implicit argument
 *    CASE a WHEN b THEN c ... ELSE d END
 */
case_expr:      CASE a_expr when_expr_clause_list case_default END_P
                    {
                        expr_tree_t *expr = NULL;
                        if (sql_create_case_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $2, $3, $4, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("create case when expr failed.");
                        }
                        $$ = expr;
                    }
                | CASE when_cond_clause_list case_default END_P
                    {
                        expr_tree_t *expr = NULL;
                        if (sql_create_case_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, NULL, $2, $3, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("create case when expr failed.");
                        }
                        $$ = expr;
                    }
                | CASE a_expr THEN
                    {
                        OG_SRC_THROW_ERROR_EX(@3.loc, ERR_SQL_SYNTAX_ERROR, "WHEN expected but %s found", "THEN");
                        YYABORT;
                    }
                | CASE THEN
                    {
                        OG_SRC_THROW_ERROR(@2.loc, ERR_SQL_SYNTAX_ERROR, "invalid expression");
                        YYABORT;
                    }
        ;

when_cond_clause_list:
            when_cond_clause
                {
                    galist_t *case_pairs = NULL;
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &case_pairs) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create case pair list failed.");
                    }
                    if (cm_galist_insert(case_pairs, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert case pair failed.");
                    }
                    $$ = case_pairs;
                }
            | when_cond_clause_list when_cond_clause
                {
                    galist_t *case_pairs = $1;
                    if (cm_galist_insert(case_pairs, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert case pair failed.");
                    }
                    $$ = case_pairs;
                }
        ;

when_cond_clause:
            WHEN cond_tree_expr THEN a_expr
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    case_pair_t *case_pair = NULL;
                    if (sql_alloc_mem(stmt->context, sizeof(case_pair_t), (void **)&case_pair) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    case_pair->when_cond = $2;
                    case_pair->value = $4;
                    $$ = case_pair;
                }
            | WHEN case_bad_cond_keyword
                {
                    OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR,
                        "the \"%s\" is not a correct keyword", $2);
                    YYABORT;
                }
            | WHEN cond_tree_expr case_invalid_word
                {
                    OG_SRC_THROW_ERROR_EX(@3.loc, ERR_SQL_SYNTAX_ERROR, "the word \"%s\" is not correct", $3);
                    YYABORT;
                }
            | WHEN cond_tree_expr THEN case_bad_expr_start
                {
                    OG_SRC_THROW_ERROR(@4.loc, ERR_SQL_SYNTAX_ERROR, "invalid expression");
                    YYABORT;
                }
        ;

when_expr_clause_list:
            /* There must be at least one */
            when_expr_clause
                {
                    galist_t *case_pairs = NULL;
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &case_pairs) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create case pair list failed.");
                    }
                    if (cm_galist_insert(case_pairs, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert case pair failed.");
                    }
                    $$ = case_pairs;
                }
            | when_expr_clause_list when_expr_clause
                {
                    galist_t *case_pairs = $1;
                    if (cm_galist_insert(case_pairs, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert case pair failed.");
                    }
                    $$ = case_pairs;
                }
        ;

when_expr_clause:
            WHEN a_expr THEN a_expr
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    case_pair_t *case_pair = NULL;
                    if (sql_alloc_mem(stmt->context, sizeof(case_pair_t), (void **)&case_pair) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    case_pair->when_expr = $2;
                    case_pair->value = $4;
                    $$ = case_pair;
                }
            | WHEN case_bad_expr_start
                {
                    OG_SRC_THROW_ERROR(@2.loc, ERR_SQL_SYNTAX_ERROR, "invalid expression");
                    YYABORT;
                }
            | WHEN a_expr case_invalid_word
                {
                    OG_SRC_THROW_ERROR_EX(@3.loc, ERR_SQL_SYNTAX_ERROR, "the word \"%s\" is not correct", $3);
                    YYABORT;
                }
            | WHEN a_expr THEN case_bad_expr_start
                {
                    OG_SRC_THROW_ERROR(@4.loc, ERR_SQL_SYNTAX_ERROR, "invalid expression");
                    YYABORT;
                }
        ;

case_default:
            ELSE a_expr                                { $$ = $2; }
            | ELSE case_bad_expr_start
                {
                    OG_SRC_THROW_ERROR(@2.loc, ERR_SQL_SYNTAX_ERROR, "invalid expression");
                    YYABORT;
                }
            | /*EMPTY*/                                { $$ = NULL; }
        ;

case_bad_expr_start:
            THEN            { $$ = "THEN"; }
            | WHEN          { $$ = "WHEN"; }
            | ELSE          { $$ = "ELSE"; }
            | END_P         { $$ = "END"; }
        ;

case_bad_cond_keyword:
            WHEN            { $$ = "WHEN"; }
            | ELSE          { $$ = "ELSE"; }
            | END_P         { $$ = "END"; }
        ;

case_invalid_word:
            ICONST
                {
                    char tmp_buf[64] = { 0 };
                    if (snprintf_s(tmp_buf, sizeof(tmp_buf), sizeof(tmp_buf) - 1, "%d", $1) < 0) {
                        parser_yyerror("format invalid case word failed");
                    }
                    BISON_MEM_STRDUP($$, tmp_buf);
                }
        ;

/*
 * General expressions
 * This is the heart of the expression syntax.
 *
 * We have two expression types: a_expr is the unrestricted kind, and
 * b_expr is a subset that must be used in some places to avoid shift/reduce
 * conflicts.  For example, we can't do BETWEEN as "BETWEEN a_expr AND a_expr"
 * because that use of AND conflicts with AND as a boolean operator.  So,
 * b_expr is used in BETWEEN and we remove boolean keywords from b_expr.
 *
 * Note that '(' a_expr ')' is a b_expr, so an unrestricted expression can
 * always be used by surrounding it with parens.
 *
 * c_expr is all the productions that are common to a_expr and b_expr;
 * it's factored out just to eliminate redundant coding.
 *
 * Be careful of productions involving more than one terminal token.
 * By default, bison will assign such productions the precedence of their
 * last terminal, but in nearly all cases you want it to be the precedence
 * of the first terminal instead; otherwise you will not get the behavior
 * you expect!  So we use %prec annotations freely to set precedences.
 */
a_expr:     c_expr    { $$ = $1; }
            | a_expr TYPECAST Typename
            {
                expr_tree_t *expr = NULL;
                if (sql_create_cast_convert_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &expr, $1, $3, "cast", @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create cast func expr failed");
                }
                $$ = expr;
            }
            | '+' a_expr %prec UMINUS
            {
                // Unary plus operator is a no-op, just return the operand
                $$ = $2;
            }
            | '-' a_expr %prec UMINUS
            {
                expr_tree_t *expr = NULL;
                if (sql_create_negative_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $2->root, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create negative expr failed");
                }
                $$ = expr;
            }
            /*
            * These operators must be called out explicitly in order to make use
            * of bison's automatic operator-precedence handling.
            *
            * If you add more explicitly-known operators, be sure to add them
            * also to b_expr
            */
            | a_expr '+' a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_ADD, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr '-' a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_SUB, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr '*' a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_MUL, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr '/' a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_DIV, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr '%' a_expr
            {
                $$ = bison_make_pl_cursor_attr_or_mod_expr(yyscanner, $1, $3, @1.loc, @2.loc);
                if ($$ == NULL) {
                    parser_abort_or_yyerror("create pl attr or mod expr failed");
                }
            }
            | a_expr '|' a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_BITOR, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr OPER_CAT a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_CAT, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr '&' a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_BITAND, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr '^' a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_BITXOR, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr OPER_LSHIFT a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_LSHIFT, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
            | a_expr OPER_RSHIFT a_expr
            {
                expr_tree_t *expr = NULL;
                if (sql_create_oper_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1->root, $3->root, EXPR_NODE_RSHIFT, @2.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("create operator expr failed");
                }
                $$ = expr;
            }
        ;

/*
 * Productions that can be used in both a_expr and b_expr.
 *
 * Note: productions that refer recursively to a_expr or b_expr mostly
 * cannot appear here. However, it's OK to refer to a_exprs that occur
 * inside parentheses, such as function arguments; that cannot introduce
 * ambiguity to the b_expr syntax.
 */
c_expr:     columnref       { $$ = $1; }
            | AexprConst    { $$ = $1; }
            | PARAM
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_paramref_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $1, @1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init paramref expr failed");
                    }
                    $$ = expr;
                }
            | '(' a_expr ')'
                {
                    og_yyget_extra(yyscanner)->raw_parse.last_grouped_expr_close_offset = @3.offset;
                    $$ = $2;
                }
            | case_expr         { $$ = $1; }
            | func_expr         { $$ = $1; }
            | select_with_parens    %prec UMINUS
                {
                    expr_tree_t *expr = NULL;
                    sql_select_t *select_ctx = $1;
                    bison_set_select_type(select_ctx, SELECT_AS_VARIANT);
                    if (sql_create_select_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, select_ctx,
                        bison_current_pending_ssa(yyscanner), @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init select expr failed");
                    }
                    $$ = expr;
                }
            | PRIOR hierarchical_unary_expr %prec PRIOR
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_prior_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $2->root, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init prior expr failed");
                    }
                    $$ = expr;
                }
            | CONNECT_BY_ROOT hierarchical_unary_expr %prec PRIOR
                {
                    if ($2->root == NULL) {
                        parser_yyerror("init connect_by_root expr failed");
                    }
                    $2->root->unary = UNARY_INCLUDE_NEGATIVE($2->root) ?
                        UNARY_OPER_ROOT_NEGATIVE : UNARY_OPER_ROOT;
                    $$ = $2;
                }
            | LEVEL
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_reserved_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, RES_WORD_LEVEL, OG_FALSE, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init LEVEL reserved expr failed");
                    }
                    $$ = expr;
                }
            | ARRAY '[' ']'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_array_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create array expr failed");
                    }
                    $$ = expr;
                }
            | ARRAY '[' expr_elem_list ']'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_array_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create array expr failed");
                    }
                    $$ = expr;
                }
        ;

hierarchical_unary_expr:
            columnref       { $$ = $1; }
            | AexprConst    { $$ = $1; }
            | PARAM
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_paramref_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $1, @1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init paramref expr failed");
                    }
                    $$ = expr;
                }
            | '(' a_expr ')'    { $$ = $2; }
            | case_expr         { $$ = $1; }
            | func_expr         { $$ = $1; }
            | select_with_parens    %prec UMINUS
                {
                    expr_tree_t *expr = NULL;
                    sql_select_t *select_ctx = $1;
                    bison_set_select_type(select_ctx, SELECT_AS_VARIANT);
                    if (sql_create_select_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, select_ctx,
                        bison_current_pending_ssa(yyscanner), @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init select expr failed");
                    }
                    $$ = expr;
                }
            | LEVEL
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_reserved_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, RES_WORD_LEVEL, OG_FALSE, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init LEVEL reserved expr failed");
                    }
                    $$ = expr;
                }
            | ARRAY '[' ']'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_array_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create array expr failed");
                    }
                    $$ = expr;
                }
            | ARRAY '[' expr_elem_list ']'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_array_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create array expr failed");
                    }
                    $$ = expr;
                }
        ;

func_application: func_name '(' ')'
                    {
                        expr_tree_t *expr = NULL;
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $1, NULL, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init function call expr failed");
                        }
                        $$ = expr;
                    }
                | CHAR_P '(' func_arg_list ')'
                    {
                        galist_t *name_list = NULL;
                        if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &name_list) != OG_SUCCESS) {
                            parser_abort_or_yyerror("create function name list failed.");
                        }
                        expr_tree_t *name = NULL;
                        if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &name, "CHAR", @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init const expr failed");
                        }
                        if (cm_galist_insert(name_list, name) != OG_SUCCESS) {
                            parser_abort_or_yyerror("insert function list failed.");
                        }
                        expr_tree_t *expr = NULL;
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, name_list, $3, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init function call expr failed");
                        }
                        $$ = expr;
                    }
                | INSERT hint_string '(' func_arg_list ')'
                    {
                        galist_t *name_list = NULL;
                        if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &name_list) != OG_SUCCESS) {
                            parser_abort_or_yyerror("create function name list failed.");
                        }
                        expr_tree_t *name = NULL;
                        if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &name, "INSERT", @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init const expr failed");
                        }
                        if (cm_galist_insert(name_list, name) != OG_SUCCESS) {
                            parser_abort_or_yyerror("insert function list failed.");
                        }
                        expr_tree_t *expr = NULL;
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, name_list, $4, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init function call expr failed");
                        }
                        $$ = expr;
                    }
                | VALUES '(' func_arg_list ')'
                    {
                        galist_t *name_list = NULL;
                        if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &name_list) != OG_SUCCESS) {
                            parser_yyerror("create function name list failed.");
                        }
                        expr_tree_t *name = NULL;
                        if (sql_create_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &name, "VALUES", @1.loc) != OG_SUCCESS) {
                            parser_yyerror("init const expr failed");
                        }
                        if (cm_galist_insert(name_list, name) != OG_SUCCESS) {
                            parser_yyerror("insert function list failed.");
                        }
                        expr_tree_t *expr = NULL;
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, name_list, $3, @1.loc) != OG_SUCCESS) {
                            parser_yyerror("init function call expr failed");
                        }
                        $$ = expr;
                    }
                | func_name '(' a_expr ignore_nulls ')'
                    {
                        if ($1->count != 1) {
                            parser_yyerror("only first_value/last_value func support IGNORE NULLS option");
                        }
                        expr_tree_t *expr = NULL;
                        const text_t *name = &(((expr_tree_t*)cm_galist_get($1, 0))->root->value.v_text);
                        if (!cm_text_str_equal_ins(name, "FIRST_VALUE") &&
                            !cm_text_str_equal_ins(name, "LAST_VALUE")) {
                            parser_yyerror("only first_value/last_value func support IGNORE NULLS option");
                        }
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $1, $3, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init function call expr failed");
                        }
                        expr->root->ignore_nulls = $4;
                        $$ = expr;
                    }
                | func_name '(' func_arg_list ')' opt_indirection
                    {
                        expr_tree_t *expr = NULL;
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $1, $3, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init function call expr failed");
                        }
                        BISON_ABORT_IFERR(sql_bind_pl_collection_expr(
                            og_yyget_extra(yyscanner)->core_yy_extra.stmt, expr, $5, @1.offset, @4.offset + 1));
                        if ($5 != NULL && expr->root->type == EXPR_NODE_PARAM) {
                            if (yychar == YYEMPTY) {
                                yychar = YYLEX;
                            }
                            BISON_ABORT_IFERR(bison_set_pl_param_range(yyscanner, expr, @1.offset, yychar));
                        }
                        $$ = expr;
                    }
/*$$include "gram-dialect-func-application.y"*/
                | func_name '(' ALL func_arg_list ')'
                    {
                        expr_tree_t *expr = NULL;
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $1, $4, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init function call expr failed");
                        }
                        $$ = expr;
                    }
                | func_name '(' DISTINCT func_arg_list ')'
                    {
                        expr_tree_t *expr = NULL;
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $1, $4, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init function call expr failed");
                        }
                        expr->root->dis_info.need_distinct = OG_TRUE;
                        $$ = expr;
                    }
                | func_name '(' '*' ')'
                    {
                        expr_tree_t *star_expr = NULL;
                        if (sql_create_expr_tree(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &star_expr, OG_TYPE_UNKNOWN,
                            EXPR_NODE_STAR, @3.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init star expr failed");
                        }
                        expr_tree_t *expr = NULL;
                        if (sql_create_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $1, star_expr, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init function call expr failed");
                        }
                        $$ = expr;
                    }
            ;

func_arg_list:  func_arg_expr
                {
                    $$ = $1;
                }
            | func_arg_list ',' func_arg_expr
                {
                    expr_tree_t *first_expr = $1;
                    expr_tree_t *tmp_expr = $1;
                    while (tmp_expr->next != NULL) {
                        tmp_expr = tmp_expr->next;
                    }
                    tmp_expr->next = $3;
                    $$ = first_expr;
                }
        ;

func_arg_expr:  func_arg_value
                {
                    $$ = $1;
                }
            | param_name COLON_EQUALS func_arg_value
                {
                    expr_tree_t *arg_expr = $3;
                    arg_expr->arg_name.str = $1;
                    arg_expr->arg_name.len = strlen($1);
                    $$ = arg_expr;
                }
            | param_name PARA_EQUALS func_arg_value
                {
                    expr_tree_t *arg_expr = $3;
                    arg_expr->arg_name.str = $1;
                    arg_expr->arg_name.len = strlen($1);
                    $$ = arg_expr;
                }
        ;

/* Conversion and validation errors use the start of the argument value, including parentheses. */
func_arg_value: a_expr
                {
                    $$ = $1;
                    if ($$->loc.line == 0) {
                        $$->loc = @1.loc;
                    }
                }
        ;

expr_elem_list: a_expr
                {
                    $$ = $1;
                }
            | expr_elem_list ',' a_expr
                {
                    expr_tree_t *first_expr = $1;
                    expr_tree_t *tmp_expr = $1;
                    while (tmp_expr->next != NULL) {
                        tmp_expr = tmp_expr->next;
                    }
                    tmp_expr->next = $3;
                    $$ = first_expr;
                }
        ;

/*
 * Ideally param_name should be ColId, but that causes too many conflicts.
 */
param_name: type_function_name
                {
                    $$ = bison_sql_upper_name(yyscanner, $1, @1.offset);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("copy parameter name failed");
                    }
                }
        ;

opt_sort_clause:
            sort_clause { $$ = $1; }
            | /*EMPTY*/ { $$ = NULL; }
        ;

sort_clause:
            ORDER BY sortby_list            { $$ = $3; }
        ;

opt_siblings_clause:
            siblings_clause                 { $$ = $1; }
            | /* EMPTY */                   { $$ = NULL; }
        ;

siblings_clause:
            ORDER_SIBLINGS BY sortby_list          { $$ = $3; }
        ;

sortby_list:
            sortby
                {
                    galist_t *sort_items = NULL;
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &sort_items) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create sort item list failed.");
                    }
                    if (cm_galist_insert(sort_items, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert sort item list failed.");
                    }
                    $$ = sort_items;
                }
            | sortby_list ',' sortby
                {
                    galist_t *sort_items = $1;
                    if (cm_galist_insert(sort_items, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert sort item list failed.");
                    }
                    $$ = sort_items;
                }
        ;

sortby: a_expr opt_asc_desc opt_nulls_order
            {
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                sort_item_t *sort_item = NULL;
                if (sql_alloc_mem(stmt->context, sizeof(sort_item_t), (void **)&sort_item) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                sort_item->expr = $1;
                sort_item->direction = $2;
                if ($3 == SORT_NULLS_DEFAULT) {
                    sort_item->nulls_pos = DEFAULT_NULLS_SORTING_POSITION($2);
                } else {
                    sort_item->nulls_pos = $3;
                }
                $$ = sort_item;
            }
    ;

opt_limit:
            limit_clause                                { $$ = $1; }
            | offset_clause                             { $$ = $1; }
            | /* EMPTY */                               { $$ = NULL; }
    ;

limit_expr:
            limit_expr_start a_expr
                {
                    og_yyget_extra(yyscanner)->core_yy_extra.in_limit_expr = OG_FALSE;
                    $$ = $2;
                }
    ;

limit_expr_start:
            /* EMPTY */
                {
                    og_yyget_extra(yyscanner)->core_yy_extra.in_limit_expr = OG_TRUE;
                }
    ;

limit_clause:
            LIMIT limit_expr OFFSET limit_expr
                {
                    limit_item_t *limit_item = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(limit_item_t), (void **)&limit_item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    sql_init_limit_item(limit_item);
                    limit_item->count = (void*)$2;
                    limit_item->offset = (void*)$4;
                    if (sql_verify_limit_offset(stmt, limit_item)) {
                        parser_abort_or_yyerror("verify limit clause failed");
                    }
                    $$ = limit_item;
                }
            | LIMIT limit_expr ',' limit_expr
                {
                    /* MySQL LIMIT offset, row_count. Same assignment as the native parser. */
                    limit_item_t *limit_item = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(limit_item_t), (void **)&limit_item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    sql_init_limit_item(limit_item);
                    limit_item->offset = (void*)$2;
                    limit_item->count = (void*)$4;
                    if (sql_verify_limit_offset(stmt, limit_item)) {
                        parser_abort_or_yyerror("verify limit clause failed");
                    }
                    $$ = limit_item;
                }
            | LIMIT limit_expr
                {
                    limit_item_t *limit_item = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(limit_item_t), (void **)&limit_item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    sql_init_limit_item(limit_item);
                    limit_item->count = (void*)$2;
                    if (sql_verify_limit_offset(stmt, limit_item)) {
                        parser_abort_or_yyerror("verify limit clause failed");
                    }
                    $$ = limit_item;
                }
    ;

offset_clause:
            OFFSET limit_expr LIMIT limit_expr
                {
                    limit_item_t *limit_item = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(limit_item_t), (void **)&limit_item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    sql_init_limit_item(limit_item);
                    limit_item->count = (void*)$4;
                    limit_item->offset = (void*)$2;
                    if (sql_verify_limit_offset(stmt, limit_item)) {
                        parser_abort_or_yyerror("verify limit clause failed");
                    }
                    $$ = limit_item;
                }
            | OFFSET limit_expr
                {
                    limit_item_t *limit_item = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(limit_item_t), (void **)&limit_item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    sql_init_limit_item(limit_item);
                    limit_item->offset = (void*)$2;
                    if (sql_verify_limit_offset(stmt, limit_item)) {
                        parser_abort_or_yyerror("verify limit clause failed");
                    }
                    $$ = limit_item;
                }
    ;

opt_asc_desc: ASC       { $$ = SORT_MODE_ASC; }
            | DESC      { $$ = SORT_MODE_DESC; }
            | /*EMPTY*/ { $$ = SORT_MODE_ASC; } /* default asc */
        ;

opt_nulls_order: NULLS_FIRST    { $$ = SORT_NULLS_FIRST; }
            | NULLS_LAST        { $$ = SORT_NULLS_LAST; }
            | /*EMPTY*/         { $$ = SORT_NULLS_DEFAULT; }
        ;

/*
 * Aggregate decoration clauses
 */
within_group_clause:
            WITHIN GROUP_P '(' sort_clause ')'      { $$ = $4; }
            | /*EMPTY*/                             { $$ = NULL; }
        ;

over_clause: OVER window_specification
                { $$ = $2; }
            | /*EMPTY*/
                { $$ = NULL; }
        ;

window_specification: '(' opt_partition_clause ')'
                {
                    BISON_ABORT_IFERR(sql_build_winsort_node_bison(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &$$, $2, NULL, NULL, @1.loc));
                }
            | '(' opt_partition_clause sort_clause opt_frame_clause ')'
                {
                    BISON_ABORT_IFERR(sql_build_winsort_node_bison(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &$$, $2, $3, $4, @1.loc));
                }
            | '(' opt_partition_clause frame_is_range frame_extent ')'
                {
                    /* An explicit frame requires ORDER BY inside OVER, even with PARTITION BY. */
                    if ($2 == NULL) {
                        OG_SRC_THROW_ERROR(@3.loc, ERR_SQL_SYNTAX_ERROR, "partition or order expected");
                    } else {
                        const char *unit = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @3.offset;
                        int len = $3 ? sizeof("RANGE") - 1 : sizeof("ROWS") - 1;
                        OG_SRC_THROW_ERROR_EX(@4.loc, ERR_SQL_SYNTAX_ERROR, "expected end but %.*s found", len, unit);
                    }
                    YYABORT;
                }
        ;

/*
 * If we see PARTITION, RANGE, ROWS or GROUPS as the first token after the '('
 * of a window_specification, we want the assumption to be that there is
 * no existing_window_name; but those keywords are unreserved and so could
 * be ColIds.  We fix this by making them have the same precedence as IDENT
 * and giving the empty production here a slightly higher precedence, so
 * that the shift/reduce conflict is resolved in favor of reducing the rule.
 * These keywords are thus precluded from being an existing_window_name but
 * are not reserved for any other purpose.
 */
opt_partition_clause: PARTITION BY expr_list            { $$ = $3; }
            | /*EMPTY*/                                 { $$ = NULL; }
        ;

frame_is_range: RANGE                                  { $$ = OG_TRUE; }
            | ROWS                                     { $$ = OG_FALSE; }
        ;

opt_frame_clause: frame_is_range frame_extent
                {
                    $2->is_range = $1;
                    $$ = $2;
                }
            | /*EMPTY*/
                {
                    $$ = NULL;
                }
        ;

frame_extent: frame_bound
                {
                    windowing_args_t *windowing_args = NULL;
                    if (sql_create_windowing_arg(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &windowing_args, $1, NULL) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create window arg node failed");
                    }
                    $$ = windowing_args;
                }
            | BETWEEN frame_bound AND frame_bound
                {
                    windowing_args_t *windowing_args = NULL;
                    if (sql_create_windowing_arg(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &windowing_args, $2, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create window arg node failed");
                    }
                    $$ = windowing_args;
                }
        ;

/*
 * This is used for both frame start and frame end, with output set up on
 * the assumption it's frame start; the frame_extent productions must reject
 * invalid cases.
 */
frame_bound:
            UNBOUNDED PRECEDING
                {
                    windowing_border_t *windowing_border = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                        sizeof(windowing_border_t), (void **)&windowing_border) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    windowing_border->expr = NULL;
                    windowing_border->border_type = WB_TYPE_UNBOUNDED_PRECED;
                    $$ = windowing_border;
                }
            | UNBOUNDED FOLLOWING
                {
                    windowing_border_t *windowing_border = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                        sizeof(windowing_border_t), (void **)&windowing_border) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    windowing_border->expr = NULL;
                    windowing_border->border_type = WB_TYPE_UNBOUNDED_FOLLOW;
                    $$ = windowing_border;
                }
            | CURRENT_P ROW
                {
                    windowing_border_t *windowing_border = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                        sizeof(windowing_border_t), (void **)&windowing_border) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    windowing_border->expr = NULL;
                    windowing_border->border_type = WB_TYPE_CURRENT_ROW;
                    $$ = windowing_border;
                }
            | a_expr PRECEDING
                {
                    windowing_border_t *windowing_border = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                        sizeof(windowing_border_t), (void **)&windowing_border) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    windowing_border->expr = $1;
                    windowing_border->border_type = WB_TYPE_VALUE_PRECED;
                    $$ = windowing_border;
                }
            | a_expr FOLLOWING
                {
                    windowing_border_t *windowing_border = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                        sizeof(windowing_border_t), (void **)&windowing_border) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    windowing_border->expr = $1;
                    windowing_border->border_type = WB_TYPE_VALUE_FOLLOW;
                    $$ = windowing_border;
                }
        ;

/*
 * func_expr and its cousin func_expr_windowless are split out from c_expr just
 * so that we have classifications for "everything that is a function call or
 * looks like one".  This isn't very important, but it saves us having to
 * document which variants are legal in places like "FROM function()" or the
 * backwards-compatible functional-index syntax for CREATE INDEX.
 * (Note that many of the special SQL functions wouldn't actually make any
 * sense as functional index entries, but we ignore that consideration here.)
 */
func_expr: func_application within_group_clause over_clause
                {
                    expr_tree_t *expr = $1;
                    expr_node_t *node = expr->root;
                    node->sort_items = $2;
                    BISON_ABORT_IFERR(bison_init_rank_sort_items(
                        og_yyget_extra(yyscanner)->core_yy_extra.stmt, node));
                    if (sql_create_winsort_node_bison(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        expr, node, $3, @3.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create window sort node failed");
                    }
                    $$ = expr;
                }
            | func_expr_common_subexpr
                { $$ = $1; }
        ;

/*
 * Special expressions that are considered to be functions.
 */
func_expr_common_subexpr:
            CAST '(' a_expr AS Typename ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_cast_convert_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $5, "cast", @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create cast func expr failed");
                    }
                    $$ = expr;
                }
            | CAST '(' a_expr AS SIGNED NoSignedInteger ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_cast_convert_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $6, "cast", @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create cast func expr failed");
                    }
                    $$ = expr;
                }
            | CAST '(' a_expr AS SignedTypeAlias ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_cast_convert_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $5, "cast", @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create cast func expr failed");
                    }
                    $$ = expr;
                }
            | CONVERT_P '(' a_expr ',' Typename ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_cast_convert_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $5, "convert", @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create convert func expr failed");
                    }
                    $$ = expr;
                }
            | CONVERT_P '(' a_expr ',' SIGNED NoSignedInteger ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_cast_convert_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $6, "convert", @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create convert func expr failed");
                    }
                    $$ = expr;
                }
            | CONVERT_P '(' a_expr ',' SignedTypeAlias ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_cast_convert_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $5, "convert", @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create convert func expr failed");
                    }
                    $$ = expr;
                }
            | IF_P '(' cond_tree_expr ',' a_expr ',' a_expr ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_if_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $5, $7, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create if func expr failed");
                    }
                    $$ = expr;
                }
            | LNNVL '(' cond_tree_expr ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_lnnvl_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create lnnvl func expr failed");
                    }
                    $$ = expr;
                }
            | TRIM '(' BOTH trim_args ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_trim_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $4, FUNC_BOTH, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create trim func expr failed");
                    }
                    $$ = expr;
                }
            | TRIM '(' LEADING trim_args ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_trim_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $4, FUNC_LTRIM, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create trim func expr failed");
                    }
                    $$ = expr;
                }
            | TRIM '(' TRAILING trim_args ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_trim_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $4, FUNC_RTRIM, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create trim func expr failed");
                    }
                    $$ = expr;
                }
            | TRIM '(' trim_list ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_trim_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, FUNC_BOTH, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create trim func expr failed");
                    }
                    $$ = expr;
                }
            | GROUP_CONCAT '(' DISTINCT func_arg_list opt_sort_clause opt_separator ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_groupconcat_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $4, $5, $6, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create group_concat func expr failed");
                    }
                    expr->root->dis_info.need_distinct = OG_TRUE;
                    $$ = expr;
                }
            | GROUP_CONCAT '(' opt_all func_arg_list opt_sort_clause opt_separator ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_groupconcat_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $4, $5, $6, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create group_concat func expr failed");
                    }
                    $$ = expr;
                }
            | substr_func'(' func_arg_list ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_substr_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $1, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create substr func expr failed");
                    }
                    $$ = expr;
                }
            | substr_func'(' substr_list ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_substr_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, $1, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create substr func expr failed");
                    }
                    $$ = expr;
                }
            | EXTRACT '(' extract_list ')'
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_extract_funccall_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $3, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create substr func expr failed");
                    }
                    $$ = expr;
                }
            | JSON_ARRAY '(' json_array_args json_on_null json_returning ')'
                {
                    expr_tree_t *expr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    json_func_attr_t attr;
                    attr.ids = $4 | $5.attr;
                    attr.return_size = $5.return_size;
                    attr.ignore_returning = OG_FALSE;
                    if (sql_create_json_func_expr(stmt, &expr, $3, "json_array", attr, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create json_object func expr failed");
                    }
                    $$ = expr;
                }
            | JSON_OBJECT '(' json_object_args json_on_null json_returning ')'
                {
                    expr_tree_t *expr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    json_func_attr_t attr;
                    attr.ids = $4 | $5.attr;
                    attr.return_size = $5.return_size;
                    attr.ignore_returning = OG_FALSE;
                    if (sql_create_json_func_expr(stmt, &expr, $3, "json_object", attr, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create json_object func expr failed");
                    }
                    $$ = expr;
                }
            | common_json_func_name '(' a_expr ',' a_expr json_attr_all ')'
                {
                    expr_tree_t *expr = NULL;
                    $3->next = $5;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_json_func_expr(stmt, &expr, $3, $1, $6, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create json func expr failed");
                    }
                    $$ = expr;
                }
            | json_set_func_name '(' func_arg_list json_attr_all ')'
                {
                    expr_tree_t *expr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_json_func_expr(stmt, &expr, $3, $1, $4, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create json_set/jsonb_set func expr failed");
                    }
                    $$ = expr;
                }
            | no_arg_func_name_id
                {
                    expr_tree_t *expr = NULL;
                    if (sql_create_reserved_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $1, OG_FALSE, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init function call expr failed");
                    }
                    $$ = expr;
                }
        ;

no_arg_func_name_id:
            USER        { $$ = RES_WORD_USER; }
            | ROWNUM    { $$ = RES_WORD_ROWNUM; }
            | SYSDATE   { $$ = RES_WORD_SYSDATE; }
            | ROWID     { $$ = RES_WORD_ROWID; }
            | ROWSCN    { $$ = RES_WORD_ROWSCN; }
        ;

common_json_func_name:
            JSON_QUERY          { $$ = "json_query"; }
            | JSON_MERGEPATCH   { $$ = "json_mergepatch"; }
            | JSON_VALUE        { $$ = "json_value"; }
            | JSON_EXISTS       { $$ = "json_exists"; }
            | JSONB_QUERY       { $$ = "jsonb_query"; }
            | JSONB_MERGEPATCH  { $$ = "jsonb_mergepatch"; }
            | JSONB_VALUE       { $$ = "jsonb_value"; }
            | JSONB_EXISTS      { $$ = "jsonb_exists"; }
        ;

json_set_func_name:
            JSON_SET    { $$ = "json_set"; }
            | JSONB_SET { $$ = "jsonb_set"; }
        ;

json_attr_all:
            json_returning json_array_wrapper json_on_error json_on_empty
            {
                $$.ids = $1.attr | $2 | $3 | $4;
                $$.return_size = $1.return_size;
                $$.ignore_returning = OG_FALSE;
            }

json_array_args:
            json_array_arg_item
            {
                $$ = $1;
            }
            | json_array_args ',' json_array_arg_item
            {
                expr_tree_t *last = $1;
                while (last->next != NULL) {
                    last = last->next;
                }
                last->next = $3;
                $$ = $1;
            }
        ;

json_array_arg_item:
            a_expr format_json
            {
                $1->root->format_json = $2;
                $$ = $1;
            }
        ;

json_on_null:
            ABSENT_ON NULL_P
            {
                $$ = JSON_FUNC_ATT_ABSENT_ON_NULL;
            }
            | NULL_P ON NULL_P
            {
                $$ = JSON_FUNC_ATT_NULL_ON_NULL;
            }
            | /* EMPTY */
            {
                $$ = JSON_FUNC_ATT_INVALID;
            }
        ;

json_returning:
            RETURNING VARCHAR2
            {
                $$.attr = JSON_FUNC_ATT_RETURNING_VARCHAR2;
                $$.return_size = JSON_FUNC_LEN_DEFAULT;
            }
            | RETURNING VARCHAR2 '(' ICONST ')'
            {
                if ($4 <= 0 || $4 > JSON_MAX_STRING_LEN) {
                    parser_yyerror("specified length invalid for its datatype");
                }
                $$.attr = JSON_FUNC_ATT_RETURNING_VARCHAR2;
                $$.return_size = $4;
            }
            | RETURNING CLOB
            {
                $$.attr = JSON_FUNC_ATT_RETURNING_CLOB;
                $$.return_size = JSON_FUNC_LEN_DEFAULT;
            }
            | RETURNING JSONB
            {
                $$.attr = JSON_FUNC_ATT_RETURNING_JSONB;
                $$.return_size = JSON_FUNC_LEN_DEFAULT;
            }
            | /* EMPTY */
            {
                $$.attr = JSON_FUNC_ATT_INVALID;
                $$.return_size = JSON_FUNC_LEN_DEFAULT;
            }
        ;

json_array_wrapper:
            format_json_attr
            {
                $$ = $1;
            }
            | WITH ARRAY WRAPPER
            {
                $$ = JSON_FUNC_ATT_WITH_WRAPPER;
            }
            | WITH CONDITIONAL WRAPPER
            {
                $$ = JSON_FUNC_ATT_WITH_CON_WRAPPER;
            }
            | WITH UNCONDITIONAL WRAPPER
            {
                $$ = JSON_FUNC_ATT_WITH_WRAPPER;
            }
            | WITH CONDITIONAL ARRAY WRAPPER
            {
                $$ = JSON_FUNC_ATT_WITH_CON_WRAPPER;
            }
            | WITH UNCONDITIONAL ARRAY WRAPPER
            {
                $$ = JSON_FUNC_ATT_WITH_WRAPPER;
            }
            | /* EMPTY */
            {
                $$ = JSON_FUNC_ATT_INVALID;
            }
        ;

json_on_error:
            ERROR_ON_ERROR_P
            {
                $$ = JSON_FUNC_ATT_ERROR_ON_ERROR;
            }
            | FALSE_P ON ERROR_P
            {
                $$ = JSON_FUNC_ATT_FALSE_ON_ERROR;
            }
            | NULL_ON_ERROR_P
            {
                $$ = JSON_FUNC_ATT_NULL_ON_ERROR;
            }
            | TRUE_P ON ERROR_P
            {
                $$ = JSON_FUNC_ATT_TRUE_ON_ERROR;
            }
            | EMPTY_ON_ERROR_P
            {
                $$ = JSON_FUNC_ATT_EMPTY_ON_ERROR;
            }
            | EMPTY_ARRAY_ON_ERROR_P
            {
                $$ = JSON_FUNC_ATT_EMPTY_ARRAY_ON_ERROR;
            }
            | EMPTY_OBJECT_P_ON_ERROR_P
            {
                $$ = JSON_FUNC_ATT_EMPTY_OBJECT_ON_ERROR;
            }
            | /* EMPTY */
            {
                $$ = JSON_FUNC_ATT_INVALID;
            }
        ;
json_on_empty_null_or_error:
            NULL_ON_EMPTY
            {
                $$ = JSON_FUNC_ATT_NULL_ON_EMPTY;
            }
            | ERROR_ON_EMPTY
            {
                $$ = JSON_FUNC_ATT_ERROR_ON_EMPTY;
            }
            | /* EMPTY */
            {
                $$ = JSON_FUNC_ATT_INVALID;
            }
        ;

json_on_empty:
            json_on_empty_null_or_error
            {
                $$ = $1;
            }
            | EMPTY_ON_EMPTY
            {
                $$ = JSON_FUNC_ATT_EMPTY_ON_EMPTY;
            }
            | EMPTY_ARRAY_ON_EMPTY
            {
                $$ = JSON_FUNC_ATT_EMPTY_ARRAY_ON_EMPTY;
            }
            | EMPTY_OBJECT_P_ON_EMPTY
            {
                $$ = JSON_FUNC_ATT_EMPTY_OBJECT_ON_EMPTY;
            }
        ;

json_object_args:
            json_object_arg_item
            {
                $$ = $1;
            }
            | json_object_args ',' json_object_arg_item
            {
                expr_tree_t *last = $1;
                while (last->next != NULL) {
                    last = last->next;
                }
                last->next = $3;
                $$ = $1;
            }
        ;

json_object_arg_item:
            a_expr IS a_expr format_json
            {
                expr_tree_t *key_expr = $1;
                expr_tree_t *value_expr = $3;
                value_expr->root->format_json = $4;
                key_expr->next = value_expr;
                $$ = key_expr;
            }
            | KEY a_expr IS a_expr format_json
            {
                expr_tree_t *key_expr = $2;
                expr_tree_t *value_expr = $4;
                value_expr->root->format_json = $5;
                key_expr->next = value_expr;
                $$ = key_expr;
            }
        ;

extract_list:
            extract_arg FROM a_expr
                {
                    extract_list_t *extract_list = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                        sizeof(extract_list_t), (void **)&extract_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    extract_list->arg = $3;
                    extract_list->extract_type = $1;
                    $$ = extract_list;
                }
            | '-' ICONST FROM a_expr
                {
                    OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "invalid datetime unit");
                    YYABORT;
                }
            | '-' ICONST
                {
                    OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "not enough arguments for function");
                    YYABORT;
                }
        ;

extract_arg:
            YEAR_P          { $$ = "year"; }
            | MONTH_P       { $$ = "month"; }
            | DAY_P         { $$ = "day"; }
            | HOUR_P        { $$ = "hour"; }
            | MINUTE_P      { $$ = "minute"; }
            | SECOND_P      { $$ = "second"; }
            | TIMEZONE_HOUR_P   { $$ = "timezone_hour"; }
            | TIMEZONE_MINUTE_P { $$ = "timezone_minute"; }
        ;

substr_func:    SUBSTR      { $$ = "substr"; }
               | SUBSTRING  { $$ = "substring"; }
           ;

substr_list:    a_expr FROM a_expr FOR a_expr
                {
                    $3->next = $5;
                    $1->next = $3;
                    $$ = $1;
                }
               | a_expr FROM a_expr
                {
                    $1->next = $3;
                    $$ = $1;
                }
        ;

/* Keep the lookahead until we can distinguish a direction from a column reference. */
trim_args:  FROM trim_list      { $$ = $2; }
            | trim_list         { $$ = $1; }
        ;

trim_list:  a_expr FROM a_expr
            {
                trim_list_t *trim = NULL;
                if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                    sizeof(trim_list_t), (void **)&trim) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                trim->first_expr = $1;
                trim->second_expr = $3;
                trim->reverse = OG_TRUE;
                $$ = trim;
            }
           | a_expr
            {
                trim_list_t *trim = NULL;
                if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                    sizeof(trim_list_t), (void **)&trim) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                trim->first_expr = $1;
                $$ = trim;
            }
           | a_expr ',' a_expr
            {
                trim_list_t *trim = NULL;
                if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                    sizeof(trim_list_t), (void **)&trim) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }
                trim->first_expr = $1;
                trim->second_expr = $3;
                $$ = trim;
            }
        ;

opt_separator:  SEPARATOR_P SCONST   { $$ = $2; }
                | /*EMPTY*/ {  $$ = NULL; }
        ;

opt_orajoin:
        ORA_JOINOP      { $$ = true; }
        | /* EMPTY */   { $$ = false; }
        ;

columnref:  ColId opt_orajoin
                {
                    expr_tree_t *expr = NULL;
                    bool32 quoted = pl_bison_object_name_is_quoted(&og_yyget_extra(yyscanner)->raw_parse, @1.offset);
                    if (sql_create_columnref_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $1, NULL, $2 ? EXPR_NODE_JOIN : EXPR_NODE_COLUMN, @1.loc, quoted) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init columnref expr failed");
                    }
                    if (expr->root->type == EXPR_NODE_PARAM && yychar == YYEMPTY) {
                        yychar = YYLEX;
                    }
                    BISON_ABORT_IFERR(bison_set_pl_param_range(yyscanner, expr, @1.offset, yychar));
                    $$ = expr;
                }
            | ColId indirection opt_orajoin
                {
                    expr_tree_t *expr = NULL;
                    bool32 quoted = pl_bison_object_name_is_quoted(&og_yyget_extra(yyscanner)->raw_parse, @1.offset);
                    if (sql_create_columnref_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &expr, $1, $2, $3 ? EXPR_NODE_JOIN : EXPR_NODE_COLUMN, @1.loc, quoted) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init columnref expr failed");
                    }
                    if (expr->root->type == EXPR_NODE_STAR) {
                        /* View expansion replaces the qualifier together with the star. */
                        expr->star_loc.begin = @1.offset;
                    }
                    if (expr->root->type == EXPR_NODE_PARAM && yychar == YYEMPTY) {
                        yychar = YYLEX;
                    }
                    BISON_ABORT_IFERR(bison_set_pl_param_range(yyscanner, expr, @1.offset, yychar));
                    $$ = expr;
                }
        ;

/*****************************************************************************
 *
 *    Type syntax
 *        SQL introduces a large amount of type-specific syntax.
 *        Define individual clauses to handle these cases, and use
 *         the generic case to handle regular type-extensible syntax.
 *
 *****************************************************************************/

Typename:    SimpleTypename opt_array_bounds
                {
                    type_word_t *type = $1;
                    if ($2 != NULL) {
                        type->is_array = OG_TRUE;
                        type->array_size = *((int*)cm_galist_get($2, 0));
                    }
                    $$ = type;
                }
        ;

opt_array_bounds:
            '[' ']'
                {
                    galist_t *opt_array_bounds = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &opt_array_bounds) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create array bounds list failed.");
                    }
                    int *ival = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(int), (void **)&ival) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    *ival = -1;
                    if (cm_galist_insert(opt_array_bounds, ival) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert array bounds list failed.");
                    }
                    $$ = opt_array_bounds;
                }
            | '[' ICONST ']'
                {
                    galist_t *opt_array_bounds = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &opt_array_bounds) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create array bounds list failed.");
                    }
                    int *ival = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(int), (void **)&ival) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    *ival = $2;
                    if (cm_galist_insert(opt_array_bounds, ival) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert array bounds list failed.");
                    }
                    $$ = opt_array_bounds;
                }
            | /*EMPTY*/ {  $$ = NULL; }
        ;

SimpleTypename:
            GenericType                 { $$ = $1; }
            | Numeric                   { $$ = $1; }
            | Character                 { $$ = $1; }
            | DialectAType              { $$ = $1; }
            | ConstDatetime             { $$ = $1; }
            | ConstInterval             { $$ = $1; }
            | JsonType                  { $$ = $1; }
        ;

/*
 * GenericType covers all type names that don't have special syntax mandated
 * by the standard, including qualified names.  We also allow type modifiers.
 * To avoid parsing conflicts against function invocations, the modifiers
 * have to be shown as expr_list here, but parse analysis will only accept
 * constants for them.
 */
GenericType:
            type_function_name opt_type_modifiers
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    if (pl_bison_preserve_type_name(yyscanner, type, @1.offset) != OG_SUCCESS) {
                        parser_abort_or_yyerror("preserve type name failed");
                    }
                    $$ = type;
                }
        ;

opt_type_modifiers: '(' expr_list ')'   { $$ = $2; }
                    | /* EMPTY */       { $$ = NULL; }
        ;

opt_signed:
            SIGNED                      { $$ = OG_TRUE; }
            | UNSIGNED                  { $$ = OG_FALSE; }
        ;

/*
 * SQL numeric data types
 */
IntegerType: NoSignedInteger            { $$ = $1; }
            | BIGINT
                {
                    BISON_ABORT_IFERR(make_type_word(yyscanner, &$$, "bigint", NULL, @1.loc));
                }
        ;

Numeric:    IntegerType %prec TYPE_NAME_END  { $$ = $1; }
            | IntegerType opt_signed
                {
                    $$ = $1;
                    $$->is_unsigned = !$2;
                }
            | IDENT opt_signed
                {
                    /* Quoted names and aliases such as SHORT reach the grammar as identifiers. */
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    word_t word = { 0 };
                    cm_str2text($1, &word.text.value);
                    bool32 matched = lex_try_match_datatype_bison(&word, stmt->session->dbcompatibility) == OG_SUCCESS;
                    /* The native type check rejects UBIGINT before it examines a trailing qualifier. */
                    if (matched && word.id == DTYP_UBIGINT && USE_NATIVE_DATATYPE) {
                        OG_SRC_THROW_ERROR(@1.loc, ERR_CAPABILITY_NOT_SUPPORT, "datatype");
                        YYABORT;
                    }
                    if (!matched || sql_bison_unsigned_integer(word.id) == DTYP__SIZE_) {
                        OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR, "unexpected %s",
                            $2 ? "SIGNED" : "UNSIGNED");
                        YYABORT;
                    }
                    BISON_ABORT_IFERR(make_type_word(yyscanner, &$$, $1, NULL, @1.loc));
                    $$->is_unsigned = !$2;
                }
            | BINARY_DOUBLE
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "binary_double", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | BINARY_FLOAT
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "binary_float", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | REAL opt_float
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "real", $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | FLOAT_P opt_float
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "float", $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | DOUBLE_P PRECISION opt_float
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "double", $3, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | DECIMAL_P opt_type_modifiers
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "decimal", $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | NUMBER_P opt_type_modifiers
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "number", $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | NUMERIC opt_type_modifiers
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "numeric", $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | BOOLEAN_P
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "boolean", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
        ;

SignedTypeAlias: SIGNED IDENT
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    word_t word = { 0 };
                    cm_str2text($2, &word.text.value);
                    bool32 matched = lex_try_match_datatype_bison(&word, stmt->session->dbcompatibility) == OG_SUCCESS;
                    if (!matched || sql_bison_unsigned_integer(word.id) == DTYP__SIZE_) {
                        OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR, "datatype expected, but got '%s'", $2);
                        YYABORT;
                    }
                    BISON_ABORT_IFERR(make_type_word(yyscanner, &$$, $2, NULL, @2.loc));
                }
        ;

NoSignedInteger:  INT_P %prec TYPE_NAME_END
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "int", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | INTEGER %prec TYPE_NAME_END
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "int", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | SMALLINT %prec TYPE_NAME_END
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "smallint", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | BINARY_INTEGER %prec TYPE_NAME_END
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "binary_integer", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | TINYINT %prec TYPE_NAME_END
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "tinyint", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
            | BINARY_BIGINT %prec TYPE_NAME_END
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "binary_bigint", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
        ;

opt_float:    '(' expr_list ')'
                {
                    $$ = $2;
                }
            | /*EMPTY*/
                {
                    $$ = NULL;
                }
        ;

/*
 * SQL character data types
 * The following implements CHAR() and VARCHAR().
 */
Character:  CharacterWithLength opt_charset opt_collate
                {
                    type_word_t *type = $1;
                    type->charset = (uint8)$2;
                    type->collation = (uint8)$3;
                    $$ = type;
                }
            | CharacterWithoutLength opt_charset opt_collate
                {
                    type_word_t *type = $1;
                    type->charset = (uint8)$2;
                    type->collation = (uint8)$3;
                    $$ = type;
                }
        ;

CharacterWithLength:  character '(' SignedIconst opt_charbyte ')'
                {
                    galist_t *list = NULL;
                    if (make_type_modifiers(yyscanner, &list, $3, @3.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type modifiers failed");
                    }
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, list, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    type->is_char = $4;
                    $$ = type;
                }
               | character_national '(' SignedIconst ')'
                {
                    galist_t *list = NULL;
                    if (make_type_modifiers(yyscanner, &list, $3, @3.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type modifiers failed");
                    }
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, list, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
        ;

CharacterWithoutLength:     character
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
               | character_national
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
               | ROWID
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "rowid", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
        ;

/*
 * Type names specific to A compatibility mode.
 */
DialectAType:
            LONG_P opt_long_raw
                {
                    type_word_t *type = NULL;
                    if (og_yyget_extra(yyscanner)->core_yy_extra.stmt->session->dbcompatibility != 'A') {
                        parser_yyerror($2 ? "LONG RAW is only supported in dialect A" : "LONG is only supported in dialect A");
                    }
                    if (make_type_word(yyscanner, &type, $2 ? "long raw" : "long", NULL, @1.loc) != OG_SUCCESS) {
                        parser_yyerror("make type failed");
                    }
                    $$ = type;
                }
        ;

opt_long_raw:
            RAW                         { $$ = OG_TRUE; }
            | /*EMPTY*/ %prec TYPE_NAME_END { $$ = OG_FALSE; }
        ;

character:    CHARACTER opt_varying     { $$ = $2 ? "varchar": "char"; }
            | CHAR_P opt_varying        { $$ = $2 ? "varchar": "char"; }
            | BPCHAR opt_varying        { $$ = $2 ? "varchar": "char"; }
            | VARCHAR                   { $$ = "varchar"; }
            | VARCHAR2                  { $$ = "varchar2"; }
        ;

character_national: NCHAR opt_varying              { $$ = $2 ? "nvarchar" : "nchar"; }
            | NVARCHAR                             { $$ = "nvarchar"; }
            | NVARCHAR2                            { $$ = "nvarchar2"; }
            | NATIONAL CHARACTER opt_varying       { $$ = $3 ? "nvarchar" : "nchar"; }
            | NATIONAL CHAR_P opt_varying          { $$ = $3 ? "nvarchar" : "nchar"; }
        ;

opt_varying:
            VARYING                                    { $$ = OG_TRUE; }
            | /*EMPTY*/ %prec TYPE_NAME_END             { $$ = OG_FALSE; }
        ;

opt_charbyte: CHAR_P    { $$ = OG_TRUE; }
             | BYTE_P   { $$ = OG_FALSE; }
             | /* EMPTY */ {$$ = OG_FALSE; }
        ;

opt_charset:    CHARACTER SET charset_collate_name
                {
                    text_t name = {$3, strlen($3)};
                    uint16 charset_id = cm_get_charset_id_ex(&name);
                    if (charset_id == OG_INVALID_ID16) {
                        parser_yyerror("unknown charset option");
                    }
                    $$ = charset_id;
                }
                | /*EMPTY*/ { $$ = 0;}
        ;

charset_collate_name:
            ColId           { $$ = $1; }
            | SCONST        { $$ = $1; }
        ;

opt_collate:    COLLATE charset_collate_name
                {
                    text_t name = {$2, strlen($2)};
                    uint16 collate_id = cm_get_collation_id(&name);
                    if (collate_id == OG_INVALID_ID16) {
                        parser_yyerror("unknown collation option");
                    }
                    $$ = collate_id;
                }
                | /*EMPTY*/   %prec AT   { $$ = 0;}
        ;

/*
 * SQL date/time types
 */
ConstDatetime:
            TIMESTAMP '(' ICONST ')' opt_timezone
                {
                    galist_t *list = NULL;
                    if (make_type_modifiers(yyscanner, &list, $3, @3.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type modifiers failed");
                    }
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "timestamp", list, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    type->timezone = $5;
                    $$ = type;
                }
            | TIMESTAMP opt_timezone
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "timestamp", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    type->timezone = $2;
                    $$ = type;
                }
        ;

ConstInterval:
            INTERVAL YEAR_P opt_type_modifiers TO MONTH_P
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "interval year to month", $3, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
           | INTERVAL DAY_P opt_type_modifiers TO SECOND_P opt_type_modifiers
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "interval day to second", $3, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    type->second_typemde = $6;
                    $$ = type;
                }
        ;

opt_timezone:
            WITH_TIME ZONE                          { $$ = WITH_TIMEZONE; }
            | WITH_LOCAL TIME ZONE                  { $$ = WITH_LOCAL_TIMEZONE; }
            | WITHOUT_TIME ZONE                     { $$ = WITHOUT_TIMEZONE; }
            | WITHOUT_LOCAL TIME ZONE               { $$ = WITHOUT_TIMEZONE; }
            | /*EMPTY*/                             { $$ = WITHOUT_TIMEZONE; }
        ;

JsonType:
            JSON
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, "json", NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    $$ = type;
                }
        ;

/*
 * Name classification hierarchy.
 *
 * IDENT is the lexeme returned by the lexer for identifiers that match
 * no known keyword.  In most cases, we can accept certain keywords as
 * names, not only IDENTs.     We prefer to accept as many such keywords
 * as possible to minimize the impact of "reserved words" on programmers.
 * So, we divide names into several possible classes.  The classification
 * is chosen in part to make keywords acceptable as names wherever possible.
 */

/* Column identifier --- names that can be column, table, etc names.
 */
ColId:      IDENT                   { BISON_SQL_NAME($$, $1, @1.offset, OG_FALSE); }
            | unreserved_keyword        { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
            | col_name_keyword          { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
        ;

/* Type/function identifier --- names that can be type or function names.
 */
type_function_name:    IDENT %prec TYPE_NAME_END    { BISON_SQL_NAME($$, $1, @1.offset, OG_FALSE); }
                       | unreserved_keyword         { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
    ;

func_name:      type_function_name
                    {
                        galist_t *name_list = NULL;
                        if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &name_list) != OG_SUCCESS) {
                            parser_abort_or_yyerror("create function name list failed.");
                        }
                        expr_tree_t *expr = NULL;
                        if (sql_create_scanned_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $1, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init const expr failed");
                        }
                        expr->root->ident_quoted =
                            pl_bison_object_name_is_quoted(&og_yyget_extra(yyscanner)->raw_parse, @1.offset);
                        if (cm_galist_insert(name_list, expr) != OG_SUCCESS) {
                            parser_abort_or_yyerror("insert function list failed.");
                        }
                        $$ = name_list;
                    }
                | LONG_P
                    {
                        galist_t *name_list = NULL;
                        char *long_name = NULL;
                        BISON_SQL_NAME(long_name, $1, @1.offset, OG_TRUE);
                        if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &name_list) != OG_SUCCESS) {
                            parser_abort_or_yyerror("create function name list failed.");
                        }
                        expr_tree_t *expr = NULL;
                        if (sql_create_scanned_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, long_name, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init const expr failed");
                        }
                        if (cm_galist_insert(name_list, expr) != OG_SUCCESS) {
                            parser_abort_or_yyerror("insert function list failed.");
                        }
                        $$ = name_list;
                    }
                | ColId indirection
                    {
                        galist_t *name_list = NULL;
                        if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &name_list) != OG_SUCCESS) {
                            parser_abort_or_yyerror("create function name list failed.");
                        }
                        expr_tree_t *expr = NULL;
                        if (sql_create_scanned_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                            &expr, $1, @1.loc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("init const expr failed");
                        }
                        expr->root->ident_quoted =
                            pl_bison_object_name_is_quoted(&og_yyget_extra(yyscanner)->raw_parse, @1.offset);
                        if (cm_galist_insert(name_list, expr) != OG_SUCCESS) {
                            parser_abort_or_yyerror("insert function list failed.");
                        }
                        if (cm_galist_copy(name_list, $2)  != OG_SUCCESS) {
                            parser_abort_or_yyerror("copy function list  failed.");
                        }
                        $$ = name_list;
                    }
        ;

AexprConst: ICONST
            {
                expr_tree_t *expr = NULL;
                if (sql_create_int_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | I64CONST
            {
                expr_tree_t *expr = NULL;
                if (sql_create_bigint_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | FCONST
            {
                expr_tree_t *expr = NULL;
                if (sql_create_float_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | FCONST_F
            {
                expr_tree_t *expr = NULL;
                if (sql_create_binary_float_double_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | FCONST_D
            {
                expr_tree_t *expr = NULL;
                if (sql_create_binary_float_double_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | SCONST
            {
                expr_tree_t *expr = NULL;
                if (sql_create_scanned_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &expr, $1, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | DATE_P SCONST
            {
                expr_tree_t *expr = NULL;
                if (sql_create_datetime_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &expr, $2, DTYP_DATE, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init date expr failed");
                }
                $$ = expr;
            }
            | TIMESTAMP SCONST
            {
                expr_tree_t *expr = NULL;
                if (sql_create_datetime_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &expr, $2, DTYP_TIMESTAMP, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init timestamp expr failed");
                }
                $$ = expr;
            }
            | NCHAR SCONST
            {
                /* National character string literal (N'...') - treat as regular string */
                expr_tree_t *expr = NULL;
                if (sql_create_scanned_string_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                    &expr, $2, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | XCONST
            {
                expr_tree_t *expr = NULL;
                if (sql_create_hex_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $1, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init hex const expr failed");
                }
                $$ = expr;
            }
            | TRUE_P
            {
                expr_tree_t *expr = NULL;
                if (sql_create_bool_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, OG_TRUE, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | FALSE_P
            {
                expr_tree_t *expr = NULL;
                if (sql_create_bool_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, OG_FALSE, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | NULL_P
            {
                expr_tree_t *expr = NULL;
                if (sql_create_null_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init const expr failed");
                }
                $$ = expr;
            }
            | INTERVAL SCONST interval_type
            {
                expr_tree_t *expr = NULL;
                if (sql_create_interval_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &expr, $2, $3, @1.loc) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init interval expr failed");
                }
                $$ = expr;
            }
        ;

year_month_unit:
            YEAR_P { $$ = IUO_YEAR; }
            | MONTH_P { $$ = IUO_MONTH; }
        ;

day_hour_minute_unit:
            DAY_P       { $$ = IUO_DAY; }
            | HOUR_P    { $$ = IUO_HOUR; }
            | MINUTE_P  { $$ = IUO_MINUTE; }
        ;

opt_year_month_unit:
            TO year_month_unit      { $$ = $2; }
            | /* EMPTY */           { $$ = IUO_MAX; }

interval_type:
            year_month_unit opt_type_modifiers opt_year_month_unit
                {
                    interval_info_t info = {0};
                    int32 prec = ITVL_DEFAULT_YEAR_PREC;
                    info.type.datatype = OG_TYPE_INTERVAL_YM;
                    info.type.size = sizeof(interval_ym_t);
                    info.type.reserved = 0;
                    info.fmt = get_interval_unit($1);
                    if ($2 != NULL && $2->count > 0) {
                        if (sql_parse_datetime_precision_bison($2, @1.loc, &prec, ITVL_DEFAULT_YEAR_PREC, ITVL_MIN_YEAR_PREC, ITVL_MAX_YEAR_PREC, "YEAR") != OG_SUCCESS) {
                            parser_abort_or_yyerror("invalid year precision");
                        }
                    }
                    if ($3 != IUO_MAX) {
                        if ($1 != IUO_YEAR) {
                            parser_yyerror("invalid field name");
                        }
                        info.fmt |= get_interval_unit($3);
                    }
                    info.type.year_prec = (uint8)prec;
                    $$ = info;
                }
            | day_hour_minute_unit opt_type_modifiers
                {
                    interval_info_t info = {0};
                    int32 prec = ITVL_DEFAULT_DAY_PREC;
                    info.type.datatype = OG_TYPE_INTERVAL_DS;
                    info.type.size = sizeof(interval_ds_t);
                    info.type.frac_prec = 0;
                    info.fmt = get_interval_unit($1);
                    if ($2 != NULL && $2->count > 0) {
                        if (sql_parse_datetime_precision_bison($2, @1.loc, &prec, ITVL_DEFAULT_DAY_PREC, ITVL_MIN_DAY_PREC,
                            ITVL_MAX_DAY_PREC, ds_unit_to_str($1)) != OG_SUCCESS) {
                            parser_abort_or_yyerror("invalid day precision");
                        }
                    }
                    info.type.day_prec = (uint8)prec;
                    $$ = info;
                }
            | day_hour_minute_unit opt_type_modifiers TO day_hour_minute_unit
                {
                    if ($4 < $1) {
                        parser_yyerror("-- invalid field name");
                    }
                    interval_info_t info = {0};
                    int32 day_prec = ITVL_DEFAULT_DAY_PREC;
                    info.type.datatype = OG_TYPE_INTERVAL_DS;
                    info.type.size = sizeof(interval_ds_t);
                    info.fmt = get_interval_unit($1) | generate_interval_unit($1, $4);
                    if ($2 != NULL && $2->count > 0) {
                        if (sql_parse_datetime_precision_bison($2, @1.loc, &day_prec, ITVL_DEFAULT_DAY_PREC, ITVL_MIN_DAY_PREC,
                            ITVL_MAX_DAY_PREC, ds_unit_to_str($1)) != OG_SUCCESS) {
                            parser_abort_or_yyerror("invalid day precision");
                        }
                    }
                    info.type.day_prec = (uint8)day_prec;
                    info.type.frac_prec = 0;
                    $$ = info;
                }
            | day_hour_minute_unit opt_type_modifiers TO SECOND_P opt_type_modifiers
                {
                    interval_info_t info = {0};
                    int32 day_prec = ITVL_DEFAULT_DAY_PREC;
                    int32 frac_prec = ITVL_DEFAULT_SECOND_PREC;
                    info.type.datatype = OG_TYPE_INTERVAL_DS;
                    info.type.size = sizeof(interval_ds_t);
                    info.fmt = get_interval_unit($1) | generate_interval_unit($1, IUO_SECOND);
                    if ($2 != NULL && $2->count > 0) {
                        if (sql_parse_datetime_precision_bison($2, @1.loc, &day_prec, ITVL_DEFAULT_DAY_PREC, ITVL_MIN_DAY_PREC,
                            ITVL_MAX_DAY_PREC, ds_unit_to_str($1)) != OG_SUCCESS) {
                            parser_abort_or_yyerror("invalid day precision");
                        }
                    }
                    if ($5 != NULL && $5->count > 0) {
                        if (sql_parse_datetime_precision_bison($5, @4.loc, &frac_prec, ITVL_DEFAULT_SECOND_PREC, ITVL_MIN_SECOND_PREC,
                            ITVL_MAX_SECOND_PREC, "fractional second") != OG_SUCCESS) {
                            parser_abort_or_yyerror("invalid second precision");
                        }
                    }
                    info.type.day_prec = (uint8)day_prec;
                    info.type.frac_prec = (uint8)frac_prec;
                    $$ = info;
                }
            | SECOND_P opt_type_modifiers
                {
                    interval_info_t info = {0};
                    int32 lead_prec = ITVL_DEFAULT_DAY_PREC;
                    int32 frac_prec = ITVL_DEFAULT_SECOND_PREC;
                    info.type.datatype = OG_TYPE_INTERVAL_DS;
                    info.type.size = sizeof(interval_ds_t);
                    info.fmt = IU_SECOND;
                    if ($2 != NULL && $2->count > 0) {
                        if (sql_parse_second_precision_bison($2, @1.loc, &lead_prec, &frac_prec) != OG_SUCCESS) {
                            parser_abort_or_yyerror("invalid second precision");
                        }
                    }
                    info.type.day_prec = (uint8)lead_prec;
                    info.type.frac_prec = (uint8)frac_prec;
                    $$ = info;
                }
        ;

UpdateStmt: UPDATE hint_string from_list SET set_clause_list where_or_current_clause return_clause
            {
                sql_update_t *update_context = NULL;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (sql_alloc_mem(stmt->context, sizeof(sql_update_t), (void **)&update_context)) {
                    parser_abort_or_yyerror("alloc mem failed.");
                }
                if (sql_init_update(og_yyget_extra(yyscanner)->core_yy_extra.stmt, update_context) != OG_SUCCESS) {
                    parser_abort_or_yyerror("init sql_update_t failed.");
                }
                if ($2) {
                    og_get_hint_info(stmt, $2, &update_context->hint_info);
                }

                sql_join_node_t *join_node = $3;
                sql_array_concat(&update_context->query->tables, &join_node->tables);
                update_context->query->join_assist.join_node = join_node;
                update_context->query->join_assist.outer_node_count = sql_outer_join_count(join_node);
                if (update_context->query->join_assist.outer_node_count > 0) {
                    sql_parse_join_set_table_nullable(update_context->query->join_assist.join_node);
                }
                sql_remove_join_table(stmt, update_context->query);

                if (bison_current_pending_ssa(yyscanner)->count > 0) {
                    if (attach_pending_subselects_to_query(update_context->query,
                        bison_current_pending_ssa(yyscanner)) != OG_SUCCESS) {
                        parser_abort_or_yyerror("attach subselects failed");
                    }
                }

                BISON_ABORT_IFERR(cm_galist_copy(update_context->pairs, $5));
                update_context->query->cond = $6;
                update_context->ret_columns = $7;
                if (sql_set_table_qb_name(stmt, update_context->query) != OG_SUCCESS) {
                    parser_abort_or_yyerror("sql_set_table_qb_name failed ");
                }
                $$ = update_context;
            }
        ;

/* Column label --- allowed labels in "AS" clauses.
 * This presently includes *all* Postgres keywords.
 */
ColLabel:   IDENT                                   { BISON_SQL_NAME($$, $1, @1.offset, OG_FALSE); }
            | unreserved_keyword                    { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
            | col_name_keyword                      { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
            | reserved_keyword                      { BISON_SQL_NAME($$, $1, @1.offset, OG_TRUE); }
        ;

opt_merge_where_condition:
            WHERE cond_tree_expr                { $$ = $2; }
            | /* EMPTY */                       { $$ = NULL; }        ;

/* Consume branch comments like the native parser. Only MERGE supplies statement hints. */
merge_update:
            UPDATE hint_string SET set_clause_list
                {
                    sql_update_t *update_context = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(sql_update_t), (void **)&update_context) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_update(og_yyget_extra(yyscanner)->core_yy_extra.stmt, update_context) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init sql_update_t failed.");
                    }
                    BISON_ABORT_IFERR(cm_galist_copy(update_context->pairs, $4));
                    $$ = update_context;
                }
        ;

merge_column_list:
        insert_column_item
        {
            galist_t *list = NULL;
            BISON_ABORT_IFERR(sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list));
            BISON_ABORT_IFERR(cm_galist_insert(list, $1));
            $$ = list;
        }
        | merge_column_list ',' insert_column_item
        {
            galist_t *list = $1;
            BISON_ABORT_IFERR(cm_galist_insert(list, $3));
            $$ = list;
        }
        ;

merge_insert:
            INSERT hint_string '(' merge_column_list ')' values_clause
                {
                    sql_insert_t *insert_ctx = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_insert(stmt, insert_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init insert context failed ");
                    }
                    insert_ctx->flags |= INSERT_COLS_SPECIFIED;
                    insert_ctx->pairs = $6;
                    column_value_pair_t *pair = NULL;
                    galist_t *columns = $4;
                    column_parse_info *column = NULL;
                    if (insert_ctx->pairs->count != columns->count) {
                        parser_yyerror("insert columns and values not matched");
                    }
                    for (uint32 i = 0; i < insert_ctx->pairs->count; i++) {
                        column = (column_parse_info*)cm_galist_get(columns, i);
                        pair = (column_value_pair_t*)cm_galist_get(insert_ctx->pairs, i);
                        pair->column_name.value = column->col_name;
                    }
                    insert_ctx->pairs_count = ((column_value_pair_t*)cm_galist_get(insert_ctx->pairs, 0))->exprs->count;
                    $$ = insert_ctx;
                }
            | INSERT hint_string values_clause
                {
                    sql_insert_t *insert_ctx = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(sql_insert_t), (void **)&insert_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_insert(stmt, insert_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init insert context failed ");
                    }
                    insert_ctx->pairs = $3;
                    insert_ctx->pairs_count = ((column_value_pair_t*)cm_galist_get(insert_ctx->pairs, 0))->exprs->count;
                    $$ = insert_ctx;
                }
        ;

merge_when_update_clause: WHEN MATCHED THEN merge_update                        { $$ = $4; }
            ;

merge_when_insert_clause: WHEN NOT MATCHED THEN merge_insert                    { $$ = $5; }
        ;

merge_when_list:
            merge_when_update_clause opt_merge_where_condition merge_when_insert_clause opt_merge_where_condition
                {
                    merge_when_clause *merge_when = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(merge_when_clause), (void **)&merge_when) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    merge_when->update_ctx = $1;
                    merge_when->update_filter_cond = $2;
                    merge_when->insert_ctx = $3;
                    merge_when->insert_filter_cond = $4;
                    $$ = merge_when;
                }
            | merge_when_insert_clause opt_merge_where_condition merge_when_update_clause opt_merge_where_condition
                {
                    merge_when_clause *merge_when = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(merge_when_clause), (void **)&merge_when) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    merge_when->update_ctx = $3;
                    merge_when->update_filter_cond = $4;
                    merge_when->insert_ctx = $1;
                    merge_when->insert_filter_cond = $2;
                    $$ = merge_when;
                }
            | merge_when_insert_clause opt_merge_where_condition
                {
                    merge_when_clause *merge_when = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(merge_when_clause), (void **)&merge_when) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    merge_when->insert_ctx = $1;
                    merge_when->insert_filter_cond = $2;
                    $$ = merge_when;
                }
            | merge_when_update_clause opt_merge_where_condition
                {
                    merge_when_clause *merge_when = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(merge_when_clause), (void **)&merge_when) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    merge_when->update_ctx = $1;
                    merge_when->update_filter_cond = $2;
                    $$ = merge_when;
                }
        ;

MergeStmt:
            MERGE hint_string INTO dml_target
            USING table_ref
            ON '(' cond_tree_expr ')'
            merge_when_list
                {
                    sql_merge_t *merge_ctx = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(sql_merge_t), (void **)&merge_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_merge(stmt, merge_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init merge context failed ");
                    }
                    if ($2) {
                        og_get_hint_info(stmt, $2, &merge_ctx->hint_info);
                    }
                    sql_table_t *merge_into_table = $4;
                    merge_into_table->id = 0;
                    if (sql_array_put(&merge_ctx->query->tables, merge_into_table) != OG_SUCCESS) {
                        parser_abort_or_yyerror("put table into merge_ctx failed ");
                    }
                    sql_join_node_t *merge_into_join_node = NULL;
                    if (sql_create_join_node(stmt, JOIN_TYPE_NONE, merge_into_table, NULL, NULL, NULL, &merge_into_join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    sql_join_node_t *merge_using_join_node = $6;
                    if (merge_using_join_node->type != JOIN_TYPE_NONE) {
                        parser_yyerror("expect select query after 'USING'");
                    }
                    sql_table_t *merge_using_table = (sql_table_t*)sql_array_get(&merge_using_join_node->tables, 0);
                    merge_using_table->id = 1;
                    if (sql_array_put(&merge_ctx->query->tables, merge_using_table) != OG_SUCCESS) {
                        parser_abort_or_yyerror("put table into merge_ctx failed ");
                    }
                    if (sql_create_join_node(stmt, JOIN_TYPE_COMMA, NULL, NULL, merge_into_join_node, merge_using_join_node,
                        &merge_ctx->query->join_assist.join_node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create join node failed.");
                    }
                    merge_ctx->query->cond = $9;
                    merge_ctx->insert_ctx = $11->insert_ctx;
                    merge_ctx->insert_filter_cond = $11->insert_filter_cond;
                    merge_ctx->update_ctx = $11->update_ctx;
                    merge_ctx->update_filter_cond = $11->update_filter_cond;
                    if (merge_ctx->insert_ctx) {
                        merge_ctx->insert_ctx->table = merge_into_table;
                    }
                    if (merge_ctx->update_ctx) {
                        if (sql_array_put(&merge_ctx->update_ctx->query->tables, merge_into_table) != OG_SUCCESS) {
                            parser_abort_or_yyerror("put table failed.");
                        }
                    }
                    if (bison_current_pending_ssa(yyscanner)->count > 0) {
                        if (attach_pending_subselects_to_query(merge_ctx->query,
                            bison_current_pending_ssa(yyscanner)) != OG_SUCCESS) {
                            parser_abort_or_yyerror("attach subselects failed");
                        }
                    }
                    if (sql_set_table_qb_name(stmt, merge_ctx->query) != OG_SUCCESS) {
                        parser_abort_or_yyerror("sql_set_table_qb_name failed ");
                    }
                    $$ = merge_ctx;
                }
        ;

ReplaceStmt:
            REPLACE hint_string opt_into insert_target '(' insert_column_list ')' values_clause
                {
                    sql_replace_t *replace_ctx = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(sql_replace_t), (void **)&replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_replace(stmt, replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init replace context failed ");
                    }
                    sql_insert_t *insert_ctx = &(replace_ctx->insert_ctx);
                    if ($2) {
                        og_get_hint_info(stmt, $2, &insert_ctx->hint_info);
                    }
                    insert_ctx->table = $4;
                    insert_ctx->flags |= INSERT_COLS_SPECIFIED;
                    insert_ctx->pairs = $8;
                    column_value_pair_t *pair = NULL;
                    galist_t *columns = $6;
                    column_parse_info *column = NULL;
                    if (insert_ctx->pairs->count != columns->count) {
                        parser_yyerror("insert columns and values not matched");
                    }
                    for (uint32 i = 0; i < insert_ctx->pairs->count; i++) {
                        column = (column_parse_info*)cm_galist_get(columns, i);
                        if (!insert_column_matches_target(column, insert_ctx->table)) {
                            parser_yyerror("invalid column name");
                        }

                        pair = (column_value_pair_t*)cm_galist_get(insert_ctx->pairs, i);
                        pair->column_name.value = column->col_name;
                    }
                    insert_ctx->pairs_count = ((column_value_pair_t*)cm_galist_get(insert_ctx->pairs, 0))->exprs->count;
                    if (bison_current_pending_ssa(yyscanner)->count > 0) {
                        sql_create_array(stmt->context, &insert_ctx->ssa, "SUB-SELECT", OG_MAX_SUBSELECT_EXPRS);
                        sql_array_concat(&insert_ctx->ssa, bison_current_pending_ssa(yyscanner));
                        sql_array_reset(bison_current_pending_ssa(yyscanner));
                    }
                    $$ = replace_ctx;
                }
            | REPLACE hint_string opt_into insert_target '(' insert_column_list ')' subquery_select
                {
                    sql_replace_t *replace_ctx = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(sql_replace_t), (void **)&replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_replace(stmt, replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init replace context failed ");
                    }
                    sql_insert_t *insert_ctx = &(replace_ctx->insert_ctx);
                    if ($2) {
                        og_get_hint_info(stmt, $2, &insert_ctx->hint_info);
                    }
                    insert_ctx->table = $4;
                    insert_ctx->flags |= INSERT_COLS_SPECIFIED;
                    if (column_list_to_column_pairs(stmt, $6, insert_ctx)) {
                        parser_abort_or_yyerror("create column pairs failed.");
                    }
                    insert_ctx->select_ctx = $8;
                    insert_ctx->select_ctx->type = SELECT_AS_VALUES;
                    if (bison_current_pending_ssa(yyscanner)->count > 0) {
                        sql_create_array(stmt->context, &insert_ctx->ssa, "SUB-SELECT", OG_MAX_SUBSELECT_EXPRS);
                        sql_array_concat(&insert_ctx->ssa, bison_current_pending_ssa(yyscanner));
                        sql_array_reset(bison_current_pending_ssa(yyscanner));
                    }
                    $$ = replace_ctx;
                }
            | REPLACE hint_string opt_into insert_target values_clause
                {
                    sql_replace_t *replace_ctx = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(sql_replace_t), (void **)&replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_replace(stmt, replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init replace context failed ");
                    }
                    sql_insert_t *insert_ctx = &(replace_ctx->insert_ctx);
                    if ($2) {
                        og_get_hint_info(stmt, $2, &insert_ctx->hint_info);
                    }
                    insert_ctx->table = $4;
                    insert_ctx->pairs = $5;
                    insert_ctx->pairs_count = ((column_value_pair_t*)cm_galist_get(insert_ctx->pairs, 0))->exprs->count;
                    if (bison_current_pending_ssa(yyscanner)->count > 0) {
                        sql_create_array(stmt->context, &insert_ctx->ssa, "SUB-SELECT", OG_MAX_SUBSELECT_EXPRS);
                        sql_array_concat(&insert_ctx->ssa, bison_current_pending_ssa(yyscanner));
                        sql_array_reset(bison_current_pending_ssa(yyscanner));
                    }
                    $$ = replace_ctx;
                }
            | REPLACE hint_string opt_into insert_target subquery_select
                {
                    sql_replace_t *replace_ctx = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(sql_replace_t), (void **)&replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_replace(stmt, replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init replace context failed ");
                    }
                    sql_insert_t *insert_ctx = &(replace_ctx->insert_ctx);
                    if ($2) {
                        og_get_hint_info(stmt, $2, &insert_ctx->hint_info);
                    }
                    insert_ctx->table = $4;
                    insert_ctx->select_ctx = $5;
                    insert_ctx->select_ctx->type = SELECT_AS_VALUES;
                    if (bison_current_pending_ssa(yyscanner)->count > 0) {
                        sql_create_array(stmt->context, &insert_ctx->ssa, "SUB-SELECT", OG_MAX_SUBSELECT_EXPRS);
                        sql_array_concat(&insert_ctx->ssa, bison_current_pending_ssa(yyscanner));
                        sql_array_reset(bison_current_pending_ssa(yyscanner));
                    }
                    $$ = replace_ctx;
                }
            | REPLACE hint_string opt_into insert_target SET replace_set_clause_list
                {
                    sql_replace_t *replace_ctx = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(sql_replace_t), (void **)&replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if (sql_init_replace(stmt, replace_ctx) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init replace context failed ");
                    }
                    sql_insert_t *insert_ctx = &(replace_ctx->insert_ctx);
                    if ($2) {
                        og_get_hint_info(stmt, $2, &insert_ctx->hint_info);
                    }
                    insert_ctx->table = $4;
                    insert_ctx->pairs = $6;
                    column_value_pair_t *pair = NULL;
                    var_word_t var;
                    for (uint32 i = 0; i < insert_ctx->pairs->count; i++) {
                        pair = (column_value_pair_t*)cm_galist_get(insert_ctx->pairs, i);
                        var = pair->column_expr->root->word;
                        /* PL represents omitted qualifiers as zero-length CM_NULL_TEXT. */
                        if (!CM_IS_EMPTY(&var.column.user.value) &&
                            !cm_text_equal_ins(&var.column.user.value, &insert_ctx->table->user.value)) {
                            parser_yyerror("invalid column name");
                        }
                        if (!CM_IS_EMPTY(&var.column.table.value) &&
                            !cm_text_equal_ins(&var.column.table.value, &insert_ctx->table->name.value) &&
                            !cm_text_equal_ins(&var.column.table.value, &insert_ctx->table->alias.value)) {
                            parser_yyerror("invalid column name");
                        }
                        pair->column_name = var.column.name;
                    }
                    insert_ctx->pairs_count++;
                    insert_ctx->flags |= INSERT_COLS_SPECIFIED;
                    if (bison_current_pending_ssa(yyscanner)->count > 0) {
                        sql_create_array(stmt->context, &insert_ctx->ssa, "SUB-SELECT", OG_MAX_SUBSELECT_EXPRS);
                        sql_array_concat(&insert_ctx->ssa, bison_current_pending_ssa(yyscanner));
                        sql_array_reset(bison_current_pending_ssa(yyscanner));
                    }
                    $$ = replace_ctx;
                }
        ;

replace_set_clause_list:
            single_set_clause
                {
                    galist_t *list = NULL;
                    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create column pair list failed.");
                    }
                    BISON_ABORT_IFERR(cm_galist_insert(list, $1));
                    $$ = list;
                }
            | replace_set_clause_list ',' single_set_clause
                {
                    galist_t *list = $1;
                    BISON_ABORT_IFERR(cm_galist_insert(list, $3));
                    $$ = list;
                }
        ;

opt_if_exists: IF_P EXISTS                      { $$ = true; }
        | /*EMPTY*/        %prec UMINUS       { $$ = false; }
        ;

opt_or_replace: OR REPLACE                      { $$ = true; }
        | /*EMPTY*/                             { $$ = false; }
        ;

opt_drop_behavior:
            CASCADE                             { $$ = true; }
            | CASCADE CONSTRAINTS               { $$ = true; }
            | /* EMPTY */                       { $$ = false; /* default */ }
        ;

opt_cascade:
            CASCADE                             { $$ = true; }
            | /* EMPTY */                       { $$ = false; /* default */ }
        ;

opt_purge:
            PURGE                               { $$ = true; }
            | /* EMPTY */                       { $$ = false; }
        ;

opt_temporary:
            TEMPORARY                           { $$ = true; }
            | /* EMPTY */                       { $$ = false; }
        ;

on_list:
 	        ON any_name
 	            {
 	                $$ = $2;
 	            }
 	        | /*EMPTY*/
 	            {
 	                $$ = NULL;
 	            }
 	    ;

any_name:
            ColId
                {
                    name_with_owner *ret = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(name_with_owner), (void **)&ret) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed.");
                    }
                    ret->owner.str = NULL;
                    ret->owner.len = 0;
                    ret->name_offset = @1.offset;
                    ret->name.str = $1;
                    ret->name.len = strlen($1);
                    ret->loc = @1.loc;
                    $$ = ret;
                }
            | ColId '.' ColId
                {
                    name_with_owner *ret = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, sizeof(name_with_owner), (void **)&ret) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed.");
                    }
                    text_t owner;
                    cm_str2text($1, &owner);
                    BISON_ABORT_IFERR(sql_copy_name(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                        &owner, &ret->owner));
                    ret->name_offset = @3.offset;
                    ret->name.str = $3;
                    ret->name.len = strlen($3);
                    ret->loc = @1.loc;
                    $$ = ret;
                }
        ;

/* Complete each component before requesting the next token. The lexer emits a
 * boundary marker before the header, so LAC cannot skip CREATE preparation on
 * an invalid header. Qualification remains part of the name grammar. */
pl_object_name_part:
            ColId
                {
                    og_yyget_extra(yyscanner)->raw_parse.pl_object_name_part_complete = OG_TRUE;
                    $$ = $1;
                }
        ;

pl_object_name:
            pl_object_name_part
                {
                    if (pl_bison_make_object_name(yyscanner, NULL, $1, -1, @1.offset, @1.loc, &$$) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare PLSQL object name failed");
                    }
                }
            | pl_object_name_part '.' pl_object_name_part
                {
                    if (pl_bison_make_object_name(yyscanner, $1, $3, @1.offset, @3.offset, @1.loc,
                        &$$) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare qualified PLSQL object name failed");
                    }
                }
            | pl_object_name_part '.' pl_object_name_part '.' pl_extra_object_name_parts
                {
                    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
                    int object_name_end = extra->raw_parse.pl_object_name_end;
                    if (pl_bison_make_object_name(yyscanner, NULL, $1, -1, @1.offset, @1.loc,
                        &$$) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare multi-part PLSQL object name failed");
                    }
                    /* Native PL keeps the first component when a name has three to six components. */
                    extra->raw_parse.pl_object_name_end = object_name_end;
                }
        ;

pl_extra_object_name_parts:
            pl_object_name_part
                {
                    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
                    if (pl_bison_object_name_end(yyscanner, @1.offset,
                        &extra->raw_parse.pl_object_name_end) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare extra PLSQL object name part failed");
                    }
                    $$ = 3;
                }
            | pl_extra_object_name_parts '.' pl_object_name_part
                {
                    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
                    if ($1 >= MAX_EXTRA_TEXTS) {
                        OG_SRC_THROW_ERROR(@2.loc, ERR_SQL_SYNTAX_ERROR, "too many '.' found");
                        YYABORT;
                    }
                    if (pl_bison_object_name_end(yyscanner, @3.offset,
                        &extra->raw_parse.pl_object_name_end) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare extra PLSQL object name part failed");
                    }
                    $$ = $1 + 1;
                }
        ;

pl_trigger_table_name:
            pl_object_name_part
                {
                    if (pl_bison_make_raw_object_name(yyscanner, NULL, $1, -1, @1.offset, &$$) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare trigger table name failed");
                    }
                }
            | pl_object_name_part '.' pl_object_name_part
                {
                    if (pl_bison_make_raw_object_name(yyscanner, $1, $3, @1.offset, @3.offset, &$$) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare qualified trigger table name failed");
                    }
                    /* A trigger table has at most two name components. A
                     * following dot belongs to the invalid body/header. */
                    base_yy_raw_parse_state_t *state = &og_yyget_extra(yyscanner)->raw_parse;
                    if (state->pl_object_name_mode) {
                        state->pl_object_name_suffix = PL_NAME_SUFFIX_TRIGGER_HEADER;
                    }
                }
        ;

DropStmt:   DROP opt_temporary TABLE_P opt_if_exists any_name opt_drop_behavior opt_purge
                {
                    knl_drop_def_t *def = NULL;
                    knl_dictionary_t dc;
                    dc.type = DICT_TYPE_TABLE;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    def->temp = $2;
                    def->owner = $5->owner;
                    def->name = $5->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    if ($6) {
                        def->options |= DROP_CASCADE_CONS;
                    }
                    def->purge = $7;
                    if (!$4) {
                        if (knl_open_dc_with_public(&stmt->session->knl_session, &def->owner, OG_TRUE, &def->name, &dc) != OG_SUCCESS) {
                            if (cm_get_error_code() == ERR_TABLE_OR_VIEW_NOT_EXIST) {
                                cm_try_set_error_loc($5->loc);
                            }
                            parser_abort_or_yyerror("The table does not exist");
                        }
                        knl_close_dc(&dc);
                    } else {
                        def->options |= DROP_IF_EXISTS;
                    }
                    $$ = def;
                }
            | DROP INDEX_P opt_if_exists any_name on_list
                {
                    knl_drop_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_INDEX;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if ($3) {
                        def->options |= DROP_IF_EXISTS;
                    }
                    def->owner = $4->owner;
                    def->name = $4->name;
                    if ($5) {
 	                    def->ex_owner = $5->owner;
 	                    def->ex_name = $5->name;
 	                }
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    if ($5 && def->ex_owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->ex_owner);
                    }
                    if ($5 && (cm_compare_text_ins(&def->owner, &def->ex_owner) != 0)) {
                        parser_yyerror("index user is not consistent with table user");
                    }
                    $$ = def;
                }
            | DROP SEQUENCE opt_if_exists any_name
                {
                    knl_drop_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_SEQUENCE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if ($3) {
                        def->options |= DROP_IF_EXISTS;
                    }
                    def->owner = $4->owner;
                    def->name = $4->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    $$ = def;
                }
            | DROP TABLESPACE any_name opt_drop_tbsp
                {
                    knl_drop_space_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_TABLESPACE;
                    if ($3->owner.str != NULL) {
                        parser_yyerror("incorrect tablespace name");
                    }
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_space_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->obj_name = $3->name;
                    def->options |= $4;
                    $$ = def;
                }
            | DROP VIEW opt_if_exists any_name opt_drop_behavior
                {
                    knl_drop_def_t *def = NULL;
                    knl_dictionary_t dc;
                    dc.type = OGSQL_TYPE_DROP_VIEW;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_VIEW;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    def->owner = $4->owner;
                    def->name = $4->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    if ($5) {
                        def->options |= DROP_CASCADE_CONS;
                    }
                    if (!$3) {
                        if (knl_open_dc_with_public(&stmt->session->knl_session, &def->owner, OG_TRUE, &def->name, &dc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("The view does not exist");
                        }
                        knl_close_dc(&dc);
                    } else {
                        def->options |= DROP_IF_EXISTS;
                    }
                    $$ = def;
                }
            | DROP USER opt_if_exists UserId opt_cascade
                {
                    knl_drop_user_t *def = NULL;
                    text_t user;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_USER;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_user_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    if ($3) {
                        def->options |= DROP_IF_EXISTS;
                    }
                    if (contains_nonnaming_char($4)) {
                        parser_yyerror("invalid user name");
                    }
                    cm_str2text($4, &user);
                    if (sql_copy_prefix_tenant(stmt, (text_t *)&user, &def->owner, sql_copy_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy prefix tenant failed");
                    }
                    def->purge = $5;
                    $$ = def;
                }
            | DROP TENANT opt_if_exists role_or_tenant_name opt_cascade
                {
                    knl_drop_tenant_t *def = NULL;
                    text_t tenant;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_TENANT;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_tenant_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    CM_MAGIC_SET(def, knl_drop_tenant_t);
                    if ($3) {
                        def->options |= DROP_IF_EXISTS;
                    }
                    if (contains_nonnaming_char($4)) {
                        OG_SRC_THROW_ERROR(@4.loc, ERR_SQL_SYNTAX_ERROR, "invalid variant/object name was found");
                        YYABORT;
                    }
                    cm_str2text($4, &tenant);
                    if (sql_copy_name(stmt->context, &tenant, &def->name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed");
                    }
                    if ($5) {
                        def->options |= DROP_CASCADE_CONS;
                    }
                    $$ = def;
                }
            | DROP opt_public SYNONYM opt_if_exists any_name opt_force
                {
                    knl_drop_def_t *def = NULL;
                    text_t public_user = { PUBLIC_USER, (uint32)strlen(PUBLIC_USER) };
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_SYNONYM;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if ($4) {
                        def->options |= DROP_IF_EXISTS;
                    }
                    if ($5->owner.str != NULL) {
                        if ($2) {
                            if (cm_compare_text_str_ins(&($5->owner), PUBLIC_USER) != 0) {
                                parser_yyerror("owner of object should be public");
                            }
                            if (sql_copy_name(stmt->context, &public_user, &def->owner) != OG_SUCCESS) {
                                parser_abort_or_yyerror("copy name failed");
                            }
                        } else if (sql_copy_prefix_tenant(stmt, &($5->owner), &def->owner, sql_copy_name) != OG_SUCCESS) {
                            parser_abort_or_yyerror("copy name failed");
                        }
                        def->name = $5->name;
                    } else {
                        if ($2 && sql_copy_text(stmt->context, &public_user, &def->owner) != OG_SUCCESS) {
                            parser_abort_or_yyerror("copy name failed");
                        } else if (!$2) {
                            cm_str2text(stmt->session->curr_schema, &def->owner);
                        }
                        def->name = $5->name;
                    }
                    if ($6) {
                        def->options |= DROP_CASCADE_CONS;
                    }
                    $$ = def;
                }
            | DROP ROLE UserId
                {
                    knl_drop_def_t *def = NULL;
                    text_t user;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_ROLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    cm_str2text($3, &user);
                    if (sql_copy_name(stmt->context, &user, &def->name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed");
                    }
                    $$ = def;
                }
            | DROP PROFILE DEFAULT opt_cascade
                {
                    parser_yyerror("cannot drop " DEFAULT_PROFILE_NAME " profile");
                }
            | DROP PROFILE ColId opt_cascade
                {
                    knl_drop_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_PROFILE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->name.str = bison_sql_upper_name(yyscanner, $3, @3.offset);
                    if (def->name.str == NULL) {
                        parser_abort_or_yyerror("copy profile name failed");
                    }
                    def->name.len = strlen(def->name.str);
                    if ($4) {
                        def->options |= DROP_CASCADE_CONS;
                    }
                    $$ = def;
                }
            | DROP DIRECTORY ColId
                {
                    knl_drop_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_DIRECTORY;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->name.str = bison_sql_upper_name(yyscanner, $3, @3.offset);
                    if (def->name.str == NULL) {
                        parser_abort_or_yyerror("copy directory name failed");
                    }
                    def->name.len = strlen(def->name.str);
                    $$ = def;
                }
            | DROP FUNCTION opt_if_exists any_name
                {
                    pl_drop_def_t *drop_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(pl_drop_def_t), (void **)&drop_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    stmt->context->type = OGSQL_TYPE_DROP_FUNC;
                    drop_def->type = PL_FUNCTION;
                    if ($3) {
                        drop_def->option |= DROP_IF_EXISTS;
                    }
                    sql_init_udo(&drop_def->obj);
                    drop_def->obj.user = $4->owner;
                    drop_def->obj.name = $4->name;
                    if (drop_def->obj.user.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &drop_def->obj.user);
                    }
                    $$ = drop_def;
                }
            | DROP PROCEDURE opt_if_exists any_name
                {
                    pl_drop_def_t *drop_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(pl_drop_def_t), (void **)&drop_def)) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    stmt->context->type = OGSQL_TYPE_DROP_PROC;
                    drop_def->type = PL_PROCEDURE;
                    if ($3) {
                        drop_def->option |= DROP_IF_EXISTS;
                    }
                    sql_init_udo(&drop_def->obj);
                    drop_def->obj.user = $4->owner;
                    drop_def->obj.name = $4->name;
                    if (drop_def->obj.user.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &drop_def->obj.user);
                    }
                    $$ = drop_def;
                }
            | DROP TRIGGER opt_if_exists any_name
                {
                    pl_drop_def_t *drop_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(pl_drop_def_t), (void **)&drop_def)) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    stmt->context->type = OGSQL_TYPE_DROP_TRIG;
                    drop_def->type = PL_PROCEDURE;
                    if ($3) {
                        drop_def->option |= DROP_IF_EXISTS;
                    }
                    sql_init_udo(&drop_def->obj);
                    drop_def->obj.user = $4->owner;
                    drop_def->obj.name = $4->name;
                    if (drop_def->obj.user.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &drop_def->obj.user);
                    }
                    $$ = drop_def;
                }
            | DROP PACKAGE opt_if_exists any_name
                {
                    pl_drop_def_t *drop_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(pl_drop_def_t), (void **)&drop_def)) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    stmt->context->type = OGSQL_TYPE_DROP_PACK_SPEC;
                    drop_def->type = PL_PACKAGE_SPEC;
                    if ($3) {
                        drop_def->option |= DROP_IF_EXISTS;
                    }
                    sql_init_udo(&drop_def->obj);
                    drop_def->obj.user = $4->owner;
                    drop_def->obj.name = $4->name;
                    if (drop_def->obj.user.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &drop_def->obj.user);
                    }
                    $$ = drop_def;
                }
            | DROP PACKAGE BODY_P opt_if_exists any_name
                {
                    pl_drop_def_t *drop_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(pl_drop_def_t), (void **)&drop_def)) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    stmt->context->type = OGSQL_TYPE_DROP_PACK_BODY;
                    drop_def->type = PL_PACKAGE_BODY;
                    if ($4) {
                        drop_def->option |= DROP_IF_EXISTS;
                    }
                    sql_init_udo(&drop_def->obj);
                    drop_def->obj.user = $5->owner;
                    drop_def->obj.name = $5->name;
                    if (drop_def->obj.user.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &drop_def->obj.user);
                    }
                    $$ = drop_def;
                }
            | DROP TYPE_P opt_if_exists any_name opt_force
                {
                    pl_drop_def_t *drop_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(pl_drop_def_t), (void **)&drop_def)) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    stmt->context->type = OGSQL_TYPE_DROP_TYPE_SPEC;
                    drop_def->type = PL_TYPE_SPEC;
                    if ($3) {
                        drop_def->option |= DROP_IF_EXISTS;
                    }
                    sql_init_udo(&drop_def->obj);
                    drop_def->obj.user = $4->owner;
                    drop_def->obj.name = $4->name;
                    if (drop_def->obj.user.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &drop_def->obj.user);
                    }
                    if ($5) {
                        drop_def->option |= DROP_TYPE_FORCE;
                    }
                    $$ = drop_def;
                }
            | DROP TYPE_P BODY_P opt_if_exists any_name opt_force
                {
                    pl_drop_def_t *drop_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(pl_drop_def_t), (void **)&drop_def)) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    stmt->context->type = OGSQL_TYPE_DROP_TYPE_BODY;
                    drop_def->type = PL_TYPE_BODY;
                    if ($4) {
                        drop_def->option |= DROP_IF_EXISTS;
                    }
                    sql_init_udo(&drop_def->obj);
                    drop_def->obj.user = $5->owner;
                    drop_def->obj.name = $5->name;
                    if (drop_def->obj.user.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &drop_def->obj.user);
                    }
                    if ($6) {
                        drop_def->option |= DROP_TYPE_FORCE;
                    }
                    $$ = drop_def;
                }
            | DROP DATABASE ddl_passthrough_tail
                {
                    OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "DROP DATABASE");
                    YYABORT;
                    $$ = NULL;
                }
            | DROP LIBRARY opt_if_exists any_name
                {
                    knl_drop_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_DROP_LIBRARY;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_drop_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if ($3) {
                        def->options |= DROP_IF_EXISTS;
                    }
                    def->owner = $4->owner;
                    def->name = $4->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    $$ = def;
                }
        ;

AlterSystemStmt:
            ALTER SYSTEM_P SWITCH LOGFILE
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_SWITCHLOG;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P SET alter_system_param_name '=' alter_system_param_value opt_set_scope
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->is_coord_conn = IS_COORD_CONN(stmt->session);
                    sys_def->action = ALTER_SYS_SET_PARAM;
                    BISON_MEM_STRDUP(sys_def->param, $4);
                    cm_str_upper(sys_def->param);
                    sys_def->scope = $7;

                    if (sql_bison_verify_sys_param(stmt, sys_def, $6) != OG_SUCCESS) {
                        parser_abort_or_yyerror("verify system parameter failed");
                    }

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P SET REPLICATION_P ON SCONST
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    BISON_MEM_STRDUP(sys_def->value, $6);

                    sys_def->action = ALTER_SYS_MODIFY_REPLICA;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P SET REPLICATION_P OFF
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_STOP_REPLICA;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P LOAD DICTIONARY FOR any_name
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    name_with_owner *name_owner = $6;
                    text_t owner_name;
                    text_t object_name;

                    if (CM_IS_EMPTY(&name_owner->owner)) {
                        cm_str2text(stmt->session->curr_schema, &owner_name);
                    } else {
                        owner_name = name_owner->owner;
                    }

                    if (sql_copy_prefix_tenant(stmt, &owner_name, &object_name, sql_copy_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy prefix tenant failed");
                    }
                    if (cm_text2str(&object_name, sys_def->param, OG_NAME_BUFFER_SIZE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy user name failed");
                    }
                    if (sql_copy_name(stmt->context, &name_owner->name, &object_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy object name failed");
                    }
                    if (cm_text2str(&object_name, sys_def->value, OG_PARAM_BUFFER_SIZE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy object name failed");
                    }

                    sys_def->action = ALTER_SYS_LOAD_DC;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P INIT DICTIONARY
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_INIT_ENTRY;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P FLUSH BUFFER_P
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_FLUSH_BUFFER;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P FLUSH SQLPOOL
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_FLUSH_SQLPOOL;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P RECYCLE SHAREDPOOL opt_force
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_RECYCLE_SHAREDPOOL;
                    sys_def->force_recycle = $5;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P DUMP DATAFILE ICONST PAGE ICONST opt_dump_to_file
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_DUMP_PAGE;
                    sys_def->page_id.file = $5;
                    sys_def->page_id.page = $7;

                    if ($8 != NULL && $8->len > 0) {
                        BISON_MEM_STRDUP(sys_def->out_file.str, $8->str);
                        sys_def->out_file.len = strlen($8->str);

                        char real_name[OG_MAX_FILE_PATH_LENGH] = { 0x00 };
                        if (sql_get_real_path(&sys_def->out_file, real_name) != OG_SUCCESS) {
                            OG_THROW_ERROR_EX(ERR_CAPABILITY_NOT_SUPPORT, "datafile name [%s] fmt", T2S(&sys_def->out_file));
                            YYABORT;
                        }
                    }

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P DUMP CTRLFILE opt_dump_to_file
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_DUMP_CTRLPAGE;

                    if ($5 != NULL && $5->len > 0) {
                        BISON_MEM_STRDUP(sys_def->out_file.str, $5->str);
                        sys_def->out_file.len = strlen($5->str);

                        char real_name[OG_MAX_FILE_PATH_LENGH] = { 0x00 };
                        if (sql_get_real_path(&sys_def->out_file, real_name) != OG_SUCCESS) {
                            OG_THROW_ERROR_EX(ERR_CAPABILITY_NOT_SUPPORT, "datafile name [%s] fmt", T2S(&sys_def->out_file));
                            YYABORT;
                        }
                    }

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P DUMP CATALOG_P TABLE_P any_name opt_dump_to_file
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_DUMP_DC;
                    sys_def->dump_info.dump_type = DC_DUMP_TABLE;

                    name_with_owner *name_owner = $6;
                    text_t owner_name;

                    if (CM_IS_EMPTY(&name_owner->owner)) {
                        cm_str2text(stmt->session->curr_schema, &owner_name);
                    } else {
                        owner_name = name_owner->owner;
                    }

                    if (sql_copy_prefix_tenant(stmt, &owner_name, &sys_def->dump_info.user_name,
                        sql_copy_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy prefix tenant failed");
                    }
                    if (sql_copy_name(stmt->context, &name_owner->name, &sys_def->dump_info.table_name)
                        != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy table name failed");
                    }
                    if (sql_check_dump_priv(stmt, sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("check dump priv failed");
                    }

                    if ($7 != NULL && $7->len > 0) {
                        BISON_MEM_STRDUP(sys_def->dump_info.dump_file.str, $7->str);
                        sys_def->dump_info.dump_file.len = strlen($7->str);

                        char real_name[OG_MAX_FILE_PATH_LENGH] = { 0x00 };
                        if (sql_get_real_path(&sys_def->dump_info.dump_file, real_name) != OG_SUCCESS) {
                            OG_THROW_ERROR_EX(ERR_CAPABILITY_NOT_SUPPORT, "datafile name [%s] fmt",
                                T2S(&sys_def->dump_info.dump_file));
                            YYABORT;
                        }
                    }

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P DUMP CATALOG_P USER IDENT opt_dump_to_file
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_DUMP_DC;
                    sys_def->dump_info.dump_type = DC_DUMP_USER;

                    text_t text;
                    cm_str2text($6, &text);
                    if (sql_copy_prefix_tenant(stmt, &text, &sys_def->dump_info.user_name, sql_copy_name)
                        != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy prefix tenant failed");
                    }
                    if (sql_check_dump_priv(stmt, sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("check dump priv failed");
                    }

                    if ($7 != NULL && $7->len > 0) {
                        BISON_MEM_STRDUP(sys_def->dump_info.dump_file.str, $7->str);
                        sys_def->dump_info.dump_file.len = strlen($7->str);

                        char real_name[OG_MAX_FILE_PATH_LENGH] = { 0x00 };
                        if (sql_get_real_path(&sys_def->dump_info.dump_file, real_name) != OG_SUCCESS) {
                            OG_THROW_ERROR_EX(ERR_CAPABILITY_NOT_SUPPORT, "datafile name [%s] fmt",
                                T2S(&sys_def->dump_info.dump_file));
                            YYABORT;
                        }
                    }

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P KILL SESSION SCONST
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t sid_str;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    cm_str2text($5, &sid_str);
                    if (sql_parse_sid_serial_bison(&sid_str, @5.loc, &sys_def->session_id, &sys_def->serial_id, &sys_def->node_id) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse sid serial failed");
                    }

                    sys_def->action = ALTER_SYS_KILL_SESSION;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P RESET ColLabel
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (!cm_str_equal_ins($4, "STATISTIC")) {
                        OG_SRC_THROW_ERROR_EX(@4.loc, ERR_SQL_SYNTAX_ERROR, "statistic expected");
                        YYABORT;
                    }

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_RESET_STATISTIC;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P CHECKPOINT opt_ckpt_type
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_CHECKPOINT;
                    sys_def->ckpt_type = $4;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P ARCHIVE_SET alter_system_param_name '=' alter_system_arch_param_value opt_set_scope opt_arch_set_type
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->is_coord_conn = IS_COORD_CONN(stmt->session);
                    sys_def->action = ALTER_SYS_ARCHIVE_SET;
                    BISON_MEM_STRDUP(sys_def->param, $4);
                    cm_str_upper(sys_def->param);
                    sys_def->scope = $7;
                    sys_def->arch_set_type = $8;

                    if (sql_bison_verify_sys_param(stmt, sys_def, $6) != OG_SUCCESS) {
                        parser_abort_or_yyerror("verify system parameter failed");
                    }

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P ARCHIVE_SET REPLICATION_P ON SCONST
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    BISON_MEM_STRDUP(sys_def->value, $6);
                    sys_def->action = ALTER_SYS_MODIFY_REPLICA;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P ARCHIVE_SET REPLICATION_P OFF
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_STOP_REPLICA;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P RELOAD HBA CONFIG
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_RELOAD_HBA;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P RELOAD PBL CONFIG
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_RELOAD_PBL;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P REFRESH SYSDBA_P PRIVILEGE
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_REFRESH_SYSDBA;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P ADD_P HBA ENTRY SCONST
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t hba_text;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    cm_str2text($6, &hba_text);
                    if (hba_text.len > HBA_MAX_LINE_SIZE) {
                        OG_THROW_ERROR(ERR_LINE_SIZE_TOO_LONG, 1);
                        YYABORT;
                    }
                    if (cm_check_hba_entry_legality($6) != OG_SUCCESS) {
                        if (cm_get_error_code() == ERR_INVALID_HBA_ITEM) {
                            cm_try_set_error_loc(@6.loc);
                        }
                        parser_abort_or_yyerror("check hba entry legality failed");
                    }
                    errno_t ret = memcpy_s(sys_def->hba_node, HBA_MAX_LINE_SIZE, $6, hba_text.len);
                    knl_securec_check(ret);
                    sys_def->hba_node[hba_text.len] = '\0';

                    sys_def->action = ALTER_SYS_ADD_HBA_ENTRY;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P ADD_P LSNR_ADDR SCONST
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    BISON_MEM_STRDUP(sys_def->value, $5);

                    sys_def->action = ALTER_SYS_ADD_LSNR_ADDR;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P DELETE_P HBA ENTRY SCONST
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t hba_text;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    cm_str2text($6, &hba_text);
                    if (hba_text.len > HBA_MAX_LINE_SIZE) {
                        OG_THROW_ERROR(ERR_LINE_SIZE_TOO_LONG, 1);
                        YYABORT;
                    }
                    if (cm_check_hba_entry_legality($6) != OG_SUCCESS) {
                        if (cm_get_error_code() == ERR_INVALID_HBA_ITEM) {
                            cm_try_set_error_loc(@6.loc);
                        }
                        parser_abort_or_yyerror("check hba entry legality failed");
                    }
                    errno_t ret = memcpy_s(sys_def->hba_node, HBA_MAX_LINE_SIZE, $6, hba_text.len);
                    knl_securec_check(ret);
                    sys_def->hba_node[hba_text.len] = '\0';

                    sys_def->action = ALTER_SYS_DEL_HBA_ENTRY;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P DELETE_P LSNR_ADDR SCONST
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    BISON_MEM_STRDUP(sys_def->value, $5);

                    sys_def->action = ALTER_SYS_DELETE_LSNR_ADDR;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P DEBUG MODE alter_system_param_name '=' alter_value
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    BISON_MEM_STRDUP(sys_def->param, $5);
                    cm_str_upper(sys_def->param);
                    sys_def->action = ALTER_SYS_DEBUG_MODE;

                    if (sql_bison_verify_debug_param(stmt, sys_def, $7) != OG_SUCCESS) {
                        parser_abort_or_yyerror("verify debug parameter failed");
                    }

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P STOP BUILD
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_STOP_BUILD;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
            | ALTER SYSTEM_P REPAIR CATALOG_P
                {
                    knl_alter_sys_def_t *sys_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    SQL_SET_IGNORE_PWD(stmt->session);
                    SQL_SET_COPY_LOG(stmt->session, OG_TRUE);
                    stmt->context->type = OGSQL_TYPE_ALTER_SYSTEM;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_alter_sys_def_t), (void **)&sys_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    sys_def->action = ALTER_SYS_REPAIR_CATALOG;

                    stmt->context->entry = sys_def;
                    $$ = sys_def;
                }
        ;

AlterSessionStmt:
            AlterSessionStmtValid
                {
                    $$ = $1;
                }
            | AlterSessionStmtValid alter_session_extra_token
                {
                    OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR, "expected end but %s found", $2);
                    YYABORT;
                }
        ;

AlterSessionStmtValid:
            ALTER SESSION SET altsession_set_key '=' alter_value
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_SET;
                    if (sql_parse_altses_set_bison(stmt, &def->setting, $4, $6) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse alter session set failed");
                    }

                    stmt->context->entry = def;
                    $$ = def;
                }
            | ALTER SESSION DISABLE_P TRIGGERS
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_DISABLE;
                    def->setable.enable = OG_FALSE;
                    def->setable.able_type = ABLE_TRIGGERS;

                    stmt->context->entry = def;
                    $$ = def;
                }
            | ALTER SESSION DISABLE_P INTERACTIVE TIMEOUT
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_DISABLE;
                    def->setable.enable = OG_FALSE;
                    def->setable.able_type = ABLE_INAV_TO;

                    stmt->context->entry = def;
                    $$ = def;
                }
            | ALTER SESSION DISABLE_P NOLOGGING
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_DISABLE;
                    def->setable.enable = OG_FALSE;
                    def->setable.able_type = ABLE_NOLOGGING;

                    stmt->context->entry = def;
                    $$ = def;
                }
            | ALTER SESSION DISABLE_P OPTINFO_LOG
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_DISABLE;
                    def->setable.enable = OG_FALSE;
                    def->setable.able_type = ABLE_OPTINFO;

                    stmt->context->entry = def;
                    $$ = def;
                }
            | ALTER SESSION ENABLE_P TRIGGERS
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_ENABLE;
                    def->setable.enable = OG_TRUE;
                    def->setable.able_type = ABLE_TRIGGERS;

                    stmt->context->entry = def;
                    $$ = def;
                }
            | ALTER SESSION ENABLE_P INTERACTIVE TIMEOUT
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_ENABLE;
                    def->setable.enable = OG_TRUE;
                    def->setable.able_type = ABLE_INAV_TO;

                    stmt->context->entry = def;
                    $$ = def;
                }
            | ALTER SESSION ENABLE_P NOLOGGING
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_ENABLE;
                    def->setable.enable = OG_TRUE;
                    def->setable.able_type = ABLE_NOLOGGING;

                    stmt->context->entry = def;
                    $$ = def;
                }
            | ALTER SESSION ENABLE_P OPTINFO_LOG
                {
                    alter_session_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_ALTER_SESSION;

                    if (sql_alloc_mem(stmt->context, sizeof(alter_session_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    def->action = ALTSES_ENABLE;
                    def->setable.enable = OG_TRUE;
                    def->setable.able_type = ABLE_OPTINFO;

                    stmt->context->entry = def;
                    $$ = def;
                }
        ;

alter_session_extra_token:
            ColLabel
                {
                    $$ = bison_copy_token_text(yyscanner, @1.offset);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("copy token text failed");
                    }
                }
            | Op                        { $$ = $1; }
            | CmpOp                     { $$ = $1; }
            | OPER_CAT                  { $$ = $1; }
            | OPER_LSHIFT               { $$ = $1; }
            | OPER_RSHIFT               { $$ = $1; }
            | DOT_DOT                   { $$ = ".."; }
        ;

alter_system_param_name:
            ColLabel
                {
                    $$ = $1;
                }
        ;

opt_drop_tbsp:
            INCLUDING CONTENTS opt_drop_behavior
                {
                    $$ = $3 ? TABALESPACE_INCLUDE | TABALESPACE_CASCADE : TABALESPACE_INCLUDE;
                }
            | INCLUDING CONTENTS AND DATAFILES opt_drop_behavior
                {
                    $$ = $5 ? TABALESPACE_INCLUDE | TABALESPACE_DFS_AND | TABALESPACE_CASCADE : TABALESPACE_INCLUDE | TABALESPACE_DFS_AND;
                }
            | INCLUDING CONTENTS KEEP DATAFILES opt_drop_behavior
                {
                    $$ = $5 ? TABALESPACE_INCLUDE | TABALESPACE_CASCADE : TABALESPACE_INCLUDE;
            }
            | /* EMPTY */
                {
                    $$ = 0;
                }
        ;

opt_set_scope:
            /*
             * Native ALTER SYSTEM accepts scope values that may be scanned as
             * keywords, for example BOTH and MEMORY.
             */
            SCOPE '=' ColLabel
                {
                    if (cm_str_equal_ins($3, "memory")) {
                        $$ = CONFIG_SCOPE_MEMORY;
                    } else if (cm_str_equal_ins($3, "pfile")) {
                        $$ = CONFIG_SCOPE_DISK;
                    } else if (cm_str_equal_ins($3, "both")) {
                        $$ = CONFIG_SCOPE_BOTH;
                    } else {
                        parser_yyerror("invalid scope value");
                        $$ = CONFIG_SCOPE_BOTH;
                    }
                }
            | /* EMPTY */
                {
                    $$ = CONFIG_SCOPE_BOTH;
                }
        ;

opt_dump_to_file:
            TO SCONST
                {
                    char *tmp = NULL;
                    BISON_MEM_STRDUP(tmp, $2);
                    text_t *text_ptr = NULL;
                    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
                        sizeof(text_t), (void **)&text_ptr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    text_ptr->str = tmp;
                    text_ptr->len = strlen(tmp);
                    $$ = text_ptr;
                }
            | /* EMPTY */
                {
                    $$ = NULL;
                }
        ;

opt_arch_set_type:
            GLOBAL
                {
                    $$ = ARCH_SET_TYPE_GLOBAL;
                }
            | LOCAL
                {
                    $$ = ARCH_SET_TYPE_LOCAL;
                }
            | /* EMPTY */
                {
                    $$ = ARCH_SET_TYPE_LOCAL;
                }
        ;

opt_ckpt_type:
            GLOBAL
                {
                    $$ = CKPT_TYPE_GLOBAL;
                }
            | LOCAL
                {
                    $$ = CKPT_TYPE_LOCAL;
                }
            | /* EMPTY */
                {
                    $$ = CKPT_TYPE_LOCAL;
                }
        ;

UserId:     ColId                                           { $$ = $1; }
        ;

opt_public:
            PUBLIC                                          { $$ = true; }
            | /* EMPTY */                                   { $$ = false; }
        ;

opt_force:
            FORCE                                           { $$ = true; }
            | /* EMPTY */                                   { $$ = false; }
        ;

truncate_option:
            PURGE                                           { $$ = TRUNC_PURGE_STORAGE; }
            | DROP STORAGE                                  { $$ = TRUNC_DROP_STORAGE; }
            | REUSE STORAGE                                 { $$ = TRUNC_REUSE_STORAGE; }
        ;

truncate_options:
            truncate_option                                 { $$ = $1; }
            | truncate_options truncate_option
                {
                    uint32 option = $1 | $2;
                    if ((option & TRUNC_REUSE_STORAGE) && (option & TRUNC_DROP_STORAGE)) {
                        parser_yyerror("unexpected text conflict");
                    }
                    $$ = option;
                }
        ;

opt_truncate_options:
            truncate_options                                { $$ = $1; }
            | /* EMPTY */                                   { $$ = 0; }

TruncateStmt: TRUNCATE TABLE_P any_name opt_truncate_options
                    {
                        knl_trunc_def_t *def = NULL;
                        sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                        knl_dictionary_t dc;
                        dc.type = DICT_TYPE_TABLE;
                        stmt->context->type = OGSQL_TYPE_TRUNCATE_TABLE;

                        if (sql_alloc_mem(stmt->context, sizeof(knl_trunc_def_t), (void **)&def) != OG_SUCCESS) {
                            parser_abort_or_yyerror("alloc mem failed");
                        }
                        def->owner = $3->owner;
                        def->name = $3->name;
                        if (def->owner.str == NULL) {
                            cm_str2text(stmt->session->curr_schema, &def->owner);
                        }
                        if (knl_open_dc_with_public(&stmt->session->knl_session, &def->owner, OG_TRUE, &def->name, &dc) != OG_SUCCESS) {
                            parser_abort_or_yyerror("The table does not exist");
                        }
                        knl_close_dc(&dc);
                        def->option = $4;
                        $$ = def;
                    }
            ;

partition_or_subpartition:
            PARTITION                                       { $$ = true; }
            | SUBPARTITION                                  { $$ = false; }
        ;

FlashStmt:
            FLASHBACK TABLE_P any_name TO SCN a_expr
                {
                    knl_flashback_def_t *def = NULL;
                    sql_verifier_t verf = { 0 };
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_FLASHBACK_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_flashback_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->expr = $6;
                    verf.context = stmt->context;
                    verf.stmt = stmt;
                    verf.excl_flags = SQL_EXCL_AGGR | SQL_EXCL_COLUMN | SQL_EXCL_STAR | SQL_EXCL_SEQUENCE | SQL_EXCL_SUBSELECT |
                        SQL_EXCL_JOIN | SQL_EXCL_ROWNUM | SQL_EXCL_ROWID | SQL_EXCL_DEFAULT | SQL_EXCL_ROWSCN | SQL_EXCL_WIN_SORT |
                        SQL_EXCL_ROWNODEID;
                    if (sql_verify_expr(&verf, def->expr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("verify expr failed");
                    }
                    if (!OG_IS_WEAK_NUMERIC_TYPE(TREE_DATATYPE((expr_tree_t *)def->expr))) {
                        parser_yyerror("scn expr mismatch");
                    }
                    def->type = FLASHBACK_TO_SCN;
                    $$ = def;
                }
            | FLASHBACK TABLE_P any_name TO TIMESTAMP a_expr
                {
                    knl_flashback_def_t *def = NULL;
                    sql_verifier_t verf = { 0 };
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_FLASHBACK_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_flashback_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->expr = $6;
                    verf.context = stmt->context;
                    verf.stmt = stmt;
                    verf.excl_flags = SQL_EXCL_AGGR | SQL_EXCL_COLUMN | SQL_EXCL_STAR | SQL_EXCL_SEQUENCE | SQL_EXCL_SUBSELECT |
                        SQL_EXCL_JOIN | SQL_EXCL_ROWNUM | SQL_EXCL_ROWID | SQL_EXCL_DEFAULT | SQL_EXCL_ROWSCN | SQL_EXCL_WIN_SORT |
                        SQL_EXCL_ROWNODEID;
                    if (sql_verify_expr(&verf, def->expr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("verify expr failed");
                    }
                    if (!OG_IS_DATETIME_TYPE(TREE_DATATYPE((expr_tree_t *)def->expr))) {
                        parser_yyerror("timestamp expr mismatch");
                    }
                    def->type = FLASHBACK_TO_TIMESTAMP;
                    $$ = def;
                }
            | FLASHBACK TABLE_P any_name TO BEFORE DROP
                {
                    knl_flashback_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_FLASHBACK_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_flashback_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->type = FLASHBACK_DROP_TABLE;
                    $$ = def;
                }
            | FLASHBACK TABLE_P any_name TO BEFORE DROP RENAME TO ColId
                {
                    knl_flashback_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_FLASHBACK_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_flashback_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->ext_name.len = strlen($9);
                    def->ext_name.str = $9;
                    def->type = FLASHBACK_DROP_TABLE;
                    $$ = def;
                }
            | FLASHBACK TABLE_P any_name TO BEFORE TRUNCATE opt_force
                {
                    knl_flashback_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_FLASHBACK_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_flashback_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->force = $7;
                    def->type = FLASHBACK_TRUNCATE_TABLE;
                    $$ = def;
                }
            | FLASHBACK TABLE_P any_name partition_or_subpartition ColId TO BEFORE TRUNCATE opt_force
                {
                    knl_flashback_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_FLASHBACK_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_flashback_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->type = $4 ? FLASHBACK_TABLE_PART : FLASHBACK_TABLE_SUBPART;
                    def->ext_name.len = strlen($5);
                    def->ext_name.str = $5;
                    def->force = $9;
                    $$ = def;
                }
        ;

CommentStmt:
            COMMENT ON TABLE_P any_name IS SCONST
                {
                    knl_comment_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_COMMENT;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_comment_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    text_t owner = $4->owner;
                    text_t name = $4->name;
                    def->type = COMMENT_ON_TABLE;
                    if (owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &owner);
                    }
                    if (sql_bison_copy_text_if_present(stmt, &owner, &def->owner) != OG_SUCCESS ||
                        sql_bison_copy_text_if_present(stmt, &name, &def->name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy comment object name failed");
                    }
                    if (strlen($6) != 0) {
                        if (strlen($6) > DDL_MAX_COMMENT_LEN) {
                            parser_yyerror("comment content cannot exceed 4000 bytes");
                        }
                        text_t comment;
                        cm_str2text($6, &comment);
                        if (sql_copy_text(stmt->context, &comment, &def->comment) != OG_SUCCESS) {
                            parser_abort_or_yyerror("copy comment text failed");
                        }
                    } else {
                        def->comment.str = (g_instance->sql.enable_empty_string_null == OG_TRUE) ? NULL : "";
                        def->comment.len = 0;
                    }
                    if (sql_verify_comment_def(stmt, def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("verify comment failed");
                    }
                    $$ = def;
                }
            | COMMENT ON COLUMN insert_column_item IS SCONST
                {
                    knl_comment_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_COMMENT;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_comment_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    text_t owner = $4->owner;
                    text_t name = $4->table;
                    text_t column = $4->col_name;
                    def->type = COMMENT_ON_COLUMN;
                    if (owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &owner);
                    }
                    if (sql_bison_copy_text_if_present(stmt, &owner, &def->owner) != OG_SUCCESS ||
                        sql_bison_copy_text_if_present(stmt, &name, &def->name) != OG_SUCCESS ||
                        sql_bison_copy_text_if_present(stmt, &column, &def->column) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy comment object name failed");
                    }
                    if (strlen($6) != 0) {
                        if (strlen($6) > DDL_MAX_COMMENT_LEN) {
                            parser_yyerror("comment content cannot exceed 4000 bytes");
                        }
                        text_t comment;
                        cm_str2text($6, &comment);
                        if (sql_copy_text(stmt->context, &comment, &def->comment) != OG_SUCCESS) {
                            parser_abort_or_yyerror("copy comment text failed");
                        }
                    } else {
                        def->comment.str = (g_instance->sql.enable_empty_string_null == OG_TRUE) ? NULL : "";
                        def->comment.len = 0;
                    }
                    if (sql_verify_comment_def(stmt, def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("verify comment failed");
                    }
                    $$ = def;
                }
        ;

AnalyzeStmt:
            ANALYZE TABLE_P any_name COMPUTE STATISTICS
                {
                    knl_analyze_tab_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_ANALYSE_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_analyze_tab_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    $$ = def;
                }
            | ANALYZE TABLE_P any_name COMPUTE STATISTICS FOR REPORT
                {
                    knl_analyze_tab_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_ANALYSE_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_analyze_tab_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->is_report = OG_TRUE;
                    $$ = def;
                }
            | ANALYZE TABLE_P any_name COMPUTE STATISTICS FOR REPORT SAMPLE ICONST
                {
                    knl_analyze_tab_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_ANALYSE_TABLE;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_analyze_tab_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->is_report = OG_TRUE;
                    if ($9 > MAX_SAMPLE_RATIO) {
                        parser_yyerror("the valid range of estimate_percent is [0,100]");
                    }
                    def->sample_ratio = $9;
                    def->sample_type = STATS_SPECIFIED_SAMPLE;

                    $$ = def;
                }
            | ANALYZE INDEX_P any_name COMPUTE STATISTICS
                {
                    knl_analyze_index_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_ANALYZE_INDEX;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_analyze_index_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    $$ = def;
                }
            | ANALYZE INDEX_P any_name ESTIMATE STATISTICS ICONST
                {
                    knl_analyze_index_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    stmt->context->type = OGSQL_TYPE_ANALYZE_INDEX;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_analyze_index_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->owner = $3->owner;
                    def->name = $3->name;
                    if (def->owner.str == NULL) {
                        cm_str2text(stmt->session->curr_schema, &def->owner);
                    }
                    def->sample_ratio = (double)$6 / 100;
                    $$ = def;
                }
        ;

database_name:
            ColId                           { $$ = $1; }
        ;

createdb_user_name:
            UserId
                {
                    createdb_user_token *user = NULL;
                    char *origin_name = og_yyget_extra(yyscanner)->core_yy_extra.origin_str;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_user_token), (void **)&user) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    user->name = $1;
                    user->display_name = origin_name != NULL ? origin_name : $1;
                    user->loc = @1.loc;
                    $$ = user;
                }
        ;

createdb_user_opt:
            USER createdb_user_name IDENTIFIED BY SCONST
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_USER_OPT;
                    opt->user.user_name = $2->name;
                    opt->user.display_name = $2->display_name;
                    opt->user.user_loc = $2->loc;
                    opt->user.password = $5;
                    $$ = opt;
                }
        ;

files:
            SCONST
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    text_t *file_name = NULL;
                    text_t raw;
                    raw.str = $1;
                    raw.len = strlen($1);
                    if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create controlfile list failed.");
                    }
                    if (cm_galist_new(list, sizeof(text_t), (pointer_t *)&file_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new controlfile failed.");
                    }
                    if (sql_copy_file_name(stmt->context, (text_t *)&raw, file_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed.");
                    }
                    $$ = list;
                }
            | files ',' SCONST
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = $1;
                    text_t *file_name = NULL;
                    text_t raw;
                    raw.str = $3;
                    raw.len = strlen($3);
                    if (cm_galist_new(list, sizeof(text_t), (pointer_t *)&file_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new controlfile failed.");
                    }
                    if (sql_copy_file_name(stmt->context, (text_t *)&raw, file_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed.");
                    }
                    $$ = list;
                }
        ;

createdb_controlfile_opt:
            CONTROLFILE '(' files ')'
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_CONTROLFILE_OPT;
                    opt->list = $3;
                    $$ = opt;
                }
        ;

createdb_charset_opt:
            CHARACTER SET ColId
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_CHARSET_OPT;
                    opt->charset = $3;
                    $$ = opt;
                }
        ;

num_size:
        ICONST
            {
                $$ = $1;
            }
        | SIZE_B
            {
                int64 res = 0;
                if (strGetInt64($1, &res) != OG_SUCCESS) {
                    parser_abort_or_yyerror("get int64 failed");
                }
                $$ = res;
            }
        | SIZE_KB
            {
                int64 res = 0;
                int64 unit = 10;
                if (strGetInt64($1, &res) != OG_SUCCESS) {
                    parser_abort_or_yyerror("get int64 failed");
                }
                if (res > (OG_MAX_INT64 >> unit)) {
                    parser_yyerror("int64 overflow");
                }
                res = res << unit;
                $$ = res;
            }
        | SIZE_MB
            {
                int64 res = 0;
                int64 unit = 20;
                if (strGetInt64($1, &res) != OG_SUCCESS) {
                    parser_abort_or_yyerror("get int64 failed");
                }
                if (res > (OG_MAX_INT64 >> unit)) {
                    parser_yyerror("int64 overflow");
                }
                res = res << unit;
                $$ = res;
            }
        | SIZE_GB
            {
                int64 res = 0;
                int64 unit = 30;
                if (strGetInt64($1, &res) != OG_SUCCESS) {
                    parser_abort_or_yyerror("get int64 failed");
                }
                if (res > (OG_MAX_INT64 >> unit)) {
                    parser_yyerror("int64 overflow");
                }
                res = res << unit;
                $$ = res;
            }
        | SIZE_TB
            {
                int64 res = 0;
                int64 unit = 40;
                if (strGetInt64($1, &res) != OG_SUCCESS) {
                    parser_abort_or_yyerror("get int64 failed");
                }
                if (res > (OG_MAX_INT64 >> unit)) {
                    parser_yyerror("int64 overflow");
                }
                res = res << unit;
                $$ = res;
            }
        | SIZE_PB
            {
                int64 res = 0;
                int64 unit = 50;
                if (strGetInt64($1, &res) != OG_SUCCESS) {
                    parser_abort_or_yyerror("get int64 failed");
                }
                if (res > (OG_MAX_INT64 >> unit)) {
                    parser_yyerror("int64 overflow");
                }
                res = res << unit;
                $$ = res;
            }
        | SIZE_EB
            {
                int64 res = 0;
                int64 unit = 60;
                if (strGetInt64($1, &res) != OG_SUCCESS) {
                    parser_abort_or_yyerror("get int64 failed");
                }
                if (res > (OG_MAX_INT64 >> unit)) {
                    parser_yyerror("int64 overflow");
                }
                res = res << unit;
                $$ = res;
            }
    ;

auto_increment_start:
            num_size    { $$ = $1; }
            | I64CONST  { $$ = $1; }
        ;

opt_blocksize:
            BOLCKSIZE num_size
                {
                    if ($2 != FILE_BLOCK_SIZE_512 && $2 != FILE_BLOCK_SIZE_4096) {
                        parser_yyerror("invalid block size");
                    }
                    $$ = $2;
                }
            | /* EMPTY */                                       { $$ = 0; }
        ;

logfile:
            SCONST SIZE num_size opt_blocksize
                {
                    knl_device_def_t *log_file = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_device_def_t), (void **)&log_file) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    const text_t name = { $1, strlen($1) };
                    if (sql_copy_file_name(stmt->context, (text_t *)&name, &log_file->name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed.");
                    }
                    log_file->size = $3;
                    log_file->block_size = $4;
                    if (log_file->block_size != 0 && log_file->block_size != FILE_BLOCK_SIZE_512 &&
                        log_file->block_size != FILE_BLOCK_SIZE_4096) {
                        parser_yyerror("invalid block size");
                    }
                    $$ = log_file;
                }
        ;

logfiles:
            logfile
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create logfile list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert logfile failed.");
                    }
                    $$ = list;
                }
            | logfiles ',' logfile
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert logfile failed.");
                    }
                    $$ = list;
                }
        ;

createdb_archivelog_opt:
            ARCHIVELOG
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_ARCHIVELOG_OPT;
                    opt->archivelog_enable = true;
                    $$ = opt;
                }
            | NOARCHIVELOG
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_ARCHIVELOG_OPT;
                    opt->archivelog_enable = false;
                    $$ = opt;
                }
        ;

opt_reuse:
            REUSE                                                   { $$ = true; }
            | /* EMPTY */                                           { $$ = false; }
        ;

next_size:
            NEXT num_size
                {
                    if ($2 < OG_MIN_AUTOEXTEND_SIZE) {
                        parser_yyerror("invalid datafile autoextend next size.");
                    }
                    $$ = $2;
                }
            | /* EMPTY */                                           { $$ = 0; }
        ;

max_size:
            MAXSIZE num_size
                {
                    if ($2 < OG_MIN_AUTOEXTEND_SIZE) {
                        parser_yyerror("invalid datafile autoextend max size.");
                    }
                    $$ = $2;
                }
            | MAXSIZE UNLIMITED                                     { $$ = 0; }
            | /* EMPTY */                                           { $$ = 0; }
        ;

datafile:
            SCONST SIZE num_size opt_reuse
                {
                    knl_device_def_t *dev_def = NULL;
                    int64 max_filesize = (int64)g_instance->kernel.attr.page_size * OG_MAX_DATAFILE_PAGES;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_device_def_t), (void **)&dev_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed.");
                    }
                    const text_t name = { $1, strlen($1) };
                    if (sql_copy_file_name(stmt->context, (text_t *)&name, &dev_def->name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed.");
                    }
                    dev_def->size = $3;
                    if (dev_def->size < OG_MIN_USER_DATAFILE_SIZE || dev_def->size > max_filesize) {
                        parser_yyerror("invalid datafile size.");
                    }
                    $$ = dev_def;
                }
            | SCONST SIZE num_size opt_reuse AUTOEXTEND OFF
                {
                    knl_device_def_t *dev_def = NULL;
                    int64 max_filesize = (int64)g_instance->kernel.attr.page_size * OG_MAX_DATAFILE_PAGES;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_device_def_t), (void **)&dev_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed.");
                    }
                    const text_t name = { $1, strlen($1) };
                    if (sql_copy_file_name(stmt->context, (text_t *)&name, &dev_def->name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed.");
                    }
                    dev_def->size = $3;
                    if (dev_def->size < OG_MIN_USER_DATAFILE_SIZE || dev_def->size > max_filesize) {
                        parser_yyerror("invalid datafile size.");
                    }
                    dev_def->autoextend.enabled = OG_FALSE;
                    $$ = dev_def;
                }
            | SCONST SIZE num_size opt_reuse AUTOEXTEND ON next_size max_size
                {
                    knl_device_def_t *dev_def = NULL;
                    int64 max_filesize = (int64)g_instance->kernel.attr.page_size * OG_MAX_DATAFILE_PAGES;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_device_def_t), (void **)&dev_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed.");
                    }
                    const text_t name = { $1, strlen($1) };
                    if (sql_copy_file_name(stmt->context, (text_t *)&name, &dev_def->name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed.");
                    }
                    dev_def->size = $3;
                    if (dev_def->size < OG_MIN_USER_DATAFILE_SIZE || dev_def->size > max_filesize) {
                        parser_yyerror("invalid datafile size.");
                    }
                    dev_def->autoextend.enabled = OG_TRUE;
                    dev_def->autoextend.nextsize = $7;
                    dev_def->autoextend.maxsize = $8;
                    if (dev_def->autoextend.maxsize > max_filesize) {
                        parser_yyerror("invalid datafile autoextend max size.");
                    }
                    if (dev_def->autoextend.maxsize > 0 &&
                        dev_def->autoextend.nextsize > dev_def->autoextend.maxsize) {
                        parser_yyerror("invalid datafile autoextend next size.");
                    }
                    $$ = dev_def;
                }
        ;

datafiles:
            datafile
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create datafile list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert datafile failed.");
                    }
                    $$ = list;
                }
            | datafiles ',' datafile
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert datafile failed.");
                    }
                    $$ = list;
                }
        ;

opt_all_in_memory:
            ALL IN_P MEMORY                                   { $$ = true; }
            | /* EMPTY */                                   { $$ = false; }
        ;

instance_node_opt:
            UNDO TABLESPACE DATAFILE datafiles opt_all_in_memory
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_INSTANCE_NODE_UNDO_OPT;
                    opt->space.datafiles = $4;
                    opt->space.in_memory = $5;
                    $$ = opt;
                }
            | LOGFILE '(' logfiles ')'
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_INSTANCE_NODE_LOGFILE_OPT;
                    opt->list = $3;
                    $$ = opt;
                }
            | TEMPORARY TABLESPACE TEMPFILE datafiles opt_all_in_memory
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_INSTANCE_NODE_TEMPORARY_OPT;
                    opt->space.datafiles = $4;
                    opt->space.in_memory = $5;
                    $$ = opt;
                }
            | NOLOGGING UNDO TABLESPACE TEMPFILE datafiles opt_all_in_memory
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_INSTANCE_NODE_NOLOGGING_OPT;
                    opt->space.datafiles = $5;
                    opt->space.in_memory = $6;
                    $$ = opt;
                }
        ;

instance_node_opts:
            instance_node_opt
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create opt list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert opt failed.");
                    }
                    $$ = list;
                }
            | instance_node_opts instance_node_opt
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert opt failed.");
                    }
                    $$ = list;
                }
        ;

instance_node:
            NODE ICONST instance_node_opts    %prec UMINUS
                {
                    createdb_instance_node *node = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_instance_node), (void **)&node) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed.");
                    }
                    node->id = $2;
                    node->loc = @2.loc;
                    node->opts = $3;
                    $$ = node;
                }
        ;

instance_nodes:
            instance_node
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create opt list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert instance node failed.");
                    }
                    $$ = list;
                }
            | instance_nodes instance_node
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert instance node failed.");
                    }
                    $$ = list;
                }
        ;

createdb_instance_opt:
            INSTANCE instance_nodes
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_INSTANCE_OPT;
                    opt->list = $2;
                    $$ = opt;
                }
        ;

createdb_nologging_opt:
            NOLOGGING UNDO TABLESPACE TEMPFILE datafiles opt_all_in_memory
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_NOLOGGING_UNDO_OPT;
                    opt->space.datafiles = $5;
                    opt->space.in_memory = $6;
                    $$ = opt;
                }
            | NOLOGGING TABLESPACE TEMPFILE datafiles opt_all_in_memory
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_NOLOGGING_OPT;
                    opt->space.datafiles = $4;
                    opt->space.in_memory = $5;
                    $$ = opt;
                }
        ;

createdb_system_opt:
            SYSTEM_P TABLESPACE DATAFILE datafiles opt_all_in_memory
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_SYSTEM_OPT;
                    opt->space.datafiles = $4;
                    opt->space.in_memory = $5;
                    $$ = opt;
                }
        ;

createdb_sysaux_opt:
            SYSAUX TABLESPACE DATAFILE datafiles opt_all_in_memory
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_SYSAUX_OPT;
                    opt->space.datafiles = $4;
                    opt->space.in_memory = $5;
                    $$ = opt;
                }
        ;

createdb_default_opt:
            DEFAULT TABLESPACE DATAFILE datafiles opt_all_in_memory
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_DEFAULT_OPT;
                    opt->space.datafiles = $4;
                    opt->space.in_memory = $5;
                    $$ = opt;
                }
        ;

createdb_maxinstance_opt:
            MAXINSTANCES ICONST
                {
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_MAXINSTANCE_OPT;
                    opt->max_instance = $2;
                    $$ = opt;
                }
        ;

createdb_compatibility_opt:
            WITH DBCOMPATIBILITY_P opt_equal SCONST
                {
                    char* compatibility = $4;
                    if (compatibility == NULL || strlen(compatibility) != 1) {
                        parser_yyerror("invalid compatibility value.");
                    }
                    cm_str_upper(compatibility);
                    if (compatibility[0] != 'A' && compatibility[0] != 'B' && compatibility[0] != 'C') {
                        parser_yyerror("invalid compatibility value.");
                    }
                    createdb_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(createdb_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEDB_DBCOMPATIBILITY_OPT;
                    opt->dbcompatibility = compatibility[0];
                    $$ = opt;
                }
        ;

createdb_opt:
            createdb_user_opt                                           { $$ = $1; }
            | createdb_controlfile_opt                                  { $$ = $1; }
            | createdb_charset_opt                                      { $$ = $1; }
            | createdb_archivelog_opt                                   { $$ = $1; }
            | createdb_default_opt                                      { $$ = $1; }
            | createdb_nologging_opt                                    { $$ = $1; }
            | createdb_sysaux_opt                                       { $$ = $1; }
            | createdb_system_opt                                       { $$ = $1; }
            | createdb_instance_opt                                     { $$ = $1; }
            | createdb_maxinstance_opt                                  { $$ = $1; }
            | createdb_compatibility_opt                                { $$ = $1; }
        ;

createdb_opts:
            createdb_opt
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create opt list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert opt failed.");
                    }
                    $$ = list;
                }
            | createdb_opts createdb_opt
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert opt failed.");
                    }
                    $$ = list;
                }
        ;

opt_createdb_opts:
            createdb_opts                                    { $$ = $1; }
            | /* EMPTY */                                    { $$ = NULL; }
        ;

plain_database_name:
            IDENT                                            { $$ = $1; }
        ;

CreatedbStmt:
            CREATE DATABASE CLUSTERED database_name opt_createdb_opts
                {
                    knl_database_def_t *db_def = NULL;
                    if (og_parse_create_database(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &db_def, $4, $5, OG_TRUE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create database failed");
                    }
                    $$ = db_def;
                }
            | CREATE DATABASE plain_database_name opt_createdb_opts
                {
                    knl_database_def_t *db_def = NULL;
                    if (og_parse_create_database(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
                        &db_def, $3, $4, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create database failed");
                    }
                    $$ = db_def;
                }
        ;

CreateUserStmt:
            CREATE USER user_name IDENTIFIED BY user_password opt_encrypted opt_user_options
                {
                    knl_user_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_user(stmt, &def, $3, $6, @6.loc, $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create user failed");
                    }
                    $$ = def;
                }
        ;

AlterUserStmt:
            ALTER USER user_name alter_user_options
                {
                    knl_user_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_alter_user(stmt, &def, $3, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse alter user failed");
                    }
                    $$ = def;
                }
        ;

CreateRoleStmt:
            CREATE ROLE role_or_tenant_name IDENTIFIED BY user_password opt_encrypted
                {
                    knl_role_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_role(stmt, &def, $3, $6, @6.loc, $7) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create role failed");
                    }
                    $$ = def;
                }
            | CREATE ROLE role_or_tenant_name opt_role_not_identified
                {
                    knl_role_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_role(stmt, &def, $3, NULL, @4.loc, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create role failed");
                    }
                    $$ = def;
                }
        ;

CreateTenantStmt:
            CREATE TENANT role_or_tenant_name TABLESPACES '(' tablespace_name_list ')' opt_default_tablespace
                {
                    knl_tenant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_tenant(stmt, &def, $3, $6, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create tenant failed");
                    }
                    $$ = def;
                }
        ;

AlterTenantStmt:
            ALTER TENANT role_or_tenant_name ADD_P TABLESPACES '(' tablespace_name_list ')'
                {
                    knl_tenant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_alter_tenant(stmt, &def, $3, ALTER_TENANT_TYPE_ADD_SPACE, $7, NULL) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse alter tenant failed");
                    }
                    $$ = def;
                }
            | ALTER TENANT role_or_tenant_name DEFAULT TABLESPACE tablespace_name
                {
                    knl_tenant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_alter_tenant(stmt, &def, $3, ALTER_TENANT_TYPE_MODEIFY_DEFAULT, NULL, $6) !=
                        OG_SUCCESS) {
                        parser_abort_or_yyerror("parse alter tenant failed");
                    }
                    $$ = def;
                }
        ;

/*
 * The native ALTER INDEX parser does not require end-of-text after UNUSABLE,
 * so these compatibility tails are accepted and ignored there.
 */
alter_index_ignored_unusable_option:
            /*EMPTY*/
            | ONLINE
            | DEFERRED alter_index_ignored_invalidation
            | IMMEDIATE alter_index_ignored_invalidation
        ;

alter_index_ignored_invalidation:
            IDENT
                {
                    if (!cm_str_equal_ins($1, "INVALIDATION")) {
                        parser_yyerror("invalid alter index unusable option");
                    }
                }
        ;

alter_index_rebuild_options:
            /*EMPTY*/
                {
                    rebuild_index_def_t *rebuild_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(rebuild_index_def_t), (void **)&rebuild_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    sql_init_rebuild_index_def(rebuild_def);
                    $$ = rebuild_def;
                }
            | alter_index_rebuild_options PARALLEL ICONST
                {
                    if ($1->parallelism != 0) {
                        OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR, "duplicate %s specification", "PARALLEL");
                        YYABORT;
                    }
                    if ($3 <= 0 || $3 > OG_MAX_REBUILD_INDEX_PARALLELISM) {
                        OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR, "%s must between 1 and %d ", "PARALLEL",
                            OG_MAX_REBUILD_INDEX_PARALLELISM);
                        YYABORT;
                    }
                    $1->parallelism = (uint32)$3;
                    $$ = $1;
                }
            | alter_index_rebuild_options PCTFREE ICONST
                {
                    if ($1->pctfree != OG_INVALID_ID32) {
                        OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR, " duplicate pct_free specification");
                        YYABORT;
                    }
                    if ($3 < 0 || $3 > OG_PCT_FREE_MAX) {
                        OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR, "%s must between 0 and %d ", "PCTFREE",
                            OG_PCT_FREE_MAX);
                        YYABORT;
                    }
                    $1->pctfree = (uint32)$3;
                    $$ = $1;
                }
        ;

alter_index_action:
            UNUSABLE alter_index_ignored_unusable_option
 	            {
 	                alter_index_action_t *alter_idx_act = NULL;
 	                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
 	                if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
 	                }
 	                alter_idx_act->type = ALINDEX_TYPE_UNUSABLE;
 	                $$ = alter_idx_act;
 	            }
 	        | COALESCE
 	            {
 	                alter_index_action_t *alter_idx_act = NULL;
 	                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
 	                if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
 	                }
 	                alter_idx_act->type = ALINDEX_TYPE_COALESCE;
 	                $$ = alter_idx_act;
 	            }
 	        | INITRANS ICONST
 	            {
 	                alter_index_action_t *alter_idx_act = NULL;
 	                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
 	                if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
 	                }
 	                alter_idx_act->type = ALINDEX_TYPE_INITRANS;
 	                alter_idx_act->idx_def.initrans = $2;
 	                $$ = alter_idx_act;
 	            }
 	        | RENAME TO any_name
 	            {
 	                alter_index_action_t *alter_idx_act = NULL;
 	                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
 	                if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
 	                }
 	                alter_idx_act->type = ALINDEX_TYPE_RENAME;
 	                alter_idx_act->user = $3->owner;
 	                alter_idx_act->idx_def.new_name = $3->name;
 	                $$ = alter_idx_act;
 	            }
            | REBUILD alter_index_rebuild_options
                {
                    alter_index_action_t *alter_idx_act = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    alter_idx_act->type = ALINDEX_TYPE_REBUILD;
                    alter_idx_act->rebuild = *$2;
                    $$ = alter_idx_act;
                }
            | REBUILD PARTITION ColId alter_index_rebuild_options
                {
                    alter_index_action_t *alter_idx_act = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    alter_idx_act->type = ALINDEX_TYPE_REBUILD_PART;
                    alter_idx_act->rebuild = *$4;
                    alter_idx_act->rebuild.specified_parts = 1;
                    alter_idx_act->rebuild.part_name[0].str = $3;
                    alter_idx_act->rebuild.part_name[0].len = strlen($3);
                    $$ = alter_idx_act;
                }

            | REBUILD SUBPARTITION ColId alter_index_rebuild_options
                {
                    alter_index_action_t *alter_idx_act = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    alter_idx_act->type = ALINDEX_TYPE_REBUILD_SUBPART;
                    alter_idx_act->rebuild = *$4;
                    alter_idx_act->rebuild.specified_parts = 1;
                    alter_idx_act->rebuild.part_name[0].str = $3;
                    alter_idx_act->rebuild.part_name[0].len = strlen($3);
                    $$ = alter_idx_act;
                }

            | MODIFY_P PARTITION ColId UNUSABLE
                {
                    alter_index_action_t *alter_idx_act = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    alter_idx_act->type = ALINDEX_TYPE_MODIFY_PART;
                    alter_idx_act->mod_idxpart.part_name.str = $3;
                    alter_idx_act->mod_idxpart.part_name.len = strlen($3);
                    alter_idx_act->mod_idxpart.type = MODIFY_IDXPART_UNUSABLE;
                    $$ = alter_idx_act;
                }
            | MODIFY_P PARTITION ColId COALESCE
                {
                    alter_index_action_t *alter_idx_act = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    alter_idx_act->type = ALINDEX_TYPE_MODIFY_PART;
                    alter_idx_act->mod_idxpart.part_name.str = $3;
                    alter_idx_act->mod_idxpart.part_name.len = strlen($3);
                    alter_idx_act->mod_idxpart.type = MODIFY_IDXPART_COALESCE;
                    $$ = alter_idx_act;
                }
            | MODIFY_P PARTITION ColId INITRANS ICONST
                {
                    alter_index_action_t *alter_idx_act = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if ($5 < 1 || $5 > OG_MAX_TRANS) {
                        const char *keyword = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @4.offset;
                        OG_SRC_THROW_ERROR_EX(@4.loc, ERR_SQL_SYNTAX_ERROR, "%.*s must between 1 and %d ",
                            (int)(sizeof("INITRANS") - 1), keyword, OG_MAX_TRANS);
                        YYABORT;
                    }
                    if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    alter_idx_act->type = ALINDEX_TYPE_MODIFY_PART;
                    alter_idx_act->mod_idxpart.part_name.str = $3;
                    alter_idx_act->mod_idxpart.part_name.len = strlen($3);
                    alter_idx_act->mod_idxpart.type = MODIFY_IDXPART_INITRANS;
                    alter_idx_act->mod_idxpart.initrans = $5;
                    $$ = alter_idx_act;
                }
            | MODIFY_P SUBPARTITION ColId UNUSABLE
                {
                    alter_index_action_t *alter_idx_act = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    alter_idx_act->type = ALINDEX_TYPE_MODIFY_SUBPART;
                    alter_idx_act->mod_idxpart.part_name.str = $3;
                    alter_idx_act->mod_idxpart.part_name.len = strlen($3);
                    alter_idx_act->mod_idxpart.type = MODIFY_IDXSUBPART_UNUSABLE;
                    $$ = alter_idx_act;
                }
            | MODIFY_P SUBPARTITION ColId COALESCE
                {
                    alter_index_action_t *alter_idx_act = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(alter_index_action_t), (void **)&alter_idx_act) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
                    }
                    alter_idx_act->type = ALINDEX_TYPE_MODIFY_SUBPART;
                    alter_idx_act->mod_idxpart.part_name.str = $3;
                    alter_idx_act->mod_idxpart.part_name.len = strlen($3);
                    alter_idx_act->mod_idxpart.type = MODIFY_IDXSUBPART_COALESCE;
                    $$ = alter_idx_act;
                }


 	    ;

AlterIndexStmt:
 	        ALTER INDEX_P any_name alter_index_action
 	            {
 	                knl_alindex_def_t *def = NULL;
 	                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
 	                text_t table;
 	                stmt->context->type = OGSQL_TYPE_ALTER_INDEX;

 	                if (sql_alloc_mem(stmt->context, sizeof(knl_alindex_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed ");
 	                }
 	                def->user = $3->owner;
 	                def->name = $3->name;
 	                if (def->user.str == NULL) {
 	                    cm_str2text(stmt->session->curr_schema, &def->user);
 	                }
 	                if (knl_get_table_of_index(&stmt->session->knl_session, &def->user, &def->name, &table) != OG_SUCCESS) {
 	                    sql_check_user_priv(stmt, &def->user);
                        parser_abort_or_yyerror("get_table_of_index failed ");
 	                }
 	                if (sql_regist_ddl_table(stmt, &def->user, &table)) {
                        parser_abort_or_yyerror("regist_ddl_table failed ");
 	                }

 	                if (process_alter_index_action(stmt, $4, def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("process_alter_index_action failed ");
 	                }
 	                $$ = def;
 	            }

 	    ;

/* Consume the remaining DDL tokens before the statement semantic action runs. */
ddl_passthrough_tail:
            {
                int tok = YYLEX;
                while (tok != YYEOF) {
                    if (tok == LEX_ERROR_TOKEN) {
                        parser_abort_or_yyerror("lex error");
                    }
                    tok = YYLEX;
                }
                $$ = NULL;
            }
        ;

AlterTableStmt:
            ALTER TABLE_P ddl_passthrough_tail
                {
                    if (bison_parse_native_alter_table(yyscanner) != OG_SUCCESS) {
                        /* The native ALTER TABLE parser has already raised the precise error. */
                        YYABORT;
                    }
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    $$ = stmt->context->entry;
                }
        ;

AlterDatabaseStmt:
            ALTER DATABASE ddl_passthrough_tail
                {
                    if (bison_parse_native_alter_database(yyscanner) != OG_SUCCESS) {
                        /* The native ALTER DATABASE parser has already raised the precise error. */
                        YYABORT;
                    }
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    $$ = stmt->context->entry;
                }
        ;

CreateTablespaceStmt:
            CREATE TEMPORARY TABLESPACE ddl_passthrough_tail
                {
                    OG_THROW_ERROR(ERR_OPERATIONS_NOT_SUPPORT, "create temporary lead ", "temporary tablespace");
                    YYABORT;
                    $$ = NULL;
                }
            | CREATE opt_undo TABLESPACE tablespace_name extents_clause DATAFILE datafiles opt_createts_opts
                {
                    knl_space_def_t *def = NULL;
                    uint32 size = $5;
                    if (size < OG_MIN_EXTENT_SIZE || size > OG_MAX_EXTENT_SIZE) {
                        parser_yyerror("invalid extent size.");
                    }

                    if (og_parse_create_space(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &def, $2, $4, size,
                        $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create tablespace failed.");
                    }
                    $$ = def;
                }
            | CREATE opt_undo TABLESPACE tablespace_name DATAFILE datafiles opt_createts_opts
                {
                    knl_space_def_t *def = NULL;

                    if (og_parse_create_space(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &def, $2, $4, 0,
                        $6, $7) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create tablespace failed.");
                    }
                    $$ = def;
                }
        ;

extents_clause:
            EXTENTS num_size                                        { $$ = $2; }
        ;

opt_undo:
            UNDO                                                    { $$ = true; }
            | /* EMPTY */                                           { $$ = false; }
        ;

opt_alter_ts_db:
            DB_P                                                      { $$ = true; }
            | /* EMPTY */                                           { $$ = false; }
        ;

AlterTablespaceStmt:
            ALTER TABLESPACE opt_alter_ts_db ColId alterts_opt opt_segments
                {
                    knl_altspace_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_alter_tablespace(stmt, &def, (bool32)$3, $4, $5, $6) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse alter tablespace failed");
                    }
                    $$ = def;
                }
        ;

alterts_opt:
            ADD_P DATAFILE datafiles
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_ADD_DATAFILE_OPT;
                    opt->datafiles = $3;
                    $$ = opt;
                }
            | DROP DATAFILE files
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_DROP_DATAFILE_OPT;
                    opt->datafiles = $3;
                    $$ = opt;
                }
            | AUTOEXTEND OFF
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_AUTOEXTEND_OFF_OPT;
                    $$ = opt;
                }
            | AUTOEXTEND ON next_size max_size
                {
                    alterts_opt *opt = NULL;
                    int64 max_filesize = (int64)g_instance->kernel.attr.page_size * OG_MAX_DATAFILE_PAGES;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_AUTOEXTEND_ON_OPT;
                    opt->autoextend.next_size = $3;
                    opt->autoextend.max_size = $4;
                    if (opt->autoextend.max_size > max_filesize) {
                        parser_yyerror("invalid datafile autoextend max size.");
                    }
                    if (opt->autoextend.max_size > 0 && opt->autoextend.next_size > opt->autoextend.max_size) {
                        parser_yyerror("invalid datafile autoextend next size.");
                    }
                    $$ = opt;
                }
            | AUTOOFFLINE on_or_off
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_AUTOOFFLINE_OPT;
                    opt->on_off = $2;
                    $$ = opt;
                }
            | RENAME TO ColId
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_RENAME_OPT;
                    opt->new_name = $3;
                    $$ = opt;
                }
            | RENAME DATAFILE files TO files
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_RENAME_DATAFILE_OPT;
                    opt->rename_datafiles.old_files = $3;
                    opt->rename_datafiles.new_files = $5;
                    $$ = opt;
                }
            | OFFLINE DATAFILE files
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_OFFLINE_DATAFILE_OPT;
                    opt->datafiles = $3;
                    $$ = opt;
                }
            | AUTOPURGE on_or_off
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_AUTOPURGE_OPT;
                    opt->on_off = $2;
                    $$ = opt;
                }
            | SHRINK SPACE_P KEEP num_size
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    int64 max_size = (int64)OG_MAX_SPACE_FILES * g_instance->kernel.attr.page_size * OG_MAX_DATAFILE_PAGES;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_SHRINK_SPACE_OPT;
                    opt->size = $4;
                    if (opt->size < OG_MIN_USER_DATAFILE_SIZE || opt->size > max_size) {
                        parser_yyerror("invalid size for shrink space");
                    }
                    $$ = opt;
                }
            | PUNCH opt_punch_size
                {
                    alterts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(alterts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("Memory allocation failed for alterts_opt");
                    }
                    opt->type = ALTERTS_PUNCH_OPT;
                    opt->size = $2;
                    if (opt->size != OG_INVALID_INT64 && (opt->size < OG_MIN_USER_DATAFILE_SIZE ||
                        opt->size > OG_MAX_PUNCH_SIZE)) {
                        parser_yyerror("invalid size for punch");
                    }
                    $$ = opt;
                }
        ;

opt_punch_size:
            SIZE num_size                                           { $$ = $2; }
            | /* EMPTY */                                           { $$ = OG_INVALID_INT64; }
        ;

opt_segments:
            SEGMENTS BigintOnly                                     { $$ = $2; }
            | /* EMPTY */                                           { $$ = OG_INVALID_INT64; }
        ;

on_or_off:
            ON                                                      { $$ = true; }
            | OFF                                                   { $$ = false; }
        ;

CreateIndexStmt:
            CREATE opt_unique INDEX_P opt_if_not_exists any_name ON any_name '(' index_column_list ')' opt_createidx_opts
                {
                    knl_index_def_t *def = NULL;
                    if (og_parse_create_index(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &def, $5,
                        $7, $9, $11) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create index failed");
                    }
                    def->unique = $2;
                    if ($4) {
                        def->options |= CREATE_IF_NOT_EXISTS;
                    }
                    $$ = def;
                }
        ;

CreateIndexClusterStmt:
            CREATE INDEXCLUSTER '(' index_cluster_list ')'
                {
                    knl_indexes_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *index_list = $4;
                    knl_index_def_t *index_def = NULL;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_indexes_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    def->index_count = 0;
                    stmt->context->type = OGSQL_TYPE_CREATE_INDEXES;

                    for (uint32 i = 0; i < index_list->count; i++) {
                        if (def->index_count >= OG_MAX_INDEX_COUNT_PERSQL) {
                            OG_THROW_ERROR(ERR_OPERATIONS_NOT_ALLOW, "create more than eight indexes in one SQL statement");
                            YYABORT;
                        }
                        index_def = (knl_index_def_t*)cm_galist_get(index_list, i);
                        def->indexes_def[def->index_count] = *index_def;
                        def->index_count++;
                    }
                    $$ = def;
                }
        ;

index_cluster_list:
            index_cluster_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }

                    $$ = list;
                }
            | index_cluster_list ',' index_cluster_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }

                    $$ = list;
                }
        ;

index_cluster_item:
            opt_unique INDEX_P any_name ON any_name '(' index_column_list ')' opt_createidx_opts
                {
                    knl_index_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_index(stmt, &def, $3, $5, $7, $9) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create index failed");
                    }

                    def->unique = $1;
                    $$ = def;
                }
        ;

CreateSequenceStmt:
            CREATE SEQUENCE any_name opt_createseq_opts
                {
                    knl_sequence_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_sequence(stmt, &def, $3, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create sequence failed");
                    }
                    $$ = def;
                }
        ;

AlterSequenceStmt:
            ALTER SEQUENCE any_name opt_alterseq_opts
                {
                    knl_sequence_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_alter_sequence(stmt, &def, $3, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse alter sequence failed");
                    }
                    $$ = def;
                }
        ;

opt_createseq_opts:
            createseq_opts                                  { $$ = $1; }
            | /* EMPTY */                                   { $$ = NULL; }
        ;

opt_alterseq_opts:
            alterseq_opts                                   { $$ = $1; }
            | /* EMPTY */                                   { $$ = NULL; }
        ;

createseq_opts:
            createseq_opt
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create seq opt list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert seq opt failed.");
                    }
                    $$ = list;
                }
            | createseq_opts createseq_opt
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert seq opt failed.");
                    }
                    $$ = list;
                }
        ;

alterseq_opts:
            alterseq_opt
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create alter seq opt list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert alter seq opt failed.");
                    }
                    $$ = list;
                }
            | alterseq_opts alterseq_opt
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert alter seq opt failed.");
                    }
                    $$ = list;
                }
        ;

alterseq_opt:
            createseq_opt                                    { $$ = $1; }
            | RESTART
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_RESTART_OPT;
                    opt->loc = @1.loc;
                    opt->value = 0;
                    $$ = opt;
                }
        ;

SignedIconst: ICONST                                { $$ = $1; }
            | '+' ICONST                            { $$ = + $2; }
            | '-' ICONST                            { $$ = - $2; }
            | I64CONST                              { $$ = $1; }
            | '+' I64CONST                          { $$ = + $2; }
            | '-' I64CONST                          { $$ = - $2; }
        ;

BigintOnly:
            FCONST
                {
                    int64 res = 0;
                    if (strGetSeqvalInt64($1, OG_FALSE, &res) != OG_SUCCESS) {
                        parser_abort_or_yyerror("get int64 failed");
                    }
                    $$ = res;
                }
            | '+' FCONST
                {
                    int64 res = 0;
                    if (strGetSeqvalInt64($2, OG_FALSE, &res) != OG_SUCCESS) {
                        parser_abort_or_yyerror("get int64 failed");
                    }
                    $$ = + res;
                }
            | '-' FCONST
                {
                    int64 res = 0;
                    if (strGetSeqvalInt64($2, OG_TRUE, &res) != OG_SUCCESS) {
                        parser_abort_or_yyerror("get int64 failed");
                    }
                    $$ = res;
                }
            | SignedIconst
                {
                    $$ = $1;
                }
        ;

Uint64Only:
            FCONST
                {
                    uint64 res = 0;
                    if (cm_str2uint64($1, &res) != OG_SUCCESS) {
                        parser_abort_or_yyerror("invalid uint64");
                    }
                    $$ = res;
                }
            | '+' FCONST
                {
                    uint64 res = 0;
                    if (cm_str2uint64($2, &res) != OG_SUCCESS) {
                        parser_abort_or_yyerror("invalid uint64");
                    }
                    $$ = res;
                }
            | ICONST
                {
                    $$ = (uint64)$1;
                }
            | '+' ICONST
                {
                    $$ = (uint64)$2;
                }
            | I64CONST
                {
                    $$ = (uint64)$1;
                }
            | '+' I64CONST
                {
                    $$ = (uint64)$2;
                }
        ;

createseq_opt:
            INCREMENT BY BigintOnly
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_INCREMENT_OPT;
                    opt->loc = @1.loc;
                    opt->value = $3;
                    $$ = opt;
                }
            | MINVALUE BigintOnly
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_MINVALUE_OPT;
                    opt->loc = @1.loc;
                    opt->value = $2;
                    $$ = opt;
                }
            | NOMINVALUE
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_NOMINVALUE_OPT;
                    opt->loc = @1.loc;
                    opt->value = 0;
                    $$ = opt;
                }
            | MAXVALUE BigintOnly
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_MAXVALUE_OPT;
                    opt->loc = @1.loc;
                    opt->value = $2;
                    $$ = opt;
                }
            | NOMAXVALUE
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_NOMAXVALUE_OPT;
                    opt->loc = @1.loc;
                    opt->value = 0;
                    $$ = opt;
                }
            | START_WITH BigintOnly
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_START_OPT;
                    opt->loc = @1.loc;
                    opt->value = $2;
                    $$ = opt;
                }
            | CACHE BigintOnly
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_CACHE_OPT;
                    opt->loc = @1.loc;
                    opt->value = $2;
                    $$ = opt;
                }
            | NOCACHE
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_NOCACHE_OPT;
                    opt->loc = @1.loc;
                    opt->value = 0;
                    $$ = opt;
                }
            | CYCLE
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_CYCLE_OPT;
                    opt->loc = @1.loc;
                    opt->value = 0;
                    $$ = opt;
                }
            | NOCYCLE
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_NOCYCLE_OPT;
                    opt->loc = @1.loc;
                    opt->value = 0;
                    $$ = opt;
                }
            | ORDER
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_ORDER_OPT;
                    opt->loc = @1.loc;
                    opt->value = 0;
                    $$ = opt;
                }
            | NOORDER
                {
                    createseq_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createseq_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATESEQ_NOORDER_OPT;
                    opt->loc = @1.loc;
                    opt->value = 0;
                    $$ = opt;
                }
        ;

view_column_list:
            ColLabel
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create view column list failed.");
                    }
                    BISON_ABORT_IFERR(cm_galist_insert(list, $1));
                    $$ = list;
                }
            | view_column_list ',' ColLabel
                {
                    galist_t *list = $1;
                    BISON_ABORT_IFERR(cm_galist_insert(list, $3));
                    $$ = list;
                }
        ;

CreateViewStmt:
            CREATE opt_or_replace opt_force VIEW any_name opt_view_column_list opt_with_read_only view_query_as subquery_select
                {
                    knl_view_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t src_sql;
                    src_sql.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf;
                    src_sql.len = og_yyget_extra(yyscanner)->core_yy_extra.scanbuflen;

                    if (og_parse_create_view(stmt, &def, $5, $6, $2, $3, $7, $9, &src_sql, @9.offset) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create view failed");
                    }
                    $$ = def;
                }
        ;

view_query_as:
            AS { og_yyget_extra(yyscanner)->raw_parse.in_view_query = OG_TRUE; }
        ;

opt_with_read_only:
            WITH READ ONLY                   { $$ = OG_TRUE; }
            | /*EMPTY*/                      { $$ = OG_FALSE; }
        ;

opt_view_column_list:
            '(' view_column_list ')'                  { $$ = $2; }
            | /*EMPTY*/                                { $$ = NULL; }
        ;

CreateSynonymStmt:
            CREATE opt_or_replace opt_public SYNONYM any_name FOR any_name
                {
                    knl_synonym_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    uint32 flags = SYNONYM_IS_NULL;

                    if ($2) {
                        flags |= SYNONYM_IS_REPLACE;
                    }
                    if ($3) {
                        flags |= SYNONYM_IS_PUBLIC;
                    }

                    if (og_parse_create_synonym(stmt, &def, $5, $7, flags) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create synonym failed");
                    }
                    $$ = def;
                }
        ;

CreateProfileStmt:
            CREATE opt_or_replace PROFILE profile_name LIMIT profile_limit_list
                {
                    knl_profile_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_profile(stmt, &def, $4, $2, $6) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create profile failed");
                    }
                    $$ = def;
                }
        ;

AlterProfileStmt:
            ALTER PROFILE profile_name LIMIT profile_limit_list
                {
                    knl_profile_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_alter_profile(stmt, &def, $3, $5) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse alter profile failed");
                    }
                    $$ = def;
                }
        ;

profile_limit_list:
            profile_limit_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create profile limit list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert profile limit item failed.");
                    }
                    $$ = list;
                }
            | profile_limit_list profile_limit_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert profile limit item failed.");
                    }
                    $$ = list;
                }
        ;

profile_limit_item:
            profile_parameter profile_limit_value
                {
                    profile_limit_item_t *item = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(profile_limit_item_t), (void **)&item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    item->param_type = $1;
                    item->loc = @1.loc;
                    item->value = $2;
                    $$ = item;
                }
        ;

profile_limit_value:
            DEFAULT
                {
                    profile_limit_value_t *val = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(profile_limit_value_t), (void **)&val) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    val->type = VALUE_DEFAULT;
                    $$ = val;
                }
            | a_expr
                {
                    profile_limit_value_t *val = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(profile_limit_value_t), (void **)&val) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    expr_tree_t *expr = $1;
                    const base_yy_raw_parse_state_t *state = &og_yyget_extra(yyscanner)->raw_parse;
                    if (expr->root->type == EXPR_NODE_COLUMN &&
                        expr->root->word.column.table.value.len == 0 &&
                        expr->root->word.column.user.value.len == 0 &&
                        bison_word_at(state->sourcebuf, state->sourcebuflen, @1.offset, "UNLIMITED")) {
                        val->type = VALUE_UNLIMITED;
                    } else {
                        val->type = VALUE_NORMAL;
                        val->expr = expr;
                    }
                    $$ = val;
                }
        ;

profile_parameter:
            FAILED_LOGIN_ATTEMPTS_P                                     { $$ = FAILED_LOGIN_ATTEMPTS; }
            | PASSWORD_LIFE_TIME_P                                      { $$ = PASSWORD_LIFE_TIME; }
            | PASSWORD_REUSE_TIME_P                                     { $$ = PASSWORD_REUSE_TIME; }
            | PASSWORD_REUSE_MAX_P                                      { $$ = PASSWORD_REUSE_MAX; }
            | PASSWORD_LOCK_TIME_P                                      { $$ = PASSWORD_LOCK_TIME; }
            | PASSWORD_GRACE_TIME_P                                     { $$ = PASSWORD_GRACE_TIME; }
            | SESSIONS_PER_USER_P                                       { $$ = SESSIONS_PER_USER; }
            | PASSWORD_MIN_LEN_P                                        { $$ = PASSWORD_MIN_LEN; }
        ;

/* -------------------------
 * GRANT
 * ------------------------- */
GrantStmt:
            GRANT sys_priv_list TO grantee_list opt_with_admin
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_grant(stmt, &def, PRIV_TYPE_SYS_PRIV, $2, OBJ_TYPE_INVALID, NULL, $4, $5) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
            | GRANT obj_priv_list ON grant_objtype any_name TO grantee_list opt_with_grant
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_grant(stmt, &def, PRIV_TYPE_OBJ_PRIV, $2, $4, $5, $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
            | GRANT ALL ON grant_objtype any_name TO grantee_list opt_with_grant
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    if (sql_bison_make_all_priv_list(stmt, "ALL", @2.loc, &list) != OG_SUCCESS ||
                        og_parse_grant(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, $4, $5, $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
            | GRANT ALL PRIVILEGES ON grant_objtype any_name TO grantee_list opt_with_grant
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    if (sql_bison_make_all_priv_list(stmt, "ALL PRIVILEGES", @2.loc, &list) != OG_SUCCESS ||
                        og_parse_grant(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, $5, $6, $8, $9) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
            | GRANT obj_priv_list ON any_name TO grantee_list opt_with_grant
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_grant(stmt, &def, PRIV_TYPE_OBJ_PRIV, $2, OBJ_TYPE_INVALID, $4, $6, $7) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
            | GRANT ALL ON any_name TO grantee_list opt_with_grant
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    if (sql_bison_make_all_priv_list(stmt, "ALL", @2.loc, &list) != OG_SUCCESS ||
                        og_parse_grant(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, OBJ_TYPE_INVALID, $4, $6, $7) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
            | GRANT ALL PRIVILEGES ON any_name TO grantee_list opt_with_grant
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    if (sql_bison_make_all_priv_list(stmt, "ALL PRIVILEGES", @2.loc, &list) != OG_SUCCESS ||
                        og_parse_grant(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, OBJ_TYPE_INVALID, $5, $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
            | GRANT directory_priv_spec directory_priv_name TO grantee_list opt_with_grant
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    knl_priv_def_t *priv_def = NULL;
                    text_t priv_name;
                    priv_name.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @2.offset;
                    priv_name.len = @3.offset - @2.offset;
                    cm_trim_text(&priv_name);

                    if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create privilege list failed.");
                    }
                    if (cm_galist_new(list, sizeof(knl_priv_def_t), (pointer_t *)&priv_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new priv_def failed.");
                    }
                    if (sql_copy_name(stmt->context, &priv_name, &priv_def->priv_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed.");
                    }
                    priv_def->priv_id = $2;
                    priv_def->priv_type = PRIV_TYPE_OBJ_PRIV;
                    priv_def->start_loc = @2.loc;

                    if (og_parse_grant(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, OBJ_TYPE_DIRECTORY, $3, $5, $6) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
            | GRANT user_priv_spec ON USER any_name TO grantee_list
                {
                    knl_grant_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    knl_priv_def_t *priv_def = NULL;
                    text_t priv_name;
                    priv_name.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @2.offset;
                    priv_name.len = @3.offset - @2.offset;
                    cm_trim_text(&priv_name);

                    if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create privilege list failed.");
                    }
                    if (cm_galist_new(list, sizeof(knl_priv_def_t), (pointer_t *)&priv_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new priv_def failed.");
                    }
                    if (sql_copy_name(stmt->context, &priv_name, &priv_def->priv_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed.");
                    }
                    priv_def->priv_id = $2;
                    priv_def->priv_type = PRIV_TYPE_USER_PRIV;
                    priv_def->start_loc = @2.loc;

                    if (og_parse_grant(stmt, &def, PRIV_TYPE_USER_PRIV, list, OBJ_TYPE_USER, $5, $7, false) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse grant failed");
                    }
                    $$ = def;
                }
        ;

sys_priv_list:
            sys_priv_spec
                {
                    galist_t *list = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    knl_priv_def_t *priv_def = NULL;
                    uint32 rid;
                    text_t priv_name;
                    sql_bison_sys_privilege_text(yyscanner, @1.offset, &priv_name);
                    char role_buf[OG_NAME_BUFFER_SIZE] = { 0 };
                    priv_type_def priv_type;
                    uint32 priv_id;

                    if ($1 == ALL_PRIVILEGES) {
                        priv_type = PRIV_TYPE_ALL_PRIV;
                        priv_id = (uint32)$1;
                    } else if ($1 == OG_SYS_PRIVS_COUNT) {
                        priv_type = PRIV_TYPE_ROLE;
                        if (sql_bison_lookup_role(stmt, &priv_name, role_buf, sizeof(role_buf), &rid)) {
                            priv_id = rid;
                        } else {
                            parser_yyerror("invalid privilege or role name");
                        }
                    } else {
                        priv_type = PRIV_TYPE_SYS_PRIV;
                        priv_id = (uint32)$1;
                    }

                    if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create privilege list failed.");
                    }
                    if (cm_galist_new(list, sizeof(knl_priv_def_t), (pointer_t *)&priv_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new priv_def failed.");
                    }
                    if (sql_copy_name(stmt->context, &priv_name, &priv_def->priv_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed.");
                    }
                    priv_def->priv_id = priv_id;
                    priv_def->priv_type = priv_type;
                    priv_def->start_loc = @1.loc;
                    $$ = list;
                }
            | sys_priv_list ',' sys_priv_spec
                {
                    galist_t *list = $1;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    knl_priv_def_t *priv_def = NULL;
                    uint32 rid;
                    text_t priv_name;
                    sql_bison_sys_privilege_text(yyscanner, @3.offset, &priv_name);
                    char role_buf[OG_NAME_BUFFER_SIZE] = { 0 };
                    priv_type_def priv_type;
                    uint32 priv_id;

                    if ($3 == ALL_PRIVILEGES) {
                        priv_type = PRIV_TYPE_ALL_PRIV;
                        priv_id = (uint32)$3;
                    } else if ($3 == OG_SYS_PRIVS_COUNT) {
                        priv_type = PRIV_TYPE_ROLE;
                        if (sql_bison_lookup_role(stmt, &priv_name, role_buf, sizeof(role_buf), &rid)) {
                            priv_id = rid;
                        } else {
                            parser_yyerror("invalid privilege or role name");
                        }
                    } else {
                        priv_type = PRIV_TYPE_SYS_PRIV;
                        priv_id = (uint32)$3;
                    }

                    if (sql_check_privs_duplicated(list, &priv_name, priv_type) != OG_SUCCESS) {
                        parser_abort_or_yyerror("duplicate privilege listed");
                    }

                    if (cm_galist_new(list, sizeof(knl_priv_def_t), (pointer_t *)&priv_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new priv_def failed.");
                    }
                    if (sql_copy_name(stmt->context, &priv_name, &priv_def->priv_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed.");
                    }
                    priv_def->priv_id = priv_id;
                    priv_def->priv_type = priv_type;
                    priv_def->start_loc = @3.loc;
                    $$ = list;
                }
        ;

obj_priv_list:
            obj_priv_spec
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_create_list(stmt, &$$));
                    BISON_ABORT_IFERR(sql_bison_add_obj_priv(stmt, $$, $1, @1.loc));
                }
            | obj_priv_list ',' obj_priv_spec
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(sql_bison_add_obj_priv(stmt, $1, $3, @3.loc));
                    $$ = $1;
                }
        ;

sys_priv_spec:
            ALL                                 { $$ = ALL_PRIVILEGES; }
            | ALL PRIVILEGES                    { $$ = ALL_PRIVILEGES; }
            | ALTER ANY INDEX_P                 { $$ = ALTER_ANY_INDEX; }
            | ALTER ANY MATERIALIZED VIEW       { $$ = ALTER_ANY_MATERIALIZED_VIEW; }
            | ALTER ANY PROCEDURE               { $$ = ALTER_ANY_PROCEDURE; }
            | ALTER ANY ROLE                    { $$ = ALTER_ANY_ROLE; }
            | ALTER ANY SEQUENCE                { $$ = ALTER_ANY_SEQUENCE; }
            | ALTER ANY TABLE_P                 { $$ = ALTER_ANY_TABLE; }
            | ALTER ANY TRIGGER                 { $$ = ALTER_ANY_TRIGGER; }
            | ALTER DATABASE                    { $$ = ALTER_DATABASE; }
            | ALTER DATABASE LINK               { $$ = ALTER_DATABASE_LINK; }
            | ALTER NODE                        { $$ = ALTER_NODE; }
            | ALTER PROFILE                     { $$ = ALTER_PROFILE; }
            | ALTER SESSION                     { $$ = ALTER_SESSION; }
            | ALTER SYSTEM_P                    { $$ = ALTER_SYSTEM; }
            | ALTER TABLESPACE                  { $$ = ALTER_TABLESPACE; }
            | ALTER TENANT                      { $$ = ALTER_TENANT; }
            | ALTER USER                        { $$ = ALTER_USER; }
            | ANALYZE ANY                       { $$ = ANALYZE_ANY; }
            | COMMENT ANY TABLE_P               { $$ = COMMENT_ANY_TABLE; }
            | CREATE ANY DIRECTORY              { $$ = CREATE_ANY_DIRECTORY; }
            | CREATE ANY DISTRIBUTE RULE        { $$ = CREATE_ANY_DISTRIBUTE_RULE; }
            | CREATE ANY INDEX_P                { $$ = CREATE_ANY_INDEX; }
            | CREATE ANY LIBRARY                { $$ = CREATE_ANY_LIBRARY; }
            | CREATE ANY MATERIALIZED VIEW      { $$ = CREATE_ANY_MATERIALIZED_VIEW; }
            | CREATE ANY PROCEDURE              { $$ = CREATE_ANY_PROCEDURE; }
            | CREATE ANY SEQUENCE               { $$ = CREATE_ANY_SEQUENCE; }
            | CREATE ANY SQL_P MAP              { $$ = CREATE_ANY_SQL_MAP; }
            | CREATE ANY SYNONYM                { $$ = CREATE_ANY_SYNONYM; }
            | CREATE ANY TABLE_P                { $$ = CREATE_ANY_TABLE; }
            | CREATE ANY TRIGGER                { $$ = CREATE_ANY_TRIGGER; }
            | CREATE ANY TYPE_P                 { $$ = CREATE_ANY_TYPE; }
            | CREATE ANY VIEW                   { $$ = CREATE_ANY_VIEW; }
            | CREATE CTRLFILE                   { $$ = CREATE_CTRLFILE; }
            | CREATE DATABASE                   { $$ = CREATE_DATABASE; }
            | CREATE DATABASE LINK              { $$ = CREATE_DATABASE_LINK; }
            | CREATE DISTRIBUTE RULE            { $$ = CREATE_DISTRIBUTE_RULE; }
            | CREATE LIBRARY                    { $$ = CREATE_LIBRARY; }
            | CREATE MATERIALIZED VIEW          { $$ = CREATE_MATERIALIZED_VIEW; }
            | CREATE NODE                       { $$ = CREATE_NODE; }
            | CREATE PROCEDURE                  { $$ = CREATE_PROCEDURE; }
            | CREATE PROFILE                    { $$ = CREATE_PROFILE; }
            | CREATE PUBLIC SYNONYM             { $$ = CREATE_PUBLIC_SYNONYM; }
            | CREATE ROLE                       { $$ = CREATE_ROLE; }
            | CREATE SEQUENCE                   { $$ = CREATE_SEQUENCE; }
            | CREATE SESSION                    { $$ = CREATE_SESSION; }
            | CREATE SYNONYM                    { $$ = CREATE_SYNONYM; }
            | CREATE TABLE_P                    { $$ = CREATE_TABLE; }
            | CREATE TABLESPACE                 { $$ = CREATE_TABLESPACE; }
            | CREATE TENANT                     { $$ = CREATE_TENANT; }
            | CREATE TRIGGER                    { $$ = CREATE_TRIGGER; }
            | CREATE TYPE_P                     { $$ = CREATE_TYPE; }
            | CREATE USER                       { $$ = CREATE_USER; }
            | CREATE VIEW                       { $$ = CREATE_VIEW; }
            | DELETE_P ANY TABLE_P              { $$ = DELETE_ANY_TABLE; }
            | DROP ANY DIRECTORY                { $$ = DROP_ANY_DIRECTORY; }
            | DROP ANY DISTRIBUTE RULE          { $$ = DROP_ANY_DISTRIBUTE_RULE; }
            | DROP ANY INDEX_P                    { $$ = DROP_ANY_INDEX; }
            | DROP ANY LIBRARY                  { $$ = DROP_ANY_LIBRARY; }
            | DROP ANY MATERIALIZED VIEW        { $$ = DROP_ANY_MATERIALIZED_VIEW; }
            | DROP ANY PROCEDURE                { $$ = DROP_ANY_PROCEDURE; }
            | DROP ANY ROLE                     { $$ = DROP_ANY_ROLE; }
            | DROP ANY SEQUENCE                 { $$ = DROP_ANY_SEQUENCE; }
            | DROP ANY SQL_P MAP                { $$ = DROP_ANY_SQL_MAP; }
            | DROP ANY SYNONYM                  { $$ = DROP_ANY_SYNONYM; }
            | DROP ANY TABLE_P                  { $$ = DROP_ANY_TABLE; }
            | DROP ANY TRIGGER                  { $$ = DROP_ANY_TRIGGER; }
            | DROP ANY TYPE_P                   { $$ = DROP_ANY_TYPE; }
            | DROP ANY VIEW                     { $$ = DROP_ANY_VIEW; }
            | DROP DATABASE LINK                { $$ = DROP_DATABASE_LINK; }
            | DROP NODE                         { $$ = DROP_NODE; }
            | DROP PROFILE                      { $$ = DROP_PROFILE; }
            | DROP PUBLIC SYNONYM               { $$ = DROP_PUBLIC_SYNONYM; }
            | DROP TABLESPACE                   { $$ = DROP_TABLESPACE; }
            | DROP TENANT                       { $$ = DROP_TENANT; }
            | DROP USER                         { $$ = DROP_USER; }
            | EXECUTE ANY LIBRARY               { $$ = EXECUTE_ANY_LIBRARY; }
            | EXECUTE ANY PROCEDURE             { $$ = EXECUTE_ANY_PROCEDURE; }
            | EXECUTE ANY TYPE_P                { $$ = EXECUTE_ANY_TYPE; }
            | EXEMPT ACCESS POLICY              { $$ = EXEMPT_ACCESS_POLICY; }
            | EXEMPT REDACTION POLICY           { $$ = EXEMPT_REDACTION_POLICY; }
            | FLASHBACK ANY TABLE_P             { $$ = FLASHBACK_ANY_TABLE; }
            | FLASHBACK ARCHIVE_P ADMINISTER    { $$ = FLASHBACK_ARCHIVE_ADMINISTER; }
            | FORCE ANY TRANSACTION             { $$ = FORCE_ANY_TRANSACTION; }
            | GLOBAL QUERY REWRITE              { $$ = GLOBAL_QUERY_REWRITE; }
            | GRANT ANY OBJECT_P PRIVILEGE      { $$ = GRANT_ANY_OBJECT_PRIVILEGE; }
            | GRANT ANY PRIVILEGE               { $$ = GRANT_ANY_PRIVILEGE; }
            | GRANT ANY ROLE                    { $$ = GRANT_ANY_ROLE; }
            | INHERIT ANY PRIVILEGES            { $$ = INHERIT_ANY_PRIVILEGES; }
            | INSERT ANY TABLE_P                { $$ = INSERT_ANY_TABLE; }
            | LOCK_P ANY TABLE_P                { $$ = LOCK_ANY_TABLE; }
            | MANAGE TABLESPACE                 { $$ = MANAGE_TABLESPACE; }
            | ON COMMIT REFRESH                 { $$ = ON_COMMIT_REFRESH; }
            | PURGE DBA_RECYCLEBIN              { $$ = PURGE_DBA_RECYCLEBIN; }
            | READ ANY TABLE_P                  { $$ = READ_ANY_TABLE; }
            | SELECT ANY DICTIONARY             { $$ = SELECT_ANY_DICTIONARY; }
            | SELECT ANY SEQUENCE               { $$ = SELECT_ANY_SEQUENCE; }
            | SELECT ANY TABLE_P                { $$ = SELECT_ANY_TABLE; }
            | UNDER ANY VIEW                    { $$ = UNDER_ANY_VIEW; }
            | UNLIMITED TABLESPACE              { $$ = UNLIMITED_TABLESPACE; }
            | UPDATE ANY TABLE_P                { $$ = UPDATE_ANY_TABLE; }
            | USE_P ANY TABLESPACE              { $$ = USE_ANY_TABLESPACE; }
            | SYSBACKUP_P                       { $$ = SYSBACKUP; }
            | SYSDBA_P                          { $$ = SYSDBA; }
            | SYSOPER_P                         { $$ = SYSOPER; }
            | ColId
                {
                    $$ = OG_SYS_PRIVS_COUNT;
                }
        ;

obj_priv_spec:
            ALTER                               { $$ = OG_PRIV_ALTER; }
            | DELETE_P                          { $$ = OG_PRIV_DELETE; }
            | EXECUTE_KEY                       { $$ = OG_PRIV_EXECUTE; }
            | INDEX_P                           { $$ = OG_PRIV_INDEX; }
            | INSERT                            { $$ = OG_PRIV_INSERT; }
            | READ_KEY                          { $$ = OG_PRIV_READ; }
            | REFERENCES                        { $$ = OG_PRIV_REFERENCES; }
            | SELECT                            { $$ = OG_PRIV_SELECT; }
            | UPDATE                            { $$ = OG_PRIV_UPDATE; }
        ;

directory_priv_name:
            any_name
                {
                    $$ = $1;
                    $$->name.str = bison_sql_upper_name(yyscanner, $1->name.str, $1->name_offset);
                    if ($$->name.str == NULL) {
                        parser_abort_or_yyerror("copy directory name failed");
                    }
                }
        ;

directory_priv_spec:
            READ_ON_DIRECTORY                   { $$ = OG_PRIV_DIRE_READ; }
            | WRITE ON DIRECTORY                { $$ = OG_PRIV_DIRE_WRITE; }
            | EXECUTE_ON_DIRECTORY              { $$ = OG_PRIV_DIRE_EXECUTE; }
        ;


user_priv_spec:
            INHERIT PRIVILEGES                  { $$ = OG_PRIV_INHERIT_PRIVILEGES; }
        ;

/* -------------------------
 * REVOKE
 * ------------------------- */
RevokeStmt:
            REVOKE sys_priv_list FROM revokee_list
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_revoke(stmt, &def, PRIV_TYPE_SYS_PRIV, $2, OBJ_TYPE_INVALID, NULL, $4, false) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
            | REVOKE obj_priv_list ON grant_objtype any_name FROM revokee_list opt_revoke_cascade
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_revoke(stmt, &def, PRIV_TYPE_OBJ_PRIV, $2, $4, $5, $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
            | REVOKE ALL ON grant_objtype any_name FROM revokee_list opt_revoke_cascade
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    if (sql_bison_make_all_priv_list(stmt, "ALL", @2.loc, &list) != OG_SUCCESS ||
                        og_parse_revoke(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, $4, $5, $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
            | REVOKE ALL PRIVILEGES ON grant_objtype any_name FROM revokee_list opt_revoke_cascade
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    if (sql_bison_make_all_priv_list(stmt, "ALL PRIVILEGES", @2.loc, &list) != OG_SUCCESS ||
                        og_parse_revoke(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, $5, $6, $8, $9) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
            | REVOKE obj_priv_list ON any_name FROM revokee_list opt_revoke_cascade
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_revoke(stmt, &def, PRIV_TYPE_OBJ_PRIV, $2, OBJ_TYPE_INVALID, $4, $6, $7) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
            | REVOKE ALL ON any_name FROM revokee_list opt_revoke_cascade
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    if (sql_bison_make_all_priv_list(stmt, "ALL", @2.loc, &list) != OG_SUCCESS ||
                        og_parse_revoke(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, OBJ_TYPE_INVALID, $4, $6, $7) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
            | REVOKE ALL PRIVILEGES ON any_name FROM revokee_list opt_revoke_cascade
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    if (sql_bison_make_all_priv_list(stmt, "ALL PRIVILEGES", @2.loc, &list) != OG_SUCCESS ||
                        og_parse_revoke(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, OBJ_TYPE_INVALID, $5, $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
            | REVOKE directory_priv_spec directory_priv_name FROM revokee_list opt_revoke_cascade
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    knl_priv_def_t *priv_def = NULL;
                    text_t priv_name;
                    priv_name.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @2.offset;
                    priv_name.len = @3.offset - @2.offset;
                    cm_trim_text(&priv_name);

                    if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create privilege list failed.");
                    }
                    if (cm_galist_new(list, sizeof(knl_priv_def_t), (pointer_t *)&priv_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new priv_def failed.");
                    }
                    if (sql_copy_name(stmt->context, &priv_name, &priv_def->priv_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed.");
                    }
                    priv_def->priv_id = $2;
                    priv_def->priv_type = PRIV_TYPE_OBJ_PRIV;
                    priv_def->start_loc = @2.loc;

                    if (og_parse_revoke(stmt, &def, PRIV_TYPE_OBJ_PRIV, list, OBJ_TYPE_DIRECTORY, $3, $5, $6) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
            | REVOKE user_priv_spec ON USER any_name FROM revokee_list opt_revoke_cascade
                {
                    knl_revoke_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    galist_t *list = NULL;
                    knl_priv_def_t *priv_def = NULL;
                    text_t priv_name;
                    priv_name.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @2.offset;
                    priv_name.len = @3.offset - @2.offset;
                    cm_trim_text(&priv_name);

                    if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create privilege list failed.");
                    }
                    if (cm_galist_new(list, sizeof(knl_priv_def_t), (pointer_t *)&priv_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("new priv_def failed.");
                    }
                    if (sql_copy_name(stmt->context, &priv_name, &priv_def->priv_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed.");
                    }
                    priv_def->priv_id = $2;
                    priv_def->priv_type = PRIV_TYPE_USER_PRIV;
                    priv_def->start_loc = @2.loc;

                    if (og_parse_revoke(stmt, &def, PRIV_TYPE_USER_PRIV, list, OBJ_TYPE_USER, $5, $7, $8) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse revoke failed");
                    }
                    $$ = def;
                }
        ;

revokee_list:
            ColId
                {
                    galist_t *list = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_temp_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create revokee list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert revokee list failed.");
                    }
                    $$ = list;
                }
            | revokee_list ',' ColId
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert revokee list failed.");
                    }
                    $$ = list;
                }
        ;

opt_revoke_cascade:
            CASCADE CONSTRAINTS                  { $$ = true; }
            | /* EMPTY */                        { $$ = false; }
        ;

/* -------------------------
 * PURGE
 * ------------------------- */
PurgeStmt:
            PURGE TABLE_P any_name opt_purge_partition
                {
                    knl_purge_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    purge_type_t ptype = ($4 != NULL) ? PURGE_PART : PURGE_TABLE;
                    if (og_parse_purge(stmt, &def, ptype, $3, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse purge failed");
                    }
                    $$ = def;
                }
            | PURGE TABLE_P SCONST
                {
                    knl_purge_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_purge(stmt, &def, PURGE_TABLE_OBJECT, NULL, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse purge failed");
                    }
                    $$ = def;
                }
            | PURGE INDEX_P any_name
                {
                    knl_purge_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_purge(stmt, &def, PURGE_INDEX, $3, NULL) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse purge failed");
                    }
                    $$ = def;
                }
            | PURGE INDEX_P SCONST
                {
                    knl_purge_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_purge(stmt, &def, PURGE_INDEX_OBJECT, NULL, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse purge failed");
                    }
                    $$ = def;
                }
            | PURGE PARTITION SCONST
                {
                    knl_purge_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_purge(stmt, &def, PURGE_PART_OBJECT, NULL, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse purge failed");
                    }
                    $$ = def;
                }
            | PURGE TABLESPACE ColId
                {
                    knl_purge_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_purge(stmt, &def, PURGE_TABLESPACE, NULL, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse purge failed");
                    }
                    $$ = def;
                }
            | PURGE RECYCLEBIN
                {
                    knl_purge_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_purge(stmt, &def, PURGE_RECYCLEBIN, NULL, NULL) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse purge failed");
                    }
                    $$ = def;
                }
        ;

opt_purge_partition:
            PARTITION ColId                      { $$ = $2; }
            | /* EMPTY */                        { $$ = NULL; }
        ;

grantee_list:
            ColId
                {
                    galist_t *list = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_temp_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create grantee list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert grantee list failed.");
                    }
                    $$ = list;
                }
            | grantee_list ',' ColId
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert grantee list failed.");
                    }
                    $$ = list;
                }
        ;

opt_with_grant:
            WITH GRANT OPTION                   { $$ = true; }
            | /* EMPTY */                       { $$ = false; }
        ;

opt_with_admin:
            WITH ADMIN OPTION                   { $$ = true; }
            | /* EMPTY */                       { $$ = false; }
        ;

grant_objtype:
            TABLE_P         { $$ = OBJ_TYPE_TABLE; }
            | VIEW          { $$ = OBJ_TYPE_VIEW; }
            | SEQUENCE      { $$ = OBJ_TYPE_SEQUENCE; }
            | PACKAGE       { $$ = OBJ_TYPE_PACKAGE_SPEC; }
            | PROCEDURE     { $$ = OBJ_TYPE_PROCEDURE; }
            | FUNCTION      { $$ = OBJ_TYPE_FUNCTION; }
            | LIBRARY       { $$ = OBJ_TYPE_LIBRARY; }
        ;

CreateDirectoryStmt:
            CREATE opt_or_replace DIRECTORY ColId AS SCONST
                {
                    knl_directory_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    char *name = bison_sql_upper_name(yyscanner, $4, @4.offset);
                    if (name == NULL) {
                        parser_abort_or_yyerror("copy directory name failed");
                    }
                    if (og_parse_create_directory(stmt, &def, name, $6, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create directory failed");
                    }
                    $$ = def;
                }
        ;

CreateLibraryStmt:
            CREATE opt_or_replace LIBRARY any_name as_is SCONST
                {
                    pl_library_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_library(stmt, &def, $4, $6, $2) != OG_SUCCESS) {
                        if (cm_get_error_code() == ERR_FILE_NOT_EXIST) {
                            cm_try_set_error_loc(@6.loc);
                        }
                        parser_abort_or_yyerror("parse create library failed");
                    }
                    $$ = def;
                }
        ;

as_is:
            AS
            | IS
        ;

CreateCtrlfileStmt:
            CREATE CTRLFILE opt_ctrlfile_opts
                {
                    knl_rebuild_ctrlfile_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_create_ctrlfile(stmt, &def, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create ctrlfile failed");
                    }
                    $$ = def;
                }
        ;

opt_ctrlfile_opts:
            ctrlfile_opts                                 { $$ = $1; }
            | /* EMPTY */                                 { $$ = NULL; }
        ;

ctrlfile_opts:
            ctrlfile_opt
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create ctrlfile opt list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert ctrlfile opt failed.");
                    }
                    $$ = list;
                }
            | ctrlfile_opts ctrlfile_opt
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert ctrlfile opt failed.");
                    }
                    $$ = list;
                }
        ;

ctrlfile_opt:
            LOGFILE ctrlfile_file_list
                {
                    ctrlfile_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(ctrlfile_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CTRLFILE_LOGFILE_OPT;
                    opt->file_list = $2;
                    $$ = opt;
                }
            | DATAFILE ctrlfile_file_list
                {
                    ctrlfile_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(ctrlfile_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CTRLFILE_DATAFILE_OPT;
                    opt->file_list = $2;
                    $$ = opt;
                }
            | CHARSET charset_collate_name
                {
                    ctrlfile_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(ctrlfile_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CTRLFILE_CHARSET_OPT;
                    opt->charset = $2;
                    $$ = opt;
                }
            | ARCHIVELOG
                {
                    ctrlfile_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(ctrlfile_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CTRLFILE_ARCHIVELOG_OPT;
                    $$ = opt;
                }
            | NOARCHIVELOG
                {
                    ctrlfile_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(ctrlfile_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CTRLFILE_NOARCHIVELOG_OPT;
                    $$ = opt;
                }
        ;

ctrlfile_file_list:
            '(' ctrlfile_files ')'
                {
                    $$ = $2;
                }
        ;

ctrlfile_files:
            ctrlfile_file
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create ctrlfile list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert ctrlfile file failed.");
                    }
                    $$ = list;
                }
            | ctrlfile_files ',' ctrlfile_file
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert ctrlfile file failed.");
                    }
                    $$ = list;
                }
        ;

ctrlfile_file:
            SCONST
                {
                    knl_device_def_t *file = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_device_def_t), (void **)&file) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    const text_t name = { $1, strlen($1) };
                    if (sql_copy_file_name(stmt->context, (text_t *)&name, &file->name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed.");
                    }
                    $$ = file;
                }
        ;

/* create_table_prefix encodes bit 0 as TEMPORARY and bit 1 as GLOBAL. */
create_table_prefix:
            CREATE TABLE_P                                  { $$ = 0; }
            | CREATE TEMPORARY TABLE_P                      { $$ = 1; }
            | CREATE GLOBAL TABLE_P                         { $$ = 2; }
            | CREATE GLOBAL TEMPORARY TABLE_P               { $$ = 3; }
        ;

CreateTableStmt:
            create_table_prefix opt_if_not_exists any_name '(' OptTableElementList ')'
            opt_table_attrs opt_as_select
                {
                    knl_table_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    bool32 is_temp = ($1 & 1) != 0;
                    bool32 is_global = ($1 & 2) != 0;

                    if (is_global && !is_temp) {
                        parser_yyerror("TEMPORARY expected");
                    }
                    if (og_parse_create_table(stmt, &def, is_temp, is_global, $2, $3, $5, $7, $8, NULL,
                        bison_source_map_location(&og_yyget_extra(yyscanner)->core_yy_extra.source_map,
                            (uint32)og_yyget_extra(yyscanner)->core_yy_extra.scanbuflen)) !=
                        OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create table failed");
                    }
                    $$ = def;
                }
            | create_table_prefix opt_if_not_exists any_name opt_table_attrs AS subquery_select
                {
                    knl_table_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    bool32 is_temp = ($1 & 1) != 0;
                    bool32 is_global = ($1 & 2) != 0;

                    if (is_global && !is_temp) {
                        parser_yyerror("TEMPORARY expected");
                    }
                    if (og_parse_create_table(stmt, &def, is_temp, is_global, $2, $3, NULL, $4, $6, NULL,
                        bison_source_map_location(&og_yyget_extra(yyscanner)->core_yy_extra.source_map,
                            (uint32)og_yyget_extra(yyscanner)->core_yy_extra.scanbuflen)) !=
                        OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create table failed");
                    }
                    $$ = def;
                }
            | create_table_prefix opt_if_not_exists any_name '(' OptTableElementList ')' external_table
                {
                    knl_table_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    bool32 is_temp = ($1 & 1) != 0;
                    bool32 is_global = ($1 & 2) != 0;

                    if (is_global && !is_temp) {
                        parser_yyerror("TEMPORARY expected");
                    }
                    if (og_parse_create_table(stmt, &def, is_temp, is_global, $2, $3, $5, NULL, NULL, $7,
                        bison_source_map_location(&og_yyget_extra(yyscanner)->core_yy_extra.source_map,
                            (uint32)og_yyget_extra(yyscanner)->core_yy_extra.scanbuflen)) !=
                        OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create table failed");
                    }
                    $$ = def;
                }
        ;

external_table:
            ORGANIZATION EXTERNAL '(' opt_external_type DIRECTORY ColId LOCATION SCONST ')'
                {
                    knl_ext_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_organization(stmt, &def, $6, $8, NULL, NULL) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse organizatioon failed");
                    }
                    $$ = def;
                }
            | ORGANIZATION EXTERNAL '(' opt_external_type DIRECTORY ColId ACCESS PARAMETERS
            '(' RECORDS DELIMITED BY opt_delimited FIELDS TERMINATED BY field_terminate ')'
            LOCATION SCONST ')'
                {
                    knl_ext_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (og_parse_organization(stmt, &def, $6, $20, $13, $17) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse organizatioon failed");
                    }
                    $$ = def;
                }
        ;

opt_external_type:
            TYPE_P LOADER_P
            | /* empty */
        ;

opt_delimited:
            NEWLINE
                {
                    $$ = "\n";
                }
            | SCONST
                {
                    if (strlen($1) != 1) {
                        parser_yyerror("only single character is supported for records delimiter");
                    }
                    $$ = $1;
                }
        ;

field_terminate:
            SCONST
                {
                    if (strlen($1) != 1) {
                        parser_yyerror("only single character is supported for fields delimiter");
                    }
                    $$ = $1;
                }
        ;

OptTableElementList:
            TableElement
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create table column list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert table column item failed.");
                    }
                    $$ = list;
                }
            | OptTableElementList ',' TableElement
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert table column item failed.");
                    }
                    $$ = list;
                }
        ;

TableElement:
            columnDef
                {
                    parse_table_element_t *element = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(parse_table_element_t), (void **)&element) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    element->is_constraint = OG_FALSE;
                    element->col = $1;
                    $$ = element;
                }
            | TableConstraint
                {
                    parse_table_element_t *element = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(parse_table_element_t), (void **)&element) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    element->is_constraint = OG_TRUE;
                    element->cons = $1;
                    $$ = element;
                }
        ;

columnDef:
            ColId opt_column_type opt_column_attrs
                {
                    parse_column_t *col = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(parse_column_t), (void **)&col) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    col->col_name = $1;
                    col->loc = @1.loc;
                    col->has_datatype = OG_FALSE;
                    col->type = $2;
                    col->column_attrs = $3;
                    $$ = col;
                }
        ;

opt_column_type:
            Typename                                 { $$ = $1; }
            | /* EMPTY */         %prec UMINUS       { $$ = NULL; }
        ;

opt_column_attrs:
            column_attrs                             { $$ = $1; }
            | /* EMPTY */                            { $$ = NULL; }
        ;

column_attrs:
            column_attr
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create column attr list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert column attr failed.");
                    }
                    $$ = list;
                }
            | column_attrs column_attr
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert column attr failed.");
                    }
                    $$ = list;
                }
        ;

/* Keep the beginning of the full DEFAULT or ON UPDATE expression, including parentheses. */
column_default_expr:
            a_expr
                {
                    $$ = $1;
                    $$->loc = @1.loc;
                }
        ;

opt_column_on_update:
            ON UPDATE column_default_expr                            { $$ = $3; }
            | /* EMPTY */                               { $$ = NULL; }
        ;

opt_equal:
            '='
            | /* EMPTY */
        ;

column_attr:
            DEFAULT column_default_expr opt_column_on_update
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_DEFAULT;
                    attr->default_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @2.offset;
                    attr->default_text.len = yylloc.offset - @2.offset;
                    attr->insert_expr = $2;
                    attr->update_expr = $3;
                    $$ = attr;
                }
            | COMMENT SCONST
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_COMMENT;
                    attr->comment = $2;
                    $$ = attr;
                }
            | AUTO_INCREMENT
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_AUTO_INCREMENT;
                    $$ = attr;
                }
            | COLLATE opt_equal charset_collate_name
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_COLLATE;
                    attr->collate = $3;
                    $$ = attr;
                }
            | column_attr_cons
                {
                    $$ = $1;
                }
            | CONSTRAINT ColId column_attr_cons
                {
                    column_attr_t *attr = $3;
                    attr->cons_name = $2;
                    $$ = attr;
                }
        ;

column_attr_cons:
            PRIMARY_KEY
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_PRIMARY;
                    $$ = attr;
                }
            | UNIQUE
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_UNIQUE;
                    $$ = attr;
                }
            | REFERENCES any_name opt_ref_columns opt_foreign_action
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_REFERENCES;
                    attr->ref = $2;
                    attr->ref_cols = $3;
                    attr->refactor = $4;
                    $$ = attr;
                }
            | CHECK '(' cond_tree_expr ')'
                {
                    column_attr_t *attr = NULL;
                    text_t check_text;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_CHECK;
                    check_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @3.offset;
                    check_text.len = @4.offset - @3.offset;
                    cm_trim_text(&check_text);
                    if (sql_copy_text(stmt->context, &check_text, &attr->check_text)) {
                        parser_abort_or_yyerror("copy text failed");
                    }
                    attr->cond = $3;
                    $$ = attr;
                }
            | NOT NULL_P
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_NOT_NULL;
                    $$ = attr;
                }
            | NULL_P
                {
                    column_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(column_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = COL_ATTR_NULL;
                    $$ = attr;
                }
        ;

TableConstraint:
            CONSTRAINT ColId ConstraintElem
                {
                    // Constraint with name
                    parse_constraint_t *cons = $3;
                    cons->name = $2;
                    $$ = cons;
            }
            | ConstraintElem
                {
                    $$ = $1;
                }
        ;

opt_constraint_states:
            constraint_states                           { $$ = $1; }
            | /* EMPTY */                               { $$ = NULL; }
            /*
             * Keep USING INDEX as a dedicated tail here instead of a plain constraint_state item.
             * Otherwise PARALLEL/REVERSE can be parsed both as constraint states and as createidx_opts,
             * which introduces bison shift/reduce conflicts.
             */
            | constraint_states USING INDEX_P opt_createidx_opts
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_USING_INDEX;
                    state->index_opts = $4;

                    galist_t *list = $1;
                    if (cm_galist_insert(list, state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert constraint states list failed.");
                    }
                    $$ = list;
                }
            | USING INDEX_P opt_createidx_opts
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_USING_INDEX;
                    state->index_opts = $3;

                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create constraint states list failed.");
                    }
                    if (cm_galist_insert(list, state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert constraint states list failed.");
                    }
                    $$ = list;
                }
        ;

constraint_states:
            constraint_state
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create constraint states list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert constraint states list failed.");
                    }
                    $$ = list;
                }
            | constraint_states constraint_state
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert constraint states list failed.");
                    }
                    $$ = list;
                }
        ;

constraint_state:
            ENABLE_P
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_ENABLE;
                    $$ = state;
                }
            | DISABLE_P
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_DISABLE;
                    $$ = state;
                }
            | NOT DEFERRABLE
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_NOT_DEFEREABLE;
                    $$ = state;
                }
            | DEFERRABLE
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_DEFEREABLE;
                    $$ = state;
                }
            | INITIALLY IMMEDIATE
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_INITIALLY_IMMEDIATE;
                    $$ = state;
                }
            | INITIALLY DEFERRED
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_INITIALLY_DEFERRED;
                    $$ = state;
                }
            | RELY
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_RELY;
                    $$ = state;
                }
            | NORELY
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_NO_RELY;
                    $$ = state;
                }
            | VALIDATE
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_VALIDATE;
                    $$ = state;
                }
            | NOVALIDATE
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_NO_VALIDATE;
                    $$ = state;
                }
            | PARALLEL ICONST
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_PARALLEL;
                    if ($2 <= 0 || $2 > OG_MAX_INDEX_PARALLELISM) {
                        parser_yyerror("parallelism must between 1 and 48. ");
                    }
                    state->parallelism = $2;
                    $$ = state;
                }
            | REVERSE
                {
                    constraint_state *state = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(constraint_state),
                        (void **)&state) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    state->type = CONS_STATE_REVERSE;
                    $$ = state;
                }
        ;

ConstraintElem:
            PRIMARY_KEY '(' table_column_list ')' opt_constraint_states
                {
                    parse_constraint_t *cons = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(parse_constraint_t),
                        (void **)&cons) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    cons->type = CONS_TYPE_PRIMARY;
                    cons->name = NULL;
                    cons->column_list = $3;
                    cons->state_opts = $5;
                    $$ = cons;
                }
            | UNIQUE '(' table_column_list ')' opt_constraint_states
                {
                    parse_constraint_t *cons = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(parse_constraint_t),
                        (void **)&cons) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    cons->type = CONS_TYPE_UNIQUE;
                    cons->name = NULL;
                    cons->column_list = $3;
                    cons->state_opts = $5;
                    $$ = cons;
                }
            | FOREIGN_KEY '(' table_column_list ')' REFERENCES any_name opt_ref_columns opt_foreign_action
                {
                    parse_constraint_t *cons = NULL;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(parse_constraint_t),
                        (void **)&cons) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    cons->type = CONS_TYPE_REFERENCE;
                    cons->name = NULL;
                    cons->cols = $3;
                    cons->ref = $6;
                    cons->ref_cols = $7;
                    cons->refactor = $8;
                    $$ = cons;
                }
            | CHECK '(' cond_tree_expr ')'
                {
                    parse_constraint_t *cons = NULL;
                    text_t check_text;
                    if (sql_stack_alloc(og_yyget_extra(yyscanner)->core_yy_extra.stmt, sizeof(parse_constraint_t),
                        (void **)&cons) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    cons->type = CONS_TYPE_CHECK;
                    cons->name = NULL;
                    check_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @3.offset;
                    check_text.len = @4.offset - @3.offset;
                    cm_trim_text(&check_text);
                    if (sql_copy_text(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context, &check_text, &cons->check_text)) {
                        parser_abort_or_yyerror("copy text failed");
                    }
                    cons->cond = $3;
                    $$ = cons;
                }
        ;

opt_ref_columns:
            '(' table_column_list ')'                  { $$ = $2; }
            | /* EMPTY */
                {
                    /* An empty list lets both foreign key paths use the parent primary key. */
                    BISON_ABORT_IFERR(sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &$$));
                }
        ;

opt_foreign_action:
            ON DELETE_P CASCADE                         { $$ = REF_DEL_NOT_ALLOWED | REF_DEL_CASCADE; }
            | ON DELETE_P SET NULL_P                    { $$ = REF_DEL_NOT_ALLOWED | REF_DEL_SET_NULL; }
            | /* EMPTY */                               { $$ = REF_DEL_NOT_ALLOWED; }
        ;

table_column_list:
            table_column
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create column list failed");
                    }
                    BISON_ABORT_IFERR(cm_galist_insert(list, $1));
                    $$ = list;
                }
            | table_column_list ',' table_column
                {
                    galist_t *list = $1;
                    BISON_ABORT_IFERR(cm_galist_insert(list, $3));
                    $$ = list;
                }
        ;

table_column:
            ColId
                {
                    /* Create index column entry */
                    knl_index_col_def_t *col_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_index_col_def_t), (void **)&col_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc memory failed");
                    }
                    col_def->is_func = OG_FALSE;
                    col_def->func_expr = NULL;
                    col_def->func_text.len = 0;
                    col_def->name.str = $1;
                    col_def->name.len = strlen($1);
                    $$ = col_def;
                }
        ;

column_name_list:
            ColId
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create column name list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert column name failed.");
                    }
                    $$ = list;
                }
            | column_name_list ',' ColId
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert column name failed.");
                    }
                    $$ = list;
                }
        ;

opt_table_attrs:
            table_attrs                              { $$ = $1; }
            | /* EMPTY */                            { $$ = NULL; }
        ;

table_attrs:
            table_attr
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create table attr list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert table attr failed.");
                    }
                    $$ = list;
                }
            | table_attrs table_attr
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert table attr failed.");
                    }
                    $$ = list;
                }
        ;

table_attr:
            TABLESPACE tablespace_name
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_TABLESPACE;
                    attr->str_value = $2;
                    $$ = attr;
                }
            | INITRANS ICONST
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_INITRANS;
                    if ($2 <= 0 || $2 > OG_MAX_TRANS) {
                        parser_yyerror("initrans must between 1 and 255.");
                    }
                    attr->int_value = $2;
                    $$ = attr;
                }
            | MAXTRANS ICONST
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_MAXTRANS;
                    if ($2 <= 0 || $2 > OG_MAX_TRANS) {
                        parser_yyerror("maxtrans must between 1 and 255.");
                    }
                    attr->int_value = $2;
                    $$ = attr;
                }
            | PCTFREE ICONST
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_PCTFREE;
                    if ($2 < 0 || $2 > 80) {
                        parser_yyerror("pctfree must between 0 and 80");
                    }
                    attr->int_value = $2;
                    $$ = attr;
                }
            | CRMODE row_or_page
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_CRMODE;
                    attr->int_value = $2;
                    $$ = attr;
                }
            | FORMAT csf_or_asf
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_FORMAT;
                    attr->bool_value = $2;
                    $$ = attr;
                }
            | SYSTEM_P ICONST
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_SYSTEM;
                    if ($2 <= 0 || $2 >= OG_EX_SYSID_END || ($2 >= OG_RESERVED_SYSID && $2 < OG_EX_SYSID_START)) {
                        parser_yyerror("system must between 1 and 64 or 1024 and 1536 ");
                    }
                    attr->int_value = $2;
                    $$ = attr;
                }
            | STORAGE '(' storage_opts ')'
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_STORAGE;
                    attr->storage_def = $3;
                    $$ = attr;
                }
            | LOB '(' column_name_list ')' STORE_P AS opt_seg_name opt_lob_store_params
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_LOB;
                    attr->lob_columns = $3;
                    attr->seg_name = $7;
                    attr->lob_store_params = $8;
                    $$ = attr;
                }
            | ON COMMIT delete_or_perserve ROWS
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_ON_COMMIT;
                    attr->int_value = $3;
                    $$ = attr;
                }
            | APPENDONLY on_or_off
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_APPENDONLY;
                    attr->bool_value = $2;
                    $$ = attr;
                }
            | table_partitioning_clause
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_PARTITION;
                    attr->partition = (parser_table_part*)$1;
                    $$ = attr;
                }
            | AUTO_INCREMENT opt_equal auto_increment_start
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_AUTO_INCREMENT;
                    attr->int64_value = $3;
                    $$ = attr;
                }
            | opt_default charset opt_equal charset_collate_name
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_CHARSET;
                    attr->str_value = $4;
                    $$ = attr;
                }
            | opt_default COLLATE opt_equal charset_collate_name
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_COLLATE;
                    attr->str_value = $4;
                    $$ = attr;
                }
            | CACHE
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_CACHE;
                    $$ = attr;
                }
            | NOCACHE
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_NO_CACHE;
                    $$ = attr;
                }
            | LOGGING
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_LOGGING;
                    $$ = attr;
                }
            | NOLOGGING
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_NO_LOGGING;
                    $$ = attr;
                }
            | COMPRESS opt_compress_for
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_COMPRESS;
                    attr->int_value = $2;
                    $$ = attr;
                }
            | NOCOMPRESS
                {
                    table_attr_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(table_attr_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = TABLE_ATTR_NO_COMPRESS;
                    $$ = attr;
                }
        ;

table_partitioning_clause:
            range_partitioning_clause                       { $$ = $1; }
            | list_partitioning_clause                      { $$ = $1; }
            | hash_partitioning_clause                      { $$ = $1; }
        ;

range_partitioning_clause:
            PARTITION BY RANGE '(' column_name_list ')' opt_interval_partition_clause subpartitioning_clause
            opt_subpartitions_num '(' range_partition_list ')'
                {
                    parser_table_part *part = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(parser_table_part), (void **)&part) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    part->part_type = PART_TYPE_RANGE;
                    part->column_list = $5;
                    part->interval = (parser_interval_part*)$7;
                    part->subpart = $8;

                    if ((part->subpart == NULL || part->subpart->part_type != PART_TYPE_HASH) && $9 != NULL) {
                        parser_yyerror("only hash partition can specify subpartitions");
                    }

                    part->subpart_store_in = $9;
                    part->partitions = $11;
                    $$ = part;
                }
        ;

range_partition_list:
            range_partition_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | range_partition_list ',' range_partition_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
        ;

range_partition_item:
            PARTITION ColId VALUES LESS THAN '(' range_partition_boundary_list ')' opt_part_options
            opt_subpartition_clause
                {
                    part_item_t *item = NULL;
                    text_t expr_text;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(part_item_t), (void **)&item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    expr_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @7.offset;
                    expr_text.len = @8.offset - @7.offset;
                    cm_trim_text(&expr_text);
                    if (sql_copy_text(stmt->context, &expr_text, &item->hiboundval) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy text failed");
                    }
                    item->name = $2;
                    item->boundaries = $7;
                    item->opts = $9;
                    item->subpart_clause = (subpart_clause_t*)$10;
                    $$ = item;
                }
        ;

range_partition_boundary_list:
            a_expr
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | range_partition_boundary_list ',' a_expr
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
        ;

opt_subpartition_clause:
            subpartitions_num
                {
                    subpart_clause_t *subpart_clause = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(subpart_clause_t), (void **)&subpart_clause) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    subpart_clause->is_store_in = OG_TRUE;
                    subpart_clause->subpart_store_in = $1;
                    $$ = subpart_clause;
                }
            | '(' range_subpartition_list ')'
                {
                    subpart_clause_t *subpart_clause = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(subpart_clause_t), (void **)&subpart_clause) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    subpart_clause->is_store_in = OG_FALSE;
                    subpart_clause->subparts = $2;
                    $$ = subpart_clause;
                }
            | '(' list_subpartition_list ')'
                {
                    subpart_clause_t *subpart_clause = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(subpart_clause_t), (void **)&subpart_clause) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    subpart_clause->is_store_in = OG_FALSE;
                    subpart_clause->subparts = $2;
                    $$ = subpart_clause;
                }
            | '(' hash_subpartition_list ')'
                {
                    subpart_clause_t *subpart_clause = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(subpart_clause_t), (void **)&subpart_clause) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    subpart_clause->is_store_in = OG_FALSE;
                    subpart_clause->subparts = $2;
                    $$ = subpart_clause;
                }
            | /* EMPTY */
                {
                    $$ = NULL;
                }
        ;

range_subpartition_list:
            range_subpartition_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | range_subpartition_list ',' range_subpartition_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
        ;

range_subpartition_item:
            SUBPARTITION ColId VALUES LESS THAN '(' range_partition_boundary_list ')' opt_subpart_tablespace_option
                {
                    part_item_t *item = NULL;
                    text_t expr_text;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(part_item_t), (void **)&item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    expr_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @7.offset;
                    expr_text.len = @8.offset - @7.offset;
                    cm_trim_text(&expr_text);
                    if (sql_copy_text(stmt->context, &expr_text, &item->hiboundval) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy text failed");
                    }
                    item->name = $2;
                    item->boundaries = $7;
                    item->tablespace = $9;
                    $$ = item;
                }
        ;

list_subpartition_list:
            list_subpartition_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | list_subpartition_list ',' list_subpartition_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
        ;

list_subpartition_item:
            SUBPARTITION ColId VALUES '(' listValueList ')' opt_subpart_tablespace_option
                {
                    part_item_t *item = NULL;
                    text_t expr_text;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(part_item_t), (void **)&item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    expr_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @5.offset;
                    expr_text.len = @6.offset - @5.offset;
                    cm_trim_text(&expr_text);
                    if (sql_copy_text(stmt->context, &expr_text, &item->hiboundval) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy text failed");
                    }
                    item->name = $2;
                    item->boundaries = $5;
                    item->tablespace = $7;
                    $$ = item;
                }
        ;

hash_subpartition_list:
            hash_subpartition_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | hash_subpartition_list ',' hash_subpartition_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
        ;

hash_subpartition_item:
            SUBPARTITION ColId opt_subpart_tablespace_option
                {
                    part_item_t *item = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(part_item_t), (void **)&item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    item->name = $2;
                    item->tablespace = $3;
                    $$ = item;
                }
        ;

list_partitioning_clause:
            PARTITION BY LIST '(' column_name_list ')' subpartitioning_clause
            opt_subpartitions_num '(' list_partition_list ')'
                {
                    parser_table_part *part = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(parser_table_part), (void **)&part) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    part->part_type = PART_TYPE_LIST;
                    part->column_list = $5;
                    part->subpart = $7;

                    if ((part->subpart == NULL || part->subpart->part_type != PART_TYPE_HASH) && $8 != NULL) {
                        parser_yyerror("only hash partition can specify subpartitions");
                    }

                    part->subpart_store_in = $8;
                    part->partitions = $10;
                    $$ = part;
                }
        ;

list_partition_list:
            list_partition_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | list_partition_list ',' list_partition_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
        ;

list_partition_item:
            PARTITION ColId VALUES '(' listValueList ')' opt_part_options
            opt_subpartition_clause
                {
                    part_item_t *item = NULL;
                    text_t expr_text;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(part_item_t), (void **)&item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    expr_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @5.offset;
                    expr_text.len = @6.offset - @5.offset;
                    cm_trim_text(&expr_text);
                    if (sql_copy_text(stmt->context, &expr_text, &item->hiboundval) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy text failed");
                    }
                    item->name = $2;
                    item->boundaries = $5;
                    item->opts = $7;
                    item->subpart_clause = $8;
                    $$ = item;
                }
        ;

listValueList:
            DEFAULT                                         { $$ = NULL; }
            | expr_or_implicit_row_list                     { $$ = $1; }
        ;

hash_partitioning_clause:
            PARTITION BY HASH '(' column_name_list ')' subpartitioning_clause
            partitions_num opt_subpartitions_num
                {
                    parser_table_part *part = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(parser_table_part), (void **)&part) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    part->part_type = PART_TYPE_HASH;
                    part->column_list = $5;
                    part->subpart = (parser_table_subpart*)$7;
                    part->part_store_in = $8;

                    if ((part->subpart == NULL || part->subpart->part_type != PART_TYPE_HASH) && $9 != NULL) {
                        parser_yyerror("only hash partition can specify subpartitions");
                    }

                    part->subpart_store_in = $9;
                    $$ = part;
                }
            | PARTITION BY HASH '(' column_name_list ')' subpartitioning_clause
              opt_subpartitions_num '(' hash_partition_list ')'
                {
                    parser_table_part *part = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(parser_table_part), (void **)&part) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    part->part_type = PART_TYPE_HASH;
                    part->column_list = $5;
                    part->subpart = (parser_table_subpart*)$7;

                    if ((part->subpart == NULL || part->subpart->part_type != PART_TYPE_HASH) && $8 != NULL) {
                        parser_yyerror("only hash partition can specify subpartitions");
                    }

                    part->subpart_store_in = $8;
                    part->partitions = $10;
                    $$ = part;
                }
        ;

hash_partition_list:
            hash_partition_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
            | hash_partition_list ',' hash_partition_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed.");
                    }
                    $$ = list;
                }
        ;

hash_partition_item:
            PARTITION ColId opt_part_options opt_subpartition_clause
                {
                    part_item_t *item = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(part_item_t), (void **)&item) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    item->name = $2;
                    item->opts = $3;
                    item->subpart_clause = $4;
                    $$ = item;
                }
        ;

opt_interval_partition_clause:
            INTERVAL '(' a_expr ')' opt_interval_tablespaceList
                {
                    parser_interval_part *interval = NULL;
                    text_t expr_text;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(parser_interval_part), (void **)&interval) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    expr_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @3.offset;
                    expr_text.len = @4.offset - @3.offset;
                    cm_trim_text(&expr_text);
                    if (sql_copy_text(stmt->context, &expr_text, &interval->interval_text) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy text failed");
                    }
                    interval->expr = $3;
                    interval->tablespaces = $5;
                    $$ = interval;
                }
            | /* EMPTY */                                       { $$ = NULL; }
        ;

opt_interval_tablespaceList:
            STORE_P IN_P  '(' tablespaceList ')'                { $$= $4; }
            | /* EMPTY */                                       { $$ = NULL; }
        ;

tablespaceList:
            tablespace
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create tablespace list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert tablespace failed.");
                    }
                    $$ = list;
                }
            | tablespaceList ',' tablespace
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert tablespace failed.");
                    }
                    $$ = list;
                }
        ;

tablespace:
            TABLESPACE tablespace_name                      { $$ = $2; }
        ;

subpartitioning_clause:
            SUBPARTITION BY partition_type '(' column_name_list ')'
                {
                    parser_table_subpart *subpart = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(parser_table_subpart), (void **)&subpart) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    subpart->part_type = $3;
                    subpart->column_list = $5;
                    $$ = subpart;
                }
            | /* empty */                       { $$ = NULL; }
        ;

partition_type:
            RANGE                                           { $$ = PART_TYPE_RANGE; }
            | LIST                                          { $$ = PART_TYPE_LIST; }
            | HASH                                          { $$ = PART_TYPE_HASH; }
        ;

partitions_num:
            PARTITIONS ICONST opt_partition_store_in_clause
                {
                    part_store_in_clause *store_in = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(part_store_in_clause), (void **)&store_in) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    store_in->num = $2;
                    store_in->tablespaces = $3;
                    $$ = store_in;
                }
        ;

opt_partition_store_in_clause:
            STORE_P IN_P '(' tablespace_name_list ')'       { $$ = $4; }
            | /* EMPTY */                                   { $$ = NULL; }
        ;

subpartitions_num:
            SUBPARTITIONS ICONST opt_partition_store_in_clause
                {
                    part_store_in_clause *store_in = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(part_store_in_clause), (void **)&store_in) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    store_in->num = $2;
                    store_in->tablespaces = $3;
                    $$ = store_in;
                }
        ;

opt_subpartitions_num:
            subpartitions_num                               { $$ = $1; }
            | /* EMPTY */                                   { $$ = NULL; }
        ;

opt_seg_name:
            ColId                               { $$ = $1; }
            | /* EMPTY */   %prec UNBOUNDED     { $$ = NULL; }
        ;

opt_lob_store_params:
            '(' lob_store_params ')'                    { $$ = $2; }
            | /* EMPTY */                               { $$ = NULL; }
        ;

lob_store_params:
            lob_store_param
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create lob store param list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert lob store param failed.");
                    }
                    $$ = list;
                }
            | lob_store_params ',' lob_store_param
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert lob store param failed.");
                    }
                    $$ = list;
                }
            | lob_store_params lob_store_param
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert lob store param failed.");
                    }
                    $$ = list;
                }
        ;

lob_store_param:
            TABLESPACE tablespace_name
                {
                    lob_store_param_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(lob_store_param_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = LOB_STORE_PARAM_TABLESPACE;
                    attr->str_value = $2;
                    $$ = attr;
                }
            | ENABLE_P STORAGE IN_P ROW
                {
                    lob_store_param_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(lob_store_param_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = LOB_STORE_PARAM_STORAGE_IN_ROW;
                    attr->bool_value = OG_TRUE;
                    $$ = attr;
                }
            | DISABLE_P STORAGE IN_P ROW
                {
                    lob_store_param_t *attr = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(lob_store_param_t), (void **)&attr) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    attr->type = LOB_STORE_PARAM_STORAGE_IN_ROW;
                    attr->bool_value = OG_FALSE;
                    $$ = attr;
                }
        ;

delete_or_perserve:
            DELETE_P                            { $$ = TABLE_TYPE_TRANS_TEMP; }
            | PRESERVE                          { $$ = TABLE_TYPE_SESSION_TEMP; }
        ;

charset:
            CHARACTER SET
            | CHARSET
        ;

opt_default:
            DEFAULT
            | /* EMPTY */
        ;

opt_as_select:
            AS subquery_select                       { $$ = $2; }
            | /* EMPTY */                            { $$ = NULL; }
        ;

opt_unique:
            UNIQUE                                  { $$ = true; }
            | /* EMPTY */                           { $$ = false; }
        ;

opt_if_not_exists:
            IF_P NOT EXISTS                         { $$ = true; }
            | /* EMPTY */      %prec UMINUS         { $$ = false; }
        ;

index_column_list:
            index_column
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create column list failed");
                    }
                    BISON_ABORT_IFERR(cm_galist_insert(list, $1));
                    $$ = list;
                }
            | index_column_list ',' index_column
                {
                    galist_t *list = $1;
                    BISON_ABORT_IFERR(cm_galist_insert(list, $3));
                    $$ = list;
                }
        ;

index_column:
            ColId opt_asc_desc
                {
                    /* Create index column entry */
                    knl_index_col_def_t *col_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_index_col_def_t), (void **)&col_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc memory failed");
                    }
                    col_def->is_func = OG_FALSE;
                    col_def->func_expr = NULL;
                    col_def->func_text.len = 0;
                    col_def->name.str = $1;
                    col_def->name.len = strlen($1);
                    col_def->mode = $2;
                    $$ = col_def;
                }
            | func_expr_windowless opt_asc_desc
                {
                    /* Create index column entry */
                    knl_index_col_def_t *col_def = NULL;
                    text_t expr_text;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    BISON_ABORT_IFERR(bison_init_rank_sort_items(stmt, $1->root));
                    if (sql_alloc_mem(stmt->context, sizeof(knl_index_col_def_t), (void **)&col_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc memory failed");
                    }
                    col_def->is_func = OG_TRUE;
                    col_def->func_expr = $1;
                    col_def->name.len = 0;

                    expr_text.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @1.offset;
                    expr_text.len = @2.offset == @1.offset ? yylloc.offset - @1.offset : @2.offset - @1.offset;
                    cm_trim_text(&expr_text);
                    if (sql_copy_text(stmt->context, &expr_text, &col_def->func_text) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy text failed");
                    }
                    col_def->mode = $2;
                    $$ = col_def;
                }
        ;

func_expr_windowless:
            func_application                        { $$ = $1; }
            | func_expr_common_subexpr              { $$ = $1; }
            | case_expr                             { $$ = $1; }
        ;

createidx_opt:
            TABLESPACE tablespace_name
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEIDX_OPT_TABLESPACE;
                    opt->name = $2;
                    $$ = opt;
                }
            | INITRANS ICONST
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if ($2 <= 0 || $2 > OG_MAX_TRANS) {
                        parser_yyerror("initrans must between 1 and 255 ");
                    }
                    opt->type = CREATEIDX_OPT_INITRANS;
                    opt->size = $2;
                    $$ = opt;
                }
            | LOCAL opt_partition_index_def
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEIDX_OPT_LOCAL;
                    opt->list = $2;
                    $$ = opt;
                }
            | PCTFREE ICONST
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if ($2 > OG_PCT_FREE_MAX) {
                        parser_yyerror("pctfree must between 0 and 80 ");
                    }
                    opt->type = CREATEIDX_OPT_PCTFREE;
                    opt->size = $2;
                    $$ = opt;
                }
            | CRMODE row_or_page
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEIDX_OPT_CRMODE;
                    opt->cr_mode = (uint8)$2;
                    $$ = opt;
                }
            | ONLINE
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEIDX_OPT_ONLINE;
                    $$ = opt;
                }
            | PARALLEL ICONST
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if ($2 <= 0 || $2 > OG_MAX_INDEX_PARALLELISM) {
                        parser_yyerror("parallelism must between 1 and 48 ");
                    }
                    opt->type = CREATEIDX_OPT_PARALLEL;
                    opt->size = $2;
                    opt->keyword.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @1.offset;
                    opt->keyword.len = sizeof("PARALLEL") - 1;
                    opt->keyword.loc = @1.loc;
                    $$ = opt;
                }
            | REVERSE
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEIDX_OPT_REVERSE;
                    opt->keyword.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @1.offset;
                    opt->keyword.len = sizeof("REVERSE") - 1;
                    opt->keyword.loc = @1.loc;
                    $$ = opt;
                }
            | NOLOGGING
                {
                    createidx_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createidx_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATEIDX_OPT_NOLOGGING;
                    $$ = opt;
                }
        ;

row_or_page:
            ROW                                 { $$ = CR_ROW; }
            | PAGE                              { $$ = CR_PAGE; }
        ;

opt_partition_index_def:
            '(' partition_index_list  ')'       { $$ = $2; }
            | /* EMPTY */                       {$$ = NULL;}
        ;

partition_index_list:
            partition_index_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create part_parse_info list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert part_parse_info list failed.");
                    }
                    $$ = list;
                }
            | partition_index_list ',' partition_index_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert part_parse_info list failed.");
                    }
                    $$ = list;
                }
        ;

partition_index_item:
            PARTITION ColId opt_part_options opt_subpartition_index_def
                {
                    index_partition_parse_info *part_parse_info = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(index_partition_parse_info), (void **)&part_parse_info) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    part_parse_info->name = $2;
                    part_parse_info->opts = $3;
                    part_parse_info->subparts = $4;
                    $$ = part_parse_info;
                }
        ;

opt_part_options:
            part_options                                    { $$ = $1; }
            | /* EMPTY */                                   { $$ = NULL; }
        ;

part_options:
            part_option
                {
                    galist_t* list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create part option list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert part option list failed.");
                    }
                    $$ = list;
                }
            | part_options part_option
                {
                    galist_t* list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert part option list failed.");
                    }
                    $$ = list;
                }
        ;

part_option:
            TABLESPACE tablespace_name
                {
                    index_partition_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(index_partition_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = INDEX_PARTITION_OPT_TABLESPACE;
                    opt->loc = @1.loc;
                    opt->name = $2;
                    $$ = opt;
                }
            | INITRANS ICONST
                {
                    index_partition_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(index_partition_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if ($2 <= 0 || $2 > OG_MAX_TRANS) {
                        parser_yyerror("initrans must between 1 and 255 ");
                    }
                    opt->type = INDEX_PARTITION_OPT_INITRANS;
                    opt->loc = @1.loc;
                    opt->size = $2;
                    $$ = opt;
                }
            | PCTFREE ICONST
                {
                    index_partition_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(index_partition_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if ($2 > OG_PCT_FREE_MAX) {
                        parser_yyerror("pctfree must between 0 and 80 ");
                    }
                    opt->type = INDEX_PARTITION_OPT_PCTFREE;
                    opt->loc = @1.loc;
                    opt->size = $2;
                    $$ = opt;
                }
            | STORAGE '(' storage_opts ')'
                {
                    index_partition_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(index_partition_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = INDEX_PARTITION_OPT_STORAGE;
                    opt->loc = @1.loc;
                    opt->storage_def = $3;
                    $$ = opt;
                }
            | COMPRESS opt_compress_for
                {
                    index_partition_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(index_partition_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = INDEX_PARTITION_OPT_COMPRESS;
                    opt->loc = @1.loc;
                    opt->compress_type = $2;
                    $$ = opt;
                }
            | FORMAT csf_or_asf
                {
                    index_partition_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(index_partition_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = INDEX_PARTITION_OPT_FORMAT;
                    opt->loc = @1.loc;
                    opt->csf = $2;
                    $$ = opt;
                }
        ;

storage_opts:
            storage_opt
                {
                    knl_storage_def_t *storage_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(knl_storage_def_t), (void **)&storage_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    switch ($1->type) {
                        case STORAGE_OPT_INITIAL:
                            storage_def->initial = $1->size;
                            break;
                        case STORAGE_OPT_NEXT:
                            storage_def->next = $1->size;
                            break;
                        case STORAGE_OPT_MAXSIZE:
                            storage_def->maxsize = $1->size;
                            break;
                        default:
                            break;
                    }
                    $$ = storage_def;
                }
            | storage_opts storage_opt
                {
                    knl_storage_def_t *storage_def = $1;
                    switch ($2->type) {
                        case STORAGE_OPT_INITIAL:
                            if (storage_def->initial > 0) {
                                parser_yyerror("duplicate storage option specification");
                            }
                            storage_def->initial = $2->size;
                            break;
                        case STORAGE_OPT_NEXT:
                            if (storage_def->next > 0) {
                                parser_yyerror("duplicate storage option specification");
                            }
                            storage_def->next = $2->size;
                            break;
                        case STORAGE_OPT_MAXSIZE:
                            if (storage_def->maxsize > 0) {
                                parser_yyerror("duplicate storage option specification");
                            }
                            storage_def->maxsize = $2->size;
                            break;
                        default:
                            break;
                    }
                    $$ = storage_def;
                }
        ;

storage_opt:
            INITIAL_P num_size
                {
                    storage_opt_t *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(storage_opt_t), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = STORAGE_OPT_INITIAL;
                    opt->size = $2;
                    if (opt->size < OG_MIN_STORAGE_INITIAL || opt->size > OG_MAX_STORAGE_INITIAL) {
                        parser_yyerror("invalid initial size.");
                    }
                    $$ = opt;
                }
            | NEXT num_size
                {
                    storage_opt_t *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(storage_opt_t), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = STORAGE_OPT_NEXT;
                    opt->size = $2;
                    $$ = opt;
                }
            | MAXSIZE UNLIMITED
                {
                    storage_opt_t *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(storage_opt_t), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = STORAGE_OPT_MAXSIZE;
                    opt->size = OG_INVALID_INT64;
                    $$ = opt;
                }
            | MAXSIZE num_size
                {
                    storage_opt_t *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(storage_opt_t), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = STORAGE_OPT_MAXSIZE;
                    opt->size = $2;
                    if (opt->size < OG_MIN_STORAGE_MAXSIZE || opt->size > OG_MAX_STORAGE_MAXSIZE) {
                        parser_yyerror("invalid maxsize size.");
                    }
                    $$ = opt;
                }
        ;

opt_compress_for:
            FOR ALL OPERATIONS                      { $$ = COMPRESS_TYPE_ALL; }
            | FOR DIRECT_LOAD OPERATIONS            { $$ = COMPRESS_TYPE_DIRECT_LOAD; }
            | /* EMPTY */                           { $$ = COMPRESS_TYPE_GENERAL; }
        ;

csf_or_asf:
            CSF                                     { $$ = true; }
            | ASF                                   { $$ = false; }
        ;

opt_subpartition_index_def:
            '(' subpartition_index_list ')'                         { $$ = $2; }
            | /* EMPTY */                                           { $$ = NULL; }
        ;

subpartition_index_list:
            subpartition_index_item
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create subpartition list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert subpartition list failed.");
                    }
                    $$ = list;
                }
            | subpartition_index_list ',' subpartition_index_item
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert subpartition list failed.");
                    }
                    $$ = list;
                }
        ;

subpartition_index_item:
            SUBPARTITION ColId opt_subpart_tablespace_option
                {
                    knl_part_def_t *subpart_def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_part_def_t), (void **)&subpart_def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    subpart_def->name.str = $2;
                    subpart_def->name.len = strlen($2);
                    subpart_def->pctfree = OG_INVALID_ID32;
                    if ($3) {
                        subpart_def->space.str = $3;
                        subpart_def->space.len = strlen($3);
                    }
                    $$ = subpart_def;
                }
        ;

opt_subpart_tablespace_option:
            TABLESPACE tablespace_name                  { $$ = $2; }
            | /* EMPTY */                               { $$ = NULL; }
        ;

opt_createidx_opts:
            createidx_opts                   { $$ = $1; }
            | /* EMPTY */                    { $$ = NULL; }
        ;

createidx_opts:
            createidx_opt
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create opt list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert opt failed.");
                    }
                    $$ = list;
                }
            | createidx_opts createidx_opt
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert opt failed.");
                    }
                    $$ = list;
                }
        ;

createts_opt:
            ALL IN_P MEMORY
                {
                    createts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATETS_ALL_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
            | NOLOGGING
                {
                    createts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATETS_NOLOGGING_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
            | ENCRYPTION
                {
                    parser_yyerror("unsupport encrypt space");
                }
            | AUTOOFFLINE on_or_off
                {
                    createts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATETS_AUTOOFFLINE_OPT;
                    opt->loc = @1.loc;
                    opt->val = $2;
                    $$ = opt;
                }
            | EXTENT AUTOALLOCATE
                {
                    createts_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(createts_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = CREATETS_EXTENT_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
        ;

createts_opts:
            createts_opt
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create opt list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert opt failed.");
                    }
                    $$ = list;
                }
            | createts_opts createts_opt
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert opt failed.");
                    }
                    $$ = list;
                }
        ;

opt_createts_opts:
            createts_opts                   { $$ = $1; }
            | /* EMPTY */                   { $$ = NULL; }
        ;

/* The native parser folds role and tenant identities, including quoted names. */
role_or_tenant_name:
            ColId
                {
                    $$ = $1;
                    cm_str_upper($$);
                }
        ;

opt_role_not_identified:
            /* EMPTY */                     {}
            | NOT IDENTIFIED                {}
        ;

user_password:
            SCONST                          { $$ = $1; }
            | IDENT                         { $$ = og_yyget_extra(yyscanner)->core_yy_extra.origin_str ?
                                                   og_yyget_extra(yyscanner)->core_yy_extra.origin_str : $1; }
        ;

opt_encrypted:
            ENCRYPTED                       { $$ = true; }
            | /* EMPTY */                   { $$ = false; }
        ;

user_name:
            UserId                          { $$ = $1; }
        ;

opt_user_options:
            /* empty */                     { $$ = NULL; }
            | user_option_list              { $$ = $1; }
        ;

user_option_list:
            user_option
                {
                    galist_t *list = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_temp_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create user option list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert user option failed.");
                    }
                    $$ = list;
                }
            | user_option_list user_option
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert user option failed.");
                    }
                    $$ = list;
                }
        ;

alter_user_options:
            alter_user_option
                {
                    galist_t *list = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_temp_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create alter user option list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert alter user option failed.");
                    }
                    $$ = list;
                }
            | alter_user_options alter_user_option
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert alter user option failed.");
                    }
                    $$ = list;
                }
        ;

tablespace_name_list:
            tablespace_name
                {
                    galist_t *list = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (sql_create_temp_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create tablespace name list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed");
                    }
                    $$ = list;
                }
            | tablespace_name_list ',' tablespace_name
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed");
                    }

                    $$ = list;
                }
        ;

opt_default_tablespace:
            /* EMPTY */                                     { $$ = NULL; }
            | DEFAULT TABLESPACE tablespace_name            { $$ = $3; }
        ;

opt_alter_user_replace:
            REPLACE user_password                           { $$ = $2; }
            | /* EMPTY */                                   { $$ = NULL; }
        ;

user_option:
            DEFAULT TABLESPACE tablespace_name
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc user option failed");
                    }
                    option->type = USER_OPTION_DEFAULT_TABLESPACE;
                    option->value = $3;
                    $$ = option;
                }
            | TEMPORARY TABLESPACE tablespace_name
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc user option failed");
                    }
                    option->type = USER_OPTION_TEMPORARY_TABLESPACE;
                    option->value = $3;
                    $$ = option;
                }
            | PASSWORD EXPIRE
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc user option failed");
                    }
                    option->type = USER_OPTION_PASSWORD_EXPIRE;
                    $$ = option;
                }
            | ACCOUNT LOCK_P
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc user option failed");
                    }
                    option->type = USER_OPTION_ACCOUNT_LOCK;
                    $$ = option;
                }
            | ACCOUNT UNLOCK
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc user option failed");
                    }
                    option->type = USER_OPTION_ACCOUNT_UNLOCK;
                    $$ = option;
                }
            | PROFILE profile_name
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc user option failed");
                    }
                    if (strcmp($2, "DEFAULT") == 0) {
                        option->type = USER_OPTION_PROFILE_DEFAULT;
                    } else {
                        option->type = USER_OPTION_PROFILE;
                        option->value = $2;
                    }
                    $$ = option;
                }
            | PERMANENT
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc user option failed");
                    }
                    option->type = USER_OPTION_PERMANENT;
                    $$ = option;
                }
        ;

alter_user_option:
            IDENTIFIED BY user_password opt_alter_user_replace
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc alter user option failed");
                    }
                    option->type = USER_OPTION_IDENTIFIED;
                    option->value = $3;
                    option->old_value = $4;
                    option->loc = @3.loc;
                    $$ = option;
                }
            | DEFAULT TABLESPACE tablespace_name
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc alter user option failed");
                    }
                    option->type = USER_OPTION_DEFAULT_TABLESPACE;
                    option->value = $3;
                    $$ = option;
                }
            | TEMPORARY TABLESPACE tablespace_name
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc alter user option failed");
                    }
                    option->type = USER_OPTION_TEMPORARY_TABLESPACE;
                    option->value = $3;
                    $$ = option;
                }
            | PASSWORD EXPIRE
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc alter user option failed");
                    }
                    option->type = USER_OPTION_PASSWORD_EXPIRE;
                    $$ = option;
                }
            | ACCOUNT LOCK_P
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc alter user option failed");
                    }
                    option->type = USER_OPTION_ACCOUNT_LOCK;
                    $$ = option;
                }
            | ACCOUNT UNLOCK
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc alter user option failed");
                    }
                    option->type = USER_OPTION_ACCOUNT_UNLOCK;
                    $$ = option;
                }
            | PROFILE profile_name
                {
                    user_option_t *option = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(user_option_t), (void **)&option) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc alter user option failed");
                    }
                    if (strcmp($2, "DEFAULT") == 0) {
                        option->type = USER_OPTION_PROFILE_DEFAULT;
                    } else {
                        option->type = USER_OPTION_PROFILE;
                        option->value = $2;
                    }
                    $$ = option;
                }
        ;

profile_name:
            ColId
                {
                    $$ = bison_sql_upper_name(yyscanner, $1, @1.offset);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("copy profile name failed");
                    }
                }
            | DEFAULT                       { $$ = "DEFAULT"; }
        ;

tablespace_name:
            ColId                           { $$ = $1; }
        ;

arg_class:  IN_P                                { $$ = PLV_DIR_IN; }
            | OUT_P                             { $$ = PLV_DIR_OUT; }
            | IN_P OUT_P                      { $$ = PLV_DIR_INOUT; }
        ;

func_arg_with_default:
            func_arg
                {
                    $$ = $1;
                }
            | func_arg DEFAULT a_expr
                {
                    func_parameter *param = (func_parameter*)$1;
                    param->def_expr = $3;
                    $$ = param;
                }
            | func_arg COLON_EQUALS a_expr
                {
                    func_parameter *param = (func_parameter*)$1;
                    param->def_expr = $3;
                    $$ = param;
                }
        ;

attrs:      '.' ColId
                {
                    galist_t *list = NULL;
                    type_name_part_t *part = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (sql_create_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_new(list, sizeof(type_name_part_t), (pointer_t *)&part) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init element failed.");
                    }
                    if (pl_bison_make_object_name_part(yyscanner, $2, @2.offset, &part->value,
                        &part->sensitive, NULL) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare qualified type name failed.");
                    }
                    $$ = list;
                }
            | attrs '.' ColId
                {
                    galist_t *list = $1;
                    type_name_part_t *part = NULL;
                    if (cm_galist_new(list, sizeof(type_name_part_t), (pointer_t *)&part) != OG_SUCCESS) {
                        parser_abort_or_yyerror("init element failed.");
                    }
                    if (pl_bison_make_object_name_part(yyscanner, $3, @3.offset, &part->value,
                        &part->sensitive, NULL) != OG_SUCCESS) {
                        parser_abort_or_yyerror("prepare qualified type name failed.");
                    }
                    $$ = list;
                }
        ;

func_type:
            Typename                                { $$ = $1; }
            | type_function_name attrs
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make qualified type failed");
                    }
                    type->is_name_typemode = OG_TRUE;
                    if (pl_bison_preserve_type_name(yyscanner, type, @1.offset) != OG_SUCCESS) {
                        parser_abort_or_yyerror("preserve qualified type name failed");
                    }
                    $$ = type;
                }
            | type_function_name attrs '%' ROWTYPE_P
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    type->is_name_typemode = OG_TRUE;
                    type->pl_type = OG_FALSE;
                    type->pl_rowtype = OG_TRUE;
                    if (pl_bison_preserve_type_name(yyscanner, type, @1.offset) != OG_SUCCESS) {
                        parser_abort_or_yyerror("preserve qualified ROWTYPE name failed");
                    }
                    $$ = type;
                }
            | type_function_name '%' ROWTYPE_P
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    type->is_name_typemode = OG_FALSE;
                    type->pl_type = OG_FALSE;
                    type->pl_rowtype = OG_TRUE;
                    if (pl_bison_preserve_type_name(yyscanner, type, @1.offset) != OG_SUCCESS) {
                        parser_abort_or_yyerror("preserve ROWTYPE name failed");
                    }
                    $$ = type;
                }
            | type_function_name attrs '%' TYPE_P
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, $2, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    type->is_name_typemode = OG_TRUE;
                    type->pl_type = OG_TRUE;
                    type->pl_rowtype = OG_FALSE;
                    if (pl_bison_preserve_type_name(yyscanner, type, @1.offset) != OG_SUCCESS) {
                        parser_abort_or_yyerror("preserve qualified TYPE name failed");
                    }
                    $$ = type;
                }
            | type_function_name '%' TYPE_P
                {
                    type_word_t *type = NULL;
                    if (make_type_word(yyscanner, &type, $1, NULL, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("make type failed");
                    }
                    type->is_name_typemode = OG_FALSE;
                    type->pl_type = OG_TRUE;
                    type->pl_rowtype = OG_FALSE;
                    if (pl_bison_preserve_type_name(yyscanner, type, @1.offset) != OG_SUCCESS) {
                        parser_abort_or_yyerror("preserve TYPE name failed");
                    }
                    $$ = type;
                }
        ;

pl_parameter_name:
            ColId
                {
                    $$ = bison_sql_upper_name(yyscanner, $1, @1.offset);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("copy parameter name failed");
                    }
                }
        ;

func_arg:
            pl_parameter_name func_type
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    func_parameter *param = NULL;
                    if (stmt->pl_context == NULL) {
                        OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "syntax error");
                        YYABORT;
                    }
                    if (pl_alloc_mem(stmt->pl_context, sizeof(func_parameter), (void**)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    param->name = $1;
                    param->drct = PLV_DIR_IN;
                    param->type = $2;
                    $$ = param;
                }
            | pl_parameter_name arg_class func_type
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    func_parameter *param = NULL;
                    if (stmt->pl_context == NULL) {
                        OG_SRC_THROW_ERROR(@1.loc, ERR_SQL_SYNTAX_ERROR, "syntax error");
                        YYABORT;
                    }
                    if (pl_alloc_mem(stmt->pl_context, sizeof(func_parameter), (void**)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    param->name = $1;
                    param->drct = $2;
                    param->type = $3;
                    $$ = param;
                }
        ;

func_args_with_defaults_list:
            func_arg_with_default
                {
                    galist_t *list = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (sql_create_temp_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed");
                    }
                    $$ = list;
                }
            | func_args_with_defaults_list ',' func_arg_with_default
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert list failed");
                    }
                    $$ = list;
                }
        ;

func_args_with_defaults:
            '(' func_args_with_defaults_list ')'        { $$ = $2; }
            | '(' ')'
                {
                    /* Keep the opening parenthesis as the stored source start even for an empty argument list. */
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_create_temp_list(stmt, &$$) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed.");
                    }
                }
        ;

proc_args:
            func_args_with_defaults                     { $$ = $1; }
            | /* EMPTY */                               { $$ = NULL; }
        ;

opt_authid:
            AUTHID CURRENT_USER                         { $$ = OG_TRUE; }
            | /* EMPTY */                               { $$ = OG_FALSE; }
        ;

opt_package_body:
            BODY_P                                      { $$ = true; }
            | /* EMPTY */       %prec UMINUS            { $$ = false; }
        ;

opt_type_body:
            BODY_P                                      { $$ = true; }
            | /* EMPTY */       %prec UMINUS            { $$ = false; }
        ;

opt_type_force:
            FORCE                                       { $$ = true; }
            | /* EMPTY */                               { $$ = false; }
        ;

PlAnonymousStmt:
            DECLARE subprogram_body
                {
                    text_t *body = pl_prepend_body_start(yyscanner, $2, @1.offset, @1.loc);
                    if (pl_compile_anonymous_body(yyscanner, body) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile anonymous PL block failed");
                    }
                    $$ = NULL;
                }
            | BEGIN_P subprogram_body
                {
                    text_t *body = pl_prepend_body_start(yyscanner, $2, @1.offset, @1.loc);
                    if (pl_compile_anonymous_body(yyscanner, body) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile anonymous PL block failed");
                    }
                    $$ = NULL;
                }
            | BEGIN_NON_ANOYBLOCK subprogram_body
                {
                    text_t *body = pl_prepend_body_start(yyscanner, $2, @1.offset, @1.loc);
                    if (pl_compile_anonymous_body(yyscanner, body) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile anonymous PL block failed");
                    }
                    $$ = NULL;
                }
            | CALL subprogram_body
                {
                    text_t *body = pl_wrap_statement_body(yyscanner, $2);
                    if (body == NULL) {
                        parser_abort_or_yyerror("wrap CALL statement failed");
                    }
                    if (pl_compile_anonymous_body(yyscanner, body) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile CALL statement failed");
                    }
                    $$ = NULL;
                }
            | EXEC subprogram_body
                {
                    text_t *body = pl_wrap_statement_body(yyscanner, $2);
                    if (body == NULL) {
                        parser_abort_or_yyerror("wrap EXEC statement failed");
                    }
                    if (pl_compile_anonymous_body(yyscanner, body) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile EXEC statement failed");
                    }
                    $$ = NULL;
                }
            | EXECUTE IMMEDIATE subprogram_body
                {
                    text_t *body_src = pl_prepend_body_start(yyscanner, $3, @1.offset, @1.loc);
                    text_t *body = pl_wrap_statement_body(yyscanner, body_src);
                    if (body == NULL) {
                        parser_abort_or_yyerror("wrap EXECUTE IMMEDIATE statement failed");
                    }
                    if (pl_compile_anonymous_body(yyscanner, body) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile EXECUTE IMMEDIATE statement failed");
                    }
                    $$ = NULL;
                }
            | EXECUTE subprogram_body
                {
                    text_t *body = pl_wrap_statement_body(yyscanner, $2);
                    if (body == NULL) {
                        parser_abort_or_yyerror("wrap EXECUTE statement failed");
                    }
                    if (pl_compile_anonymous_body(yyscanner, body) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile EXECUTE statement failed");
                    }
                    $$ = NULL;
                }
        ;

pl_as_is_body:
            as_is subprogram_body                       { $$ = pl_prepend_body_start(yyscanner, $2, @1.offset, @1.loc); }
        ;

pl_program_body:
            pl_program_source
                {
                    $$ = pl_bison_make_program_body(yyscanner, $1, NULL);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("prepare PL body failed");
                    }
                }
            | LANGUAGE ColId pl_program_source
                {
                    text_t *body = pl_prepend_body_start(yyscanner, $3, @1.offset, @1.loc);
                    pl_bison_language_def_t *language = NULL;
                    if (cm_str_equal_ins($2, "C")) {
                        language = pl_bison_make_invalid_language_def(yyscanner, @3.loc);
                        if (language == NULL) {
                            parser_abort_or_yyerror("prepare invalid LANGUAGE C definition failed");
                        }
                    }
                    $$ = pl_bison_make_program_body(yyscanner, body, language);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("prepare PL body failed");
                    }
                }
            | LANGUAGE ColId pl_language_c_tail
                {
                    core_yy_extra_type *extra = &og_yyget_extra(yyscanner)->core_yy_extra;
                    pl_bison_language_def_t *language = NULL;
                    $3->body.value.str = extra->scanbuf + @1.offset;
                    $3->body.value.len = (uint32)(extra->scanbuflen - @1.offset);
                    $3->body.loc = @1.loc;
                    $3->body.implicit = OG_FALSE;
                    $3->loc = @1.loc;
                    if (cm_str_equal_ins($2, "C")) {
                        language = $3;
                    }
                    $$ = pl_bison_make_program_body(yyscanner, (text_t *)&$3->body, language);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("prepare LANGUAGE body failed");
                    }
                }
        ;

/* The source reader below consumes the remaining body outside the LR machine.
 * Expose its first token so LAC can choose a PL body versus LANGUAGE C. */
pl_program_source:
            subprogram_body                              { $$ = $1; }
            | pl_program_source_start subprogram_body
                {
                    sql_text_t *body = (sql_text_t *)$2;
                    char *start = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + @1.offset;
                    body->value.len += (uint32)(body->value.str - start);
                    body->value.str = start;
                    body->loc = @1.loc;
                    $$ = (text_t *)body;
                }
        ;

pl_program_source_start:
            IDENT
            | unreserved_keyword
            | col_name_keyword
            | reserved_keyword
            | OPER_LSHIFT
            | Op
            | ICONST
            | I64CONST
            | FCONST
            | FCONST_F
            | FCONST_D
            | SCONST
            | XCONST
            | PARAM
            | '('
            | '+'
            | '-'
        ;

pl_program_body_complete:
            pl_program_body pl_program_body_end
                {
                    if ($2.line != 0) {
                        if ($1->language == NULL) {
                            parser_yyerror("syntax error");
                        }
                        $1->language->syntax_valid = OG_FALSE;
                        $1->language->syntax_error_loc = $2;
                    }
                    $$ = $1;
                }
        ;

pl_program_body_end:
            /* EMPTY */
                {
                    int tok;
                    if (yychar == YYEMPTY) {
                        tok = YYLEX;
                    } else {
                        tok = yychar;
                        yyclearin;
                    }
                    if (tok == YYEOF) {
                        $$.line = 0;
                        $$.column = 0;
                    } else {
                        $$ = yylloc.loc;
                    }
                    while (tok != YYEOF) {
                        if (tok == LEX_ERROR_TOKEN) {
                            YYABORT;
                        }
                        tok = YYLEX;
                    }
                    if ($$.line != 0) {
                        cm_reset_error();
                    }
                }
        ;

pl_language_c_tail:
            NAME_P ColId LIBRARY any_name pl_language_terminator
                {
                    $$ = pl_bison_make_language_def(yyscanner, $2, $4);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("prepare LANGUAGE C definition failed");
                    }
                }
            | LIBRARY any_name NAME_P ColId pl_language_terminator
                {
                    $$ = pl_bison_make_language_def(yyscanner, $4, $2);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("prepare LANGUAGE C definition failed");
                    }
                }
            | NAME_P pl_language_c_invalid_tail          { $$ = $2; }
            | NAME_P ColId pl_language_c_invalid_tail    { $$ = $3; }
            | LIBRARY pl_language_c_invalid_tail         { $$ = $2; }
            | LIBRARY any_name pl_language_c_invalid_tail { $$ = $3; }
        ;

pl_language_c_invalid_tail:
            error
                {
                    source_location_t error_loc = yylloc.loc;
                    int tok = yychar;
                    if (tok == YYEMPTY) {
                        tok = YYLEX;
                    } else {
                        yyclearin;
                    }
                    while (tok != YYEOF) {
                        if (tok == LEX_ERROR_TOKEN) {
                            YYABORT;
                        }
                        tok = YYLEX;
                    }
                    cm_reset_error();
                    $$ = pl_bison_make_invalid_language_def(yyscanner, error_loc);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("prepare invalid LANGUAGE C definition failed");
                    }
                    yyerrok;
                }
        ;

pl_language_terminator:
            /* EMPTY */                                 %prec PL_RAW_BODY
            | ';'                                       %prec PL_RAW_BODY
            | pl_language_slash
            | ';' pl_language_slash
        ;

pl_language_slash:
            '/'
                {
                    core_yy_extra_type *extra = &og_yyget_extra(yyscanner)->core_yy_extra;
                    if (!pl_bison_is_body_terminator_slash(extra->scanbuf, extra->scanbuflen, @1.offset)) {
                        parser_yyerror("invalid LANGUAGE C terminator");
                    }
                }
        ;

pl_type_body:
            as_is subprogram_body
                {
                    text_t *body = pl_prepend_body_start_keep_semicolon(yyscanner, $2, @1.offset, @1.loc);
                    if (body == NULL) {
                        parser_abort_or_yyerror("prepare type body failed");
                    }
                    $$ = body;
                }
            | UNDER subprogram_body
                {
                    text_t *body = pl_prepend_body_start_keep_semicolon(yyscanner, $2, @1.offset, @1.loc);
                    if (body == NULL) {
                        parser_abort_or_yyerror("prepare type body failed");
                    }
                    $$ = body;
                }
        ;

pl_trigger_header:
            trigger_timing trigger_event_list ON
                {
                    pl_bison_begin_object_name(yyscanner, PL_NAME_SUFFIX_TRIGGER_FOR);
                }
            pl_trigger_table_name opt_trigger_for_each_row
                {
                    pl_bison_trigger_def_t *trigger_def = pl_bison_make_trigger_def(yyscanner, (trigger_type_t)$1,
                        (pl_bison_trigger_events_t *)$2, $5, $6, NULL, @1.loc, @5.loc, yylloc.loc);
                    if (trigger_def == NULL) {
                        parser_abort_or_yyerror("parse trigger definition failed");
                    }
                    $$ = trigger_def;
                }
        ;

pl_trigger_body:
            pl_trigger_header pl_trigger_block
                {
                    pl_bison_trigger_def_t *trigger_def = (pl_bison_trigger_def_t *)$1;
                    trigger_def->body = $2;
                    trigger_def->action_loc = @2.loc;
                    $$ = trigger_def;
                }
        ;

trigger_timing:
            BEFORE                                      { $$ = TRIG_BEFORE_STATEMENT; }
            | AFTER                                     { $$ = TRIG_AFTER_STATEMENT; }
            | INSTEAD OF_P                              { $$ = TRIG_INSTEAD_OF; }
        ;

trigger_event_list:
            trigger_event                               { $$ = $1; }
            | trigger_event_list OR trigger_event
                {
                    pl_bison_trigger_events_t *events = pl_bison_merge_trigger_events(yyscanner,
                        (pl_bison_trigger_events_t *)$1, (pl_bison_trigger_events_t *)$3);
                    if (events == NULL) {
                        parser_abort_or_yyerror("merge trigger events failed");
                    }
                    $$ = events;
                }
        ;

trigger_event:
            INSERT
                {
                    $$ = pl_bison_make_trigger_events(yyscanner, TRIG_EVENT_INSERT, NULL);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("parse insert trigger event failed");
                    }
                }
            | DELETE_P
                {
                    $$ = pl_bison_make_trigger_events(yyscanner, TRIG_EVENT_DELETE, NULL);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("parse delete trigger event failed");
                    }
                }
            | UPDATE opt_trigger_update_columns
                {
                    $$ = pl_bison_make_trigger_events(yyscanner, TRIG_EVENT_UPDATE, $2);
                    if ($$ == NULL) {
                        parser_abort_or_yyerror("parse update trigger event failed");
                    }
                }
        ;

opt_trigger_update_columns:
            OF_P trigger_column_list                    { $$ = $2; }
            | /* EMPTY */                               { $$ = NULL; }
        ;

trigger_column_list:
            ColId
                {
                    galist_t *columns = NULL;
                    if (pl_bison_append_trigger_column(yyscanner, &columns, $1, @1.offset, @1.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse trigger update column failed");
                    }
                    $$ = columns;
                }
            | trigger_column_list ',' ColId
                {
                    if (pl_bison_append_trigger_column(yyscanner, &$1, $3, @3.offset, @3.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse trigger update column failed");
                    }
                    $$ = $1;
                }
        ;

opt_trigger_for_each_row:
            FOR EACH ROW                                { $$ = OG_TRUE; }
            | BISON_PL_NAME_END                          { $$ = OG_FALSE; }
        ;

pl_trigger_block:
            DECLARE subprogram_body                     { $$ = pl_prepend_body_start(yyscanner, $2, @1.offset, @1.loc); }
            | BEGIN_P subprogram_body                   { $$ = pl_prepend_body_start(yyscanner, $2, @1.offset, @1.loc); }
            | BEGIN_NON_ANOYBLOCK subprogram_body       { $$ = pl_prepend_body_start(yyscanner, $2, @1.offset, @1.loc); }
            | as_is subprogram_body
                {
                    pl_trim_statement_terminator($2);
                    $$ = $2;
                }
        ;

compileFunctionSource:
            proc_args RETURN func_type as_is pl_program_body_complete
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (stmt->pl_context == NULL) {
                        parser_yyerror("syntax error");
                    }

                    if (pl_bison_compile_function_source(stmt, $1, $3, $5->body, $5->language) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile function failed");
                    }

                    $$ = NULL;
                }
        ;

compileProcedureSource:
            func_args_with_defaults opt_authid as_is pl_program_body_complete
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (stmt->pl_context == NULL) {
                        parser_yyerror("syntax error");
                    }

                    if (pl_bison_compile_procedure_source(stmt, $1, $4->body, $4->language) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile procedure failed");
                    }

                    $$ = NULL;
                }
            | AUTHID CURRENT_USER as_is pl_program_body_complete
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (stmt->pl_context == NULL) {
                        parser_yyerror("syntax error");
                    }

                    if (pl_bison_compile_procedure_source(stmt, NULL, $4->body, $4->language) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile procedure failed");
                    }

                    $$ = NULL;
                }
        ;

compileStoredBodySource:
            as_is subprogram_body
                {
                    if (pl_compile_stored_body_source(yyscanner, $2, @1.offset, @1.loc, OG_TRUE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile stored PL source failed");
                    }

                    $$ = NULL;
                }
            | UNDER subprogram_body
                {
                    if (pl_compile_stored_body_source(yyscanner, $2, @1.offset, @1.loc, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile stored PL source failed");
                    }

                    $$ = NULL;
                }
            | pl_trigger_body
                {
                    if (pl_compile_stored_trigger_body_source(yyscanner,
                        (pl_bison_trigger_def_t *)$1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("compile stored PL source failed");
                    }

                    $$ = NULL;
                }
        ;

CreateProcedureStmt:
            CREATE opt_or_replace PROCEDURE
            {
                pl_bison_begin_object_name(yyscanner, PL_NAME_SUFFIX_NONE);
            }
            opt_if_not_exists pl_object_name BISON_PL_NAME_END
            {
                if (pl_bison_prepare_create_source(yyscanner, $2, $5, $6, PL_PROCEDURE, OG_FALSE,
                    og_yyget_extra(yyscanner)->raw_parse.pl_object_name_end) != OG_SUCCESS) {
                    parser_abort_or_yyerror("prepare create procedure failed");
                }
            }
            proc_args opt_authid as_is pl_program_body_complete
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t storage_source;
                    int source_offset = ($9 != NULL) ? @9.offset : ($10 ? @10.offset : @11.offset);

                    if (pl_bison_finish_create_source(yyscanner, source_offset, &storage_source) != OG_SUCCESS) {
                        parser_abort_or_yyerror("record procedure source failed");
                    }

                    if (pl_bison_parse_create_procedure(stmt, $9, $12->body, &storage_source,
                        $12->language) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create procedure failed");
                    }

                    $$ = NULL;
                }
        ;

CreateFunctionStmt:
            CREATE opt_or_replace FUNCTION
            {
                pl_bison_begin_object_name(yyscanner, PL_NAME_SUFFIX_NONE);
            }
            opt_if_not_exists pl_object_name BISON_PL_NAME_END
            {
                if (pl_bison_prepare_create_source(yyscanner, $2, $5, $6, PL_FUNCTION, OG_FALSE,
                    og_yyget_extra(yyscanner)->raw_parse.pl_object_name_end) != OG_SUCCESS) {
                    parser_abort_or_yyerror("prepare create function failed");
                }
            }
            proc_args RETURN func_type
            as_is pl_program_body_complete
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t storage_source;
                    int source_offset = ($9 == NULL) ? @10.offset : @9.offset;

                    if (pl_bison_finish_create_source(yyscanner, source_offset, &storage_source) != OG_SUCCESS) {
                        parser_abort_or_yyerror("record function source failed");
                    }

                    if (pl_bison_parse_create_function(stmt, $9, $11, $13->body, &storage_source,
                        $13->language) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create function failed");
                    }

                    $$ = NULL;
                }
        ;

CreatePackageStmt:
            CREATE opt_or_replace PACKAGE
            {
                pl_bison_begin_object_name(yyscanner, PL_NAME_SUFFIX_NONE);
            }
            opt_package_body opt_if_not_exists pl_object_name BISON_PL_NAME_END
            {
                uint32 type = $5 ? PL_PACKAGE_BODY : PL_PACKAGE_SPEC;
                if (pl_bison_prepare_create_source(yyscanner, $2, $6, $7, type, OG_FALSE,
                    og_yyget_extra(yyscanner)->raw_parse.pl_object_name_end) != OG_SUCCESS) {
                    parser_abort_or_yyerror("prepare create package failed");
                }
            }
            pl_as_is_body
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t storage_source;

                    if (pl_bison_finish_create_source(yyscanner, @10.offset, &storage_source) != OG_SUCCESS) {
                        parser_abort_or_yyerror("record package source failed");
                    }

                    if (pl_bison_parse_create_package(stmt, $10, &storage_source) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create package failed");
                    }

                    $$ = NULL;
                }
        ;

CreateTypeStmt:
            CREATE opt_or_replace TYPE_P
            {
                pl_bison_begin_object_name(yyscanner, PL_NAME_SUFFIX_FORCE);
            }
            opt_type_body opt_if_not_exists pl_object_name opt_type_force BISON_PL_NAME_END
            {
                uint32 type = $5 ? PL_TYPE_BODY : PL_TYPE_SPEC;
                int source_offset = $8 ? @8.offset + (int)(sizeof("FORCE") - 1) :
                    og_yyget_extra(yyscanner)->raw_parse.pl_object_name_end;
                if (pl_bison_prepare_create_source(yyscanner, $2, $6, $7, type, $8,
                    source_offset) != OG_SUCCESS) {
                    parser_abort_or_yyerror("prepare create type failed");
                }
            }
            pl_type_body
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t storage_source;

                    if (pl_bison_finish_create_source(yyscanner, @11.offset, &storage_source) != OG_SUCCESS) {
                        parser_abort_or_yyerror("record type source failed");
                    }

                    if (pl_bison_parse_create_type(stmt, $11, &storage_source) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create type failed");
                    }

                    $$ = NULL;
                }
        ;

CreateTriggerStmt:
            CREATE opt_or_replace TRIGGER
            {
                pl_bison_begin_object_name(yyscanner, PL_NAME_SUFFIX_NONE);
            }
            opt_if_not_exists pl_object_name BISON_PL_NAME_END
            {
                if (pl_bison_prepare_create_source(yyscanner, $2, $5, $6, PL_TRIGGER, OG_FALSE,
                    og_yyget_extra(yyscanner)->raw_parse.pl_object_name_end) != OG_SUCCESS) {
                    parser_abort_or_yyerror("prepare create trigger failed");
                }
            }
            pl_trigger_header
            {
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                if (pl_bison_prepare_trigger_desc(stmt, (pl_bison_trigger_def_t *)$9) != OG_SUCCESS) {
                    parser_abort_or_yyerror("prepare trigger definition failed");
                }
            }
            pl_trigger_block
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    pl_bison_trigger_def_t *trigger_def = (pl_bison_trigger_def_t *)$9;
                    text_t storage_source;
                    trigger_def->body = $11;
                    trigger_def->action_loc = @11.loc;

                    if (pl_bison_finish_create_source(yyscanner, @9.offset, &storage_source) != OG_SUCCESS) {
                        parser_abort_or_yyerror("record trigger source failed");
                    }

                    if (pl_bison_parse_create_trigger(stmt, trigger_def, &storage_source) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create trigger failed");
                    }

                    $$ = NULL;
                }
        ;

AlterTriggerStmt:
            ALTER TRIGGER any_name alter_trigger_enable
                {
                    knl_alttrig_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    if (og_parse_alter_trigger(stmt, &def, $3, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse alter trigger failed");
                    }
                    $$ = def;
                }
        ;

alter_trigger_enable:
            ENABLE_P                                        { $$ = true; }
            | DISABLE_P                                     { $$ = false; }
        ;

AlterFunctionStmt:
            ALTER FUNCTION ddl_passthrough_tail
                {
                    OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "alter function");
                    YYABORT;
                    $$ = NULL;
                }
        ;

subprogram_body: %prec PL_RAW_BODY {
                sql_text_t *body_src = NULL;
                int tok;
                if (yychar == YYEMPTY) {
                    tok = YYLEX;
                } else {
                    tok = yychar;
                    yyclearin;
                }
                int proc_b = yylloc.offset;
                int proc_e = yylloc.offset;
                source_location_t proc_loc = yylloc.loc;
                sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                if (sql_stack_alloc(stmt, sizeof(sql_text_t), (void**)&body_src) != OG_SUCCESS) {
                    parser_abort_or_yyerror("alloc mem failed");
                }

                while (tok != YYEOF) {
                    if (tok == LEX_ERROR_TOKEN) {
                        YYABORT;
                    }
                    if (tok == '/' && pl_bison_is_body_terminator_slash(
                        og_yyget_extra(yyscanner)->core_yy_extra.scanbuf,
                        og_yyget_extra(yyscanner)->core_yy_extra.scanbuflen, yylloc.offset)) {
                        proc_e = yylloc.offset;
                    }
                    tok = YYLEX;
                }
                if (proc_e == proc_b) {
                    proc_e = yylloc.offset;
                }

                body_src->value.str = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + proc_b;
                body_src->value.len = proc_e - proc_b;
                body_src->loc = proc_loc;
                body_src->implicit = OG_FALSE;
                $$ = (text_t *)body_src;
            }
        ;

XID:
            SCONST
                {
                    text_t xid_src;
                    cm_str2text($1, &xid_src);
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_parse_gtid(stmt, &xid_src) != OG_SUCCESS) {
                        parser_abort_or_yyerror("invalid XID");
                    }
                    $$ = stmt->context->entry;
                }
        ;

LTID:
            SCONST
                {
                    knl_xid_t *xid = NULL;
                    text_t ltid_src;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    cm_str2text($1, &ltid_src);
                    if (sql_alloc_mem(stmt->context, sizeof(knl_xid_t), (void **)&xid) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (sql_parse_ltid(&ltid_src, xid) != OG_SUCCESS) {
         ///////////////////               cm_try_set_error_loc(word->text.loc);
                        parser_abort_or_yyerror("invalid LTID");
                    }
                    $$ = xid;
                }
        ;

opt_transaction:
            TRANSACTION                                 {}
            | /*EMPTY*/                                 {}
        ;

opt_backup_opts:
            backup_opts                                   { $$ = $1; }
            | /* EMPTY */                               { $$ = NULL; }
        ;

backup_opts:
            backup_opt
                {
                    galist_t *list = NULL;
                    if (sql_create_temp_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    if (cm_galist_insert(list, $1) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert backup opt failed");
                    }
                    $$ = list;
                }
            | backup_opts backup_opt
                {
                    galist_t *list = $1;
                    if (cm_galist_insert(list, $2) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert backup opt failed");
                    }
                    $$ = list;
                }
        ;

opt_compress_level:
            LEVEL ICONST                                { $$ = $2; }
            | /* EMPTY */                               { $$ = Z_BEST_SPEED; }

compress_algo:
            LZ4                                         { $$ = COMPRESS_LZ4; }
            | ZLIB                                      { $$ = COMPRESS_ZLIB; }
            | ZSTD                                      { $$ = COMPRESS_ZSTD; }
            | /* EMPTY */                               { $$ = COMPRESS_ZSTD; }

backup_opt:
            /*
             * Keep bison aligned with the native parser, which fetches FORMAT
             * using the string path parser.
             */
            FORMAT SCONST
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_FORMAT_OPT;
                    opt->loc = @2.loc;
                    opt->dest_format = $2;
                    $$ = opt;
                }
            | AS compress_algo COMPRESSED BACKUPSET opt_compress_level
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_AS_OPT;
                    opt->compress_algo = $2;
                    opt->compress_level = $5;
                    opt->loc = @5.loc;
                    $$ = opt;
                }
            | TAG SCONST
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_TAG_OPT;
                    opt->loc = @2.loc;
                    opt->tag = $2;
                    $$ = opt;
                }
            | BUFFER_P SIZE num_size
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_BUFFER_OPT;
                    opt->size = $3;
                    opt->loc = @3.loc;
                    $$ = opt;
                }
            | FULL
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_FULL_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
            | INCREMENTAL LEVEL ICONST
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_INCREMENTAL_OPT;
                    opt->incremental_level = $3;
                    opt->loc = @3.loc;
                    $$ = opt;
                }
            | INCREMENTAL
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_INCREMENTAL_NO_LEVEL_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
            | COMPRESS compress_algo opt_compress_level
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_COMPRESS_OPT;
                    opt->compress_algo = $2;
                    opt->compress_level = $3;
                    opt->loc = @3.loc;
                    $$ = opt;
                }
            | PARALLELISM ICONST
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_PARALLELISM_OPT;
                    opt->parallelism = $2;
                    opt->loc = @2.loc;
                    $$ = opt;
                }
            | SECTION THRESHOLD num_size
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_SECTION_OPT;
                    opt->size = $3;
                    opt->loc = @3.loc;
                    $$ = opt;
                }
            | EXCLUDE FOR TABLESPACE tablespace_name_list
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_EXCLUDE_OPT;
                    opt->space_list = $4;
                    opt->loc = @4.loc;
                    $$ = opt;
                }
            | PASSWORD user_password
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_PASSWORD_OPT;
                    opt->passwd = $2;
                    opt->loc = @2.loc;
                    $$ = opt;
                }
            | COPY OF_P TABLESPACE tablespace_name_list
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_COPY_OPT;
                    opt->space_list = $4;
                    opt->loc = @4.loc;
                    $$ = opt;
                }
            | PREPARE
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_PREPARE_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
            | FINISH SCN Uint64Only
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_FINISH_OPT;
                    opt->scn = $3;
                    opt->loc = @3.loc;
                    $$ = opt;
                }
            | CUMULATIVE
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_CUMULATIVE_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
            | SKIP BADBLOCK
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_SKIP_BADBLOCK_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
            | DISCONNECT FROM SESSION
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_DISCONNET_OPT;
                    opt->loc = @1.loc;
                    $$ = opt;
                }
            | TABLESPACE tablespace_name
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_TABLESPACE_OPT;
                    opt->loc = @2.loc;
                    opt->space_name = $2;
                    $$ = opt;
                }
            | REPAIR TYPE_P IDENT
                {
                    backup_opt *opt = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_stack_alloc(stmt, sizeof(backup_opt), (void **)&opt) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    opt->type = BACKUP_REPAIR_OPT;
                    opt->loc = @3.loc;
                    opt->repair_type = $3;
                    $$ = opt;
                }
        ;

TransactionStmt:
            PREPARE TRANSACTION XID
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
                    stmt->context->type = OGSQL_TYPE_COMMIT_PHASE1;

                    if (IS_COORDINATOR && IS_APP_CONN(stmt->session)) {
                        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "prepare transaction on coordinator");
                        YYABORT;
                    }
                    $$ = $3;
                }
            | COMMIT opt_transaction
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
                    stmt->context->type = OGSQL_TYPE_COMMIT;

                    $$ = NULL;
                }
            | COMMIT PREPARED XID
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
                    stmt->context->type = OGSQL_TYPE_COMMIT_PHASE2;
                    if (IS_COORDINATOR && IS_APP_CONN(stmt->session)) {
                        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "commit prepared on coordinator");
                        YYABORT;
                    }
                    $$ = $3;
                }
            | COMMIT FORCE LTID
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
                    stmt->context->type = OGSQL_TYPE_COMMIT;

                    $$ = $3;
                }
            | ROLLBACK opt_transaction
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
                    stmt->context->type = OGSQL_TYPE_ROLLBACK;
                    $$ = NULL;
                }
            | ROLLBACK opt_transaction TO IDENT
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
                    stmt->context->type = OGSQL_TYPE_ROLLBACK_TO;

                    text_t *name = NULL;
                    if (sql_alloc_mem(stmt->context, sizeof(text_t), (void **)&name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    text_t src;
                    cm_str2text($4, &src);

                    if (sql_copy_object_name(stmt->context, WORD_TYPE_VARIANT, &src, name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy object name failed");
                    }
                    $$ = name;
                }
            | ROLLBACK opt_transaction TO SAVEPOINT IDENT
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
                    stmt->context->type = OGSQL_TYPE_ROLLBACK_TO;

                    text_t *name = NULL;
                    if (sql_alloc_mem(stmt->context, sizeof(text_t), (void **)&name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    text_t src;
                    cm_str2text($5, &src);

                    if (sql_copy_object_name(stmt->context, WORD_TYPE_VARIANT, &src, name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy object name failed");
                    }
                    $$ = name;
                }
            | ROLLBACK PREPARED XID
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->session->sql_audit.audit_type = SQL_AUDIT_DML;
                    stmt->context->type = OGSQL_TYPE_ROLLBACK_PHASE2;

                    if (IS_COORDINATOR && IS_APP_CONN(stmt->session)) {
                        OG_THROW_ERROR(ERR_CAPABILITY_NOT_SUPPORT, "rollback prepared on coordinator");
                        YYABORT;
                    }
                    $$ = $3;
                }
            | SAVEPOINT IDENT
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SAVEPOINT;

                    text_t *name = NULL;
                    if (sql_alloc_mem(stmt->context, sizeof(text_t), (void **)&name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    text_t src;
                    cm_str2text($2, &src);

                    if (sql_copy_object_name(stmt->context, WORD_TYPE_VARIANT, &src, name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy object name failed");
                    }
                    $$ = name;
                }
            | RELEASE SAVEPOINT IDENT
                {
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RELEASE_SAVEPOINT;

                    text_t *name = NULL;
                    if (sql_alloc_mem(stmt->context, sizeof(text_t), (void **)&name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }

                    text_t src;
                    cm_str2text($3, &src);

                    if (sql_copy_object_name(stmt->context, WORD_TYPE_VARIANT, &src, name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy object name failed");
                    }
                    $$ = name;
                }
            | SET TRANSACTION ISOLATION LEVEL SERIALIZABLE
                {
                    isolation_level_t *isolevel = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SET_TRANS;

                    if (sql_alloc_mem(stmt->context, sizeof(isolation_level_t), (void **)&isolevel) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    *isolevel = ISOLATION_SERIALIZABLE;
                    $$ = isolevel;
                }
            | SET TRANSACTION ISOLATION LEVEL READ COMMITTED
                {
                    isolation_level_t *isolevel = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SET_TRANS;

                    if (sql_alloc_mem(stmt->context, sizeof(isolation_level_t), (void **)&isolevel) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    *isolevel = ISOLATION_READ_COMMITTED;
                    $$ = isolevel;
                }
            | SET TRANSACTION ISOLATION LEVEL CURRENT_P COMMITTED
                {
                    isolation_level_t *isolevel = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SET_TRANS;

                    if (sql_alloc_mem(stmt->context, sizeof(isolation_level_t), (void **)&isolevel) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    *isolevel = ISOLATION_CURR_COMMITTED;
                    $$ = isolevel;
                }
            | BACKUP_P ARCHIVELOG ALL opt_backup_opts
                {
                    knl_backup_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_BACKUP;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_backup_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_backup_t), 0, sizeof(knl_backup_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->finish_scn = OG_INVALID_ID64;

                    if (sql_create_list(stmt, &param->exclude_spcs) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    if (sql_create_list(stmt, &param->target_info.target_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    param->target_info.target = TARGET_ARCHIVE;
                    param->type = BACKUP_MODE_ARCHIVELOG;
                    param->target_info.backup_arch_mode = ARCHIVELOG_ALL;
                    if (og_parse_backup_archivelog(stmt, param, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse backup archivelog failed");
                    }
                    if (sql_check_backup_param(stmt, param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse check backup param failed");
                    }
                    $$ = param;
                }
            | BACKUP_P ARCHIVELOG FROM ASN ICONST opt_backup_opts
                {
                    knl_backup_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_BACKUP;
                    if (sql_alloc_mem(stmt->context, sizeof(knl_backup_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_backup_t), 0, sizeof(knl_backup_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->finish_scn = OG_INVALID_ID64;

                    if (sql_create_list(stmt, &param->exclude_spcs) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    if (sql_create_list(stmt, &param->target_info.target_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    param->target_info.target = TARGET_ARCHIVE;
                    param->type = BACKUP_MODE_ARCHIVELOG;
                    param->target_info.backup_arch_mode = ARCHIVELOG_FROM;
                    param->target_info.backup_begin_asn = $5;

                    if (og_parse_backup_archivelog(stmt, param, $6) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse backup archivelog failed");
                    }
                    if (sql_check_backup_param(stmt, param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse check backup param failed");
                    }
                    $$ = param;
                }
            | BACKUP_P CANCEL CURRENT_P PROCESS
                {
                    knl_backup_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_BACKUP;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_backup_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_backup_t), 0, sizeof(knl_backup_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }
                    param->finish_scn = OG_INVALID_ID64;
                    param->type = BACKUP_MODE_INVALID;
                    if (sql_create_list(stmt, &param->exclude_spcs) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    if (sql_create_list(stmt, &param->target_info.target_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    param->force_cancel = OG_TRUE;
                    $$ = param;
                }
            | BACKUP_P DATABASE opt_backup_opts
                {
                    knl_backup_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_BACKUP;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_backup_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_backup_t), 0, sizeof(knl_backup_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }
                    param->finish_scn = OG_INVALID_ID64;
                    param->type = BACKUP_MODE_INVALID;
                    if (sql_create_list(stmt, &param->exclude_spcs) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    if (sql_create_list(stmt, &param->target_info.target_list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    if (og_parse_backup_database(stmt, param, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse backup database failed");
                    }
                    if (sql_check_backup_param(stmt, param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse check backup param failed");
                    }
                    $$ = param;
                }
            | RESTORE DATABASE FROM SCONST opt_backup_opts
                {
                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    if (sql_parse_restore_from_bison(stmt, $4, @4.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }

                    if (og_parse_restore(stmt, param, $5, @4.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore failed");
                    }
                    $$ = param;
                }
            | RESTORE BLOCKRECOVER DATAFILE ICONST PAGE ICONST FROM SCONST
                {
                    if (!IS_CTRST_INSTANCE) {
                        parser_yyerror("BLOCKRECOVER is not supported in non-CTRST instance");
                    }

                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    if (sql_parse_restore_blockrecover_bison(stmt, $4, $6, param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore blockrecover failed");
                    }

                    if (sql_parse_restore_from_bison(stmt, $8, @8.loc, param, OG_TRUE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    $$ = param;
                }
            | RESTORE BLOCKRECOVER DATAFILE ICONST PAGE ICONST FROM SCONST UNTIL LFN Uint64Only
                {
                    if (!IS_CTRST_INSTANCE) {
                        parser_yyerror("BLOCKRECOVER is not supported in non-CTRST instance");
                    }

                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    if (sql_parse_restore_blockrecover_bison(stmt, $4, $6, param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore blockrecover failed");
                    }

                    if (sql_parse_restore_from_bison(stmt, $8, @8.loc, param, OG_TRUE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    param->lfn = $11;
                    $$ = param;
                }
            | RESTORE FILERECOVER FILENAME SCONST FROM SCONST
                {
                    if (IS_CTRST_INSTANCE) {
                        parser_yyerror("filerecover is not supported in CTRST instance");
                    }

                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->file_type = RESTORE_DATAFILE;
                    text_t file_name;
                    cm_str2text($4, &file_name);
                    if (sql_copy_file_name(stmt->context, &file_name, &param->file_repair_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed");
                    }
                    param->file_repair = OG_INVALID_FILEID;

                    if (sql_parse_restore_from_bison(stmt, $6, @6.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    param->buffer_size = (uint32)stmt->session->knl_session.kernel->attr.backup_buf_size;
                    $$ = param;
                }
            | RESTORE FILERECOVER FILEID ICONST FROM SCONST backup_opt
                {
                    if (IS_CTRST_INSTANCE) {
                        parser_yyerror("filerecover is not supported in CTRST instance");
                    }

                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->file_type = RESTORE_DATAFILE;
                    if ($4 >= INVALID_FILE_ID) {
                        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "fileid value should be in [%u, %u]", (uint32)0,
                            (uint32)(INVALID_FILE_ID - 1));
                        YYABORT;
                    }
                    param->file_repair = $4;

                    if (sql_parse_restore_from_bison(stmt, $6, @6.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    if ($7->type != BACKUP_BUFFER_OPT) {
                        parser_yyerror("buffer expected but unknown restore option");
                    }
                    BISON_ABORT_IFERR(og_parse_backup_buffer(stmt, &param->buffer_size, $7));
                    $$ = param;
                }
            | RESTORE FILERECOVER FILEID ICONST FROM SCONST
                {
                    if (IS_CTRST_INSTANCE) {
                        parser_yyerror("filerecover is not supported in CTRST instance");
                    }

                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->file_type = RESTORE_DATAFILE;
                    if ($4 >= INVALID_FILE_ID) {
                        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "fileid value should be in [%u, %u]", (uint32)0,
                            (uint32)(INVALID_FILE_ID - 1));
                        YYABORT;
                    }
                    param->file_repair = $4;

                    if (sql_parse_restore_from_bison(stmt, $6, @6.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    param->buffer_size = (uint32)stmt->session->knl_session.kernel->attr.backup_buf_size;
                    $$ = param;
                }
            | RESTORE FILERECOVER FILENAME SCONST FROM SCONST backup_opt
                {
                    if (IS_CTRST_INSTANCE) {
                        parser_yyerror("filerecover is not supported in CTRST instance");
                    }

                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->file_type = RESTORE_DATAFILE;
                    text_t file_name;
                    cm_str2text($4, &file_name);
                    if (sql_copy_file_name(stmt->context, &file_name, &param->file_repair_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy file name failed");
                    }
                    param->file_repair = OG_INVALID_FILEID;

                    if (sql_parse_restore_from_bison(stmt, $6, @6.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    if ($7->type != BACKUP_BUFFER_OPT) {
                        parser_yyerror("buffer expected but unknown restore option");
                    }
                    BISON_ABORT_IFERR(og_parse_backup_buffer(stmt, &param->buffer_size, $7));
                    $$ = param;
                }
            | RESTORE ARCHIVELOG FROM SCONST
                {
                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->file_type = RESTORE_ARCHFILE;

                    if (sql_parse_restore_from_bison(stmt, $4, @4.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    param->buffer_size = (uint32)stmt->session->knl_session.kernel->attr.backup_buf_size;
                    $$ = param;
                }
            | RESTORE ARCHIVELOG FROM SCONST backup_opt
                {
                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->file_type = RESTORE_ARCHFILE;

                    if (sql_parse_restore_from_bison(stmt, $4, @4.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    if ($5->type != BACKUP_BUFFER_OPT) {
                        parser_yyerror("buffer expected but unknown restore option");
                    }
                    BISON_ABORT_IFERR(og_parse_backup_buffer(stmt, &param->buffer_size, $5));
                    $$ = param;
                }
            | RESTORE FLUSHPAGE FROM SCONST opt_backup_opts
                {
                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->file_type = RESTORE_FLUSHPAGE;

                    if (sql_parse_restore_from_bison(stmt, $4, @4.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    if (og_parse_restore(stmt, param, $5, @4.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore failed");
                    }
                    $$ = param;
                }
            | RESTORE COPYCTRL TO SCONST opt_backup_opts
                {
                    knl_restore_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RESTORE;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_restore_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_restore_t), 0, sizeof(knl_restore_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->file_type = RESTORE_COPYCTRL;

                    if (sql_parse_restore_from_bison(stmt, $4, @4.loc, param, OG_FALSE) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore from failed");
                    }
                    if (og_parse_restore(stmt, param, $5, @4.loc) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse restore failed");
                    }
                    $$ = param;
                }
        ;

RecoverStmt:
            RECOVER DATABASE
                {
                    knl_recover_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RECOVER;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_recover_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_recover_t), 0, sizeof(knl_recover_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }
                    param->time.tv_sec = (long)OG_INVALID_INT64;
                    param->time.tv_usec = 0;
                    param->action = RECOVER_NORMAL;
                    $$ = param;
                }
            | RECOVER DATABASE UNTIL TIME SCONST
                {
                    knl_recover_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    text_t fmt_text;
                    date_t date;

                    stmt->context->type = OGSQL_TYPE_RECOVER;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_recover_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_recover_t), 0, sizeof(knl_recover_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }
                    param->time.tv_sec = (long)OG_INVALID_INT64;
                    param->time.tv_usec = 0;

                    sql_session_nlsparam_geter(stmt, NLS_DATE_FORMAT, &fmt_text);
                    text_t until_time;
                    cm_str2text($5, &until_time);
                    if (cm_text2date(&until_time, &fmt_text, &date) != OG_SUCCESS) {
                        parser_abort_or_yyerror("invalid date format");
                    }

                    cm_date2timeval(date, &param->time);
                    param->action = RECOVER_UNTIL_TIME;
                    $$ = param;
                }
            | RECOVER DATABASE UNTIL SCN Uint64Only
                {
                    knl_recover_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RECOVER;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_recover_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_recover_t), 0, sizeof(knl_recover_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }
                    param->time.tv_sec = (long)OG_INVALID_INT64;
                    param->time.tv_usec = 0;
                    param->scn = $5;
                    param->action = RECOVER_UNTIL_SCN;
                    $$ = param;
                }
            | RECOVER DATABASE UNTIL CANCEL
                {
                    knl_recover_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_RECOVER;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_recover_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_recover_t), 0, sizeof(knl_recover_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }
                    param->time.tv_sec = (long)OG_INVALID_INT64;
                    param->time.tv_usec = 0;
                    param->action = RECOVER_UNTIL_CANCEL;
                    $$ = param;
                }
        ;

OgracStmt:
            OGRAC RECOVER ICONST START ICONST COUNT ICONST
                {
                    knl_ograc_recover_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_OGRAC;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_ograc_recover_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_ograc_recover_t), 0, sizeof(knl_ograc_recover_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->full = $3;
                    if (param->full > 1) {
                        parser_yyerror("recover mode should be 1(if recover) or 0(if analysis)");
                    }

                    param->start = $5;
                    if (param->start >= OG_MAX_INSTANCES) {
                        parser_yyerror("start node id should be in [0, OG_MAX_INSTANCES - 1]");
                    }

                    param->count = $7;
                    if (param->count == 0 || param->count > OG_MAX_INSTANCES ||
                        param->start + param->count > OG_MAX_INSTANCES) {
                        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR,
                                          "node count should be in [1, %u] and start + count less or equal than %u",
                                          OG_MAX_INSTANCES, OG_MAX_INSTANCES);
                        YYABORT;
                    }

                    $$ = param;
                }
        ;

ShutdownStmt:
            SHUTDOWN
                {
                    shutdown_context_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SHUTDOWN;

                    if (sql_alloc_mem(stmt->context, sizeof(shutdown_context_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(shutdown_context_t), 0, sizeof(shutdown_context_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->mode = SHUTDOWN_MODE_NORMAL;

                    $$ = param;
                }
            | SHUTDOWN IMMEDIATE
                {
                    shutdown_context_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SHUTDOWN;

                    if (sql_alloc_mem(stmt->context, sizeof(shutdown_context_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(shutdown_context_t), 0, sizeof(shutdown_context_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->mode = SHUTDOWN_MODE_IMMEDIATE;

                    $$ = param;
                }
            | SHUTDOWN ABORT_P
                {
                    shutdown_context_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SHUTDOWN;

                    if (sql_alloc_mem(stmt->context, sizeof(shutdown_context_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(shutdown_context_t), 0, sizeof(shutdown_context_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->mode = SHUTDOWN_MODE_ABORT;

                    $$ = param;
                }
        ;

BuildStmt:
            BUILD DATABASE opt_backup_opts
                {
                    knl_build_def_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_BUILD;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_build_def_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_build_def_t), 0, sizeof(knl_build_def_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->build_type = BUILD_AUTO;

                    if (og_parse_build(stmt, param, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse build database failed");
                    }

                    $$ = param;
                }
            | BUILD CASCADED STANDBY DATABASE opt_backup_opts
                {
                    knl_build_def_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_BUILD;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_build_def_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_build_def_t), 0, sizeof(knl_build_def_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->build_type = BUILD_CASCADED_STANDBY;

                    if (og_parse_build(stmt, param, $5) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse build database failed");
                    }

                    $$ = param;
                }
            | BUILD STANDBY DATABASE opt_backup_opts
                {
                    knl_build_def_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_BUILD;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_build_def_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_build_def_t), 0, sizeof(knl_build_def_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->build_type = BUILD_STANDBY;

                    if (og_parse_build(stmt, param, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse build database failed");
                    }

                    $$ = param;
                }
            | BUILD REPAIR DATABASE opt_backup_opts
                {
                    knl_build_def_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_BUILD;

                    if (sql_alloc_mem(stmt->context, sizeof(knl_build_def_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_build_def_t), 0, sizeof(knl_build_def_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->build_type = BUILD_AUTO;
                    param->param_ctrl.is_repair = OG_TRUE;

                    if (og_parse_build(stmt, param, $4) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse build database failed");
                    }

                    $$ = param;
                }
        ;

RepairStmt:
            REPAIR_PAGE
                {
                    og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_REPAIR_PAGE;
                    $$ = NULL;
                }
            | REPAIR_COPYCTRL
                {
                    og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_REPAIR_COPYCTRL;
                    $$ = NULL;
                }
        ;

CheckPointStmt:
            CHECKPOINT
                {
                    parser_yyerror("not support checkpoint");
                    og_yyget_extra(yyscanner)->core_yy_extra.stmt->context->type = OGSQL_TYPE_CHECKPOINT;
                    $$ = NULL;
                }
        ;

ValidateStmt:
            VALIDATE DATAFILE ICONST PAGE ICONST
                {
                    knl_validate_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_VALIDATE;

                    if ($3 >= INVALID_FILE_ID) {
                        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "datafile value should be in [%u, %u]", (uint32)0,
                            (uint32)(INVALID_FILE_ID - 1));
                        YYABORT;
                    }

                    if ($5 == 0) {
                        parser_yyerror("page value should not be 0");
                    }

                    if (sql_alloc_mem(stmt->context, sizeof(knl_validate_t), (void **)&param) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(param, sizeof(knl_validate_t), 0, sizeof(knl_validate_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    param->validate_type = VALIDATE_DATAFILE_PAGE;
                    param->page_id.file = $3;
                    param->page_id.page = $5;

                    $$ = param;
                }
            | VALIDATE BACKUPSET ICONST
                {
                    knl_validate_t *param = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_VALIDATE;
                    OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "validate backupset not supported");
                    YYABORT;
                    $$ = param;
                }
        ;

SyncPointStmt:
            SYNCPOINT RESET
                {
#ifdef DB_DEBUG_VERSION
                    syncpoint_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SYNCPOINT;

                    if (sql_alloc_mem(stmt->context, sizeof(syncpoint_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(def, sizeof(syncpoint_def_t), 0, sizeof(syncpoint_def_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    $$ = def;
#else
                    parser_yyerror("syncpoint not supported");
                    $$ = NULL;
                    YYABORT;
#endif
                }
            | SYNCPOINT IDENT
                {
#ifdef DB_DEBUG_VERSION
                    syncpoint_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_SYNCPOINT;

                    if (sql_alloc_mem(stmt->context, sizeof(syncpoint_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    if (memset_s(def, sizeof(syncpoint_def_t), 0, sizeof(syncpoint_def_t)) != EOK) {
                        parser_yyerror("memset failed");
                    }

                    text_t syncpoint_name;
                    cm_str2text($2, &syncpoint_name);
                    if (sql_copy_object_name(stmt->context, WORD_TYPE_VARIANT, &syncpoint_name,
                        &def->syncpoint_name) != OG_SUCCESS) {
                        parser_abort_or_yyerror("copy name failed");
                    }

                    $$ = def;
#else
                    parser_yyerror("syncpoint not supported");
                    $$ = NULL;
                    YYABORT;
#endif
                }
        ;

LockTableStmt:
            LOCK_P TABLE_P any_name_list IN_P lock_mode MODE opt_wait_time
                {
                    lock_tables_def_t *def = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

                    stmt->context->type = OGSQL_TYPE_LOCK_TABLE;

                    if (sql_alloc_mem(stmt->context, sizeof(lock_tables_def_t), (void **)&def) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    cm_galist_init(&def->tables, stmt->context, sql_alloc_mem);

                    if (sql_parse_table_defs_bison(stmt, def, $3) != OG_SUCCESS) {
                        parser_abort_or_yyerror("parse create lock table failed");
                    }
                    def->lock_mode = $5;
                    def->wait_time = $7;
                    if (def->wait_time == 0) {
                        def->wait_mode = WAIT_MODE_NO_WAIT;
                    } else {
                        def->wait_mode = WAIT_MODE_WAIT;
                    }
                    $$ = def;
                }
        ;

lock_mode:
            SHARE
                {
                    $$ = LOCK_MODE_SHARE;
                }
            | EXCLUSIVE
                {
                    $$ = LOCK_MODE_EXCLUSIVE;
                }
        ;

any_name_list:
            any_name
                {
                    lock_table_t *table = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(lock_table_t), (void **)&table) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    table->name = $1->name;
                    table->schema = $1->owner;

                    galist_t *list = NULL;
                    if (sql_create_temp_list(stmt, &list) != OG_SUCCESS) {
                        parser_abort_or_yyerror("create list failed");
                    }
                    if (cm_galist_insert(list, table) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert any_name opt failed");
                    }
                    $$ = list;
                }
            | any_name_list ',' any_name
                {
                    lock_table_t *table = NULL;
                    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
                    if (sql_alloc_mem(stmt->context, sizeof(lock_table_t), (void **)&table) != OG_SUCCESS) {
                        parser_abort_or_yyerror("alloc mem failed");
                    }
                    table->name = $3->name;
                    table->schema = $3->owner;

                    if (cm_galist_insert($1, table) != OG_SUCCESS) {
                        parser_abort_or_yyerror("insert any_name opt failed");
                    }
                    $$ = $1;
                }
        ;

opt_wait_time:
            NOWAIT
                {
                    $$ = 0;
                }
            | WAIT ICONST
                {
                    if ($2 < 0) {
                        OG_SRC_THROW_ERROR_EX(@2.loc, ERR_SQL_SYNTAX_ERROR, "missing or invalid WAIT interval");
                        YYABORT;
                    }
                    $$ = $2;
                }
            | /*EMPTY*/
                {
                    $$ = OG_INVALID_ID32;
                }
        ;

altsession_set_key:
            IDENT
                {
                    $$ = $1;
                }
            | CURRENT_SCHEMA
                {
                    $$ = "current_schema";
                }
            | TENANT
                {
                    $$ = "tenant";
                }
        ;

alter_system_param_value:
            alter_system_param_value_start ALTER_SYSTEM_VALUE
                {
                    $$ = $2;
                }
        ;

alter_system_arch_param_value:
            alter_system_arch_param_value_start ALTER_SYSTEM_VALUE
                {
                    $$ = $2;
                }
        ;

alter_value:
            alter_value_start ALTER_SYSTEM_VALUE
                {
                    $$ = $2;
                }
        ;

alter_system_param_value_start:
            /* EMPTY */
                {
                    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
                    extra->raw_parse.alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_NORMAL;
                }
        ;

alter_system_arch_param_value_start:
            /* EMPTY */
                {
                    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
                    extra->raw_parse.alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_ARCH;
                }
        ;

alter_value_start:
            /* EMPTY */
                {
                    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
                    extra->raw_parse.alter_system_value_mode = ALTER_SYSTEM_VALUE_CAPTURE_TO_END;
                }
        ;

unreserved_keyword:
              snapshot_alias_keyword
            | OVER
            | WITHIN
        ;

/* The lexer distinguishes window-clause prefixes from OVER/WITHIN used as names. */
snapshot_alias_keyword:
              DAY_P
            | YEAR_P
            | PRECISION
            | SIGNED
            | UNSIGNED
            | VARYING
            | OVER_ALIAS
            | WITHIN_ALIAS
            | ABORT_P
            | ABSENT
            | ABSOLUTE_P
            | ACCESS
            | ACCOUNT
            | ACTION
            | ADD_P
            | ADMIN
            | AFTER
            | AGGREGATE
            | ALGORITHM
            | ALSO
            | ALWAYS
            | APP
            | APPEND
            | APPENDONLY
            | APPLY
            | ARCHIVE_P
            | ARCHIVE_SET
            | ARCHIVELOG
            | ASF
            | ASN
            | ASOF_P
            | ASSERTION
            | ASSIGNMENT
            | AT
            | ATTRIBUTE
            | AUDIT
            | AUTOEXTEND
            | AUTOMAPPED
            | AUTOOFFLINE
            | AUTOPURGE
            | AUTO_INCREMENT
            | AUTOALLOCATE
            | BACKUP_P
            | BACKUPSET
            | BACKWARD
            | BADBLOCK
            | BARRIER
            | BEFORE
            | BEGIN_P
            | BEGIN_NON_ANOYBLOCK
            | BINARY_DOUBLE_INFINITY
            | BINARY_DOUBLE_NAN
            | BINARY_FLOAT_INFINITY
            | BINARY_FLOAT_NAN
            | BLANKS
            | BLOB_P
            | BLOCKCHAIN
            | BLOCKRECOVER
            | BOLCKSIZE
            | BODY_P
            | BUFFER_P
            | BUILD
            | BY
            | BYTE_P
            | CACHE
            | CALL
            | CALLED
            | CANCEL
            | CANCELABLE
            | CASCADE
            | CASCADED
            | CATALOG_P
            | CATALOG_NAME
            | CHAIN
            | CHANGE
            | CHARACTERISTICS
            | CHARACTERSET
            | CHARSET
            | CHECKPOINT
            | CLASS
            | CLASS_ORIGIN
            | CLEAN
            | CLIENT
            | CLIENT_MASTER_KEY
            | CLIENT_MASTER_KEYS
            | CLOB
            | CLOSE
            | CLUSTER_P
            | CLUSTERED
            | COLUMN_ENCRYPTION_KEY
            | COLUMN_ENCRYPTION_KEYS
            | COLUMN_NAME
            | COLUMNS
            | COMMENT
            | COMMENTS
            | COMMIT
            | COMMITTED
            | COMPATIBLE_ILLEGAL_CHARS
            | COMPLETE
            | COMPILE
            | COMPLETION
            | COMPRESS
            | COMPRESSED
            | COMPUTE
            | CONDITION
            | CONDITIONAL
            | CONFIGURATION
            | CONFIG
            | CONNECT
            | CONNECTION
            | CONSISTENT
            | COUNT
            | CONSTANT
            | CONSTRAINT_CATALOG
            | CONSTRAINT_NAME
            | CONSTRAINT_SCHEMA
            | CONSTRAINTS
            | CONSTRUCTOR
            | CONTENT_P
            | CONTENTS
            | CONTINUE_P
            | CONTROLFILE
            | CONTVIEW
            | CONVERSION_P
            | COORDINATOR
            | COORDINATORS
            | COPY
            | COPYCTRL
            | COST
            | CSV
            | CTRLFILE
            | CUBE
            | CUMULATIVE
            | CURRENT_P
            | CURRENT_DATE
            | CURRENT_TIMESTAMP
            | CURRENT_USER
            | CURSOR
            | CURSOR_NAME
            | CYCLE
            | DATA_P
            | DATABASE
            | DATAFILE
            | DATAFILES
            | DATANODE
            | DATANODES
            | DATATYPE_CL
            | DATE_FORMAT_P
            | DAY_HOUR_P
            | DAY_MINUTE_P
            | DAY_SECOND_P
            | DBA_RECYCLEBIN
            | DEBUG
            | DBCOMPATIBILITY_P
            | DEALLOCATE
            | DECLARE
            | DEFAULTS
            | DEFERRABLE
            | DEFERRED
            | DEFINER
            | DELIMITED
            | DELIMITER
            | DELIMITERS
            | DELTA
            | DENSE_RANK
            | DETERMINISTIC
            | DIAGNOSTICS
            | DICTIONARY
            | DIRECT
            | DIRECT_LOAD
            | DIRECTORY
            | DISABLE_P
            | DISCARD
            | DISCONNECT
            | DISTRIBUTE
            | DISTRIBUTION
            | DOCUMENT_P
            | DOMAIN_P
            | DOUBLE_P %prec TYPE_NAME_END
            | DROP
            | DUMP
            | DUMPFILE
            | DUPLICATE
            | EACH
            | ELASTIC
            | EMPTY
            | ENABLE_P
            | ENCLOSED
            | ENCODING
            | ENCRYPTED
            | ENCRYPTED_VALUE
            | ENCRYPTION
            | ENCRYPTION_TYPE
            | ENDS
            | ENTRY
            | ENFORCED
            | ENUM_P
            | EOL
            | ERROR_P
            | ERRORS
            | ESCAPE
            | ESCAPED
            | ESCAPING
            | ESTIMATE
            | EXEMPT
            | EVENT
            | EVENTS
            | EVERY
            | EXCHANGE
            | EXCLUDE
            | EXCLUDING
            | EXCLUSIVE
            | EXEC
            | EXECUTE
            | EXPIRE
            | EXPIRED_P
            | EXPLAIN
            | EXTENSION
            | EXTENT
            | EXTENTS
            | EXTERNAL
            | FAILED_LOGIN_ATTEMPTS_P
            | FAMILY
            | FAST
            | FEATURES             // DB4AI
            | FENCED
            | FIELDS
            | FILEHEADER_P
            | FILEID
            | FILENAME
            | FILERECOVER
            | FILLER
            | FILL_MISSING_FIELDS
            | FILTER
            | FINAL
            | FINISH
            | FIRST_P
            | FIXED_P
            | FLASHBACK
            | FLUSH
            | FLUSHPAGE
            | FOLLOWING
            | FOLLOWS_P
            | FORCE
            | FORMAT
            | FORMATTER
            | FORWARD
            | FUNCTION
            | FUNCTIONS
            | GENERATED
            | GET
            | GLOBAL
            | GRANTED
            | HANDLER
            | HASH
            | HEADER_P
            | HOLD
            | HOUR_MINUTE_P
            | HOUR_P
            | HOUR_SECOND_P
            | IDENTIFIED
            | IDENTITY_P
            | IGNORE_EXTRA_DATA
            | IMMEDIATE
            | IMMUTABLE
            | IMPLICIT_P
            | INCLUDE
            | INCLUDING
            | INCREMENT
            | INCREMENTAL
            | INDEXES
            | INDEXCLUSTER
            | INFILE
            | INFINITE_P
            | INHERIT
            | INHERITS
            | INIT
            | INITIAL_P
            | INITRANS
            | INLINE_P
            | INPUT_P
            | INSENSITIVE
            | INSTANCE
            | INSTEAD
            | INTERNAL
            | INTERACTIVE
            | INVISIBLE
            | INVOKER
            | IP
            | ISNULL
            | ISOLATION
            | JSON_TABLE_P
            | JSONB
            | JSONB_TABLE_P
            | KEEP
            | KEY
            | KEY_PATH
            | KEY_STORE
            | KILL
            | LABEL
            | LANGUAGE
            | LARGE_P
            | LAST_P
            | LATERAL_P
            | LC_COLLATE_P
            | LC_CTYPE_P
            | LEAKPROOF
            | LINES
            | LINK
            | LIST
            | LISTEN
            | LOAD
            | LOADER_P
            | LOB
            | LSNR_ADDR
            | LOCAL
            | LOCALTIMESTAMP
            | LOCATION
            | LOCK_P
            | LOCKED
            | LOG_P
            | LOGFILE
            | LOGGING
            | SWITCH
            | LOGIN_ANY
            | LOGIN_FAILURE
            | LOGIN_SUCCESS
            | LOGOUT
            | LZ4
            | LOOP
            | MAP
            | MAPPING
            | MASKING
            | MASTER
            | MATCH
            | MATCHED
            | MATERIALIZED
            | MAXEXTENTS
            | MAXINSTANCES
            | MAXSIZE
            | MAXTRANS
            | MAXVALUE
            | MEMBER
            | MEMORY
            | MERGE
            | MESSAGE_TEXT
            | METHOD
            | MINEXTENTS
            | MINUTE_P
            | MINUTE_SECOND_P
            | MINVALUE
            | MODE
            | MODEL      // DB4AI
            | MONTH_P
            | MOVE
            | MOVEMENT
            | MYSQL_ERRNO
            | NAME_P
            | NAMES
            | NAN_P
            | NEWLINE
            | NEXT
            | NO
            | NOARCHIVELOG
            | NOCACHE
            | NOCOMPRESS
            | NODE
            | NOLOGGING
            | NOMAXVALUE
            | NOMINVALUE
            | NOORDER
            | NORELY
            | NOTHING
            | NOTIFY
            | NOVALIDATE
            | NOWAIT
            | NULLCOLS
            | NULLS_P
            | NUMSTR
            | OBJECT_P
            | OF_P
            | OFF
            | OGRAC
            | OFFLINE
            | OIDS
            | OPERATIONS
            | OPERATOR
            | OPTIMIZATION
            | OPTINFO_LOG
            | OPTION
            | OPTIONALLY
            | OPTIONS
            | ORDINALITY
            | ORGANIZATION
            | OUTFILE
            | OWNED
            | OWNER
            | PACKAGE
            | PACKAGES
            | PAGE
            | PARALLEL
            | PARALLELISM
            | PARALLEL_ENABLE
            | PARAMETERS
            | PARSER
            | PARTIAL
            | PARTITION
            | PARTITIONS
            | PASSING
            | PASSWORD
            | PASSWORD_GRACE_TIME_P
            | PASSWORD_LIFE_TIME_P
            | PASSWORD_LOCK_TIME_P
            | PASSWORD_MIN_LEN_P
            | PASSWORD_REUSE_MAX_P
            | PASSWORD_REUSE_TIME_P
            | PATH
            | PCTFREE
            | PBL
            | PER_P
            | PERCENT
            | PERM
            | PERMANENT
            | PIPELINED
            | PIVOT
            | PLAN
            | PLANS
            | POLICY
            | POOL
            | PRECEDES_P
            | PRECEDING
            | PREDICT   // DB4AI
            | PREFERRED
            | PREFIX
            | PREPARE
            | PREPARED
            | PRESERVE
            | PRIORER
            | PRIVATE
            | PRIVILEGE
            | PRIVILEGES
            | PROCEDURAL
            | PROCESS
            | PROFILE
            | PUBLIC
            | PUBLICATION
            | PUBLISH
            | PUNCH
            | PURGE
            | QUERY
            | QUOTE
            | RANDOMIZED
            | RANGE
            | RATIO
            | RAW                  {    $$ = "raw";}
            | READ
            | REASSIGN
            | REBUILD
            | RECHECK
            | RECORDS
            | RECOVER
            | RECURSIVE
            | RECYCLE
            | REDISANYVALUE
            | REF
            | REFRESH
            | RELOAD
            | REGEXP
            | REGEXP_LIKE %prec UMINUS
            | REINDEX
            | RELATIVE_P
            | RELEASE
            | RELOPTIONS
            | RELY
            | REMOTE_P
            | REMOVE
            | RENAME
            | REPAIR
            | REPAIR_COPYCTRL
            | REPAIR_PAGE
            | REPEAT
            | REPEATABLE
            | REPLACE
            | REPLICA
            | REPLICATION_P
            | REPORT
            | RESET
            | RESIZE
            | RESOURCE
            | RESPECT_P
            | RESTART
            | RESTRICT
            | RESULT
            | RESTORE
            | RETURN
            | RETURNED_SQLSTATE
            | RETURNS
            | REUSE
            | REVERSE
            | REVOKE
            | ROLE
            | ROLES
            | ROLLBACK
            | ROLLUP
            | ROTATE
            | ROTATION
            | ROW_COUNT
            | ROWS
            | ROWTYPE_P
            | RULE
            | SAMPLE
            | SAVEPOINT
            | SCHEDULE
            | SCHEMA
            | SCHEMA_NAME
            | SCN
            | SCROLL
            | SEARCH
            | SECOND_P
            | SECTION
            | SECURITY
            | SEGMENTS
            | SELF
            | SEPARATOR_P
            | SEQUENCE
            | SEQUENCES
            | SERIALIZABLE
            | SERVER_P
            | SESSION
            | SESSIONS_PER_USER_P
            | SET
            | SETS
            | SHARE
            | SHIPPABLE
            | SHOW
            | SCOPE
            | SHUTDOWN
            | SIBLINGS
            | SIMPLE
            | SIZE
            | SKIP
            | SLAVE
            | SLICE
            | SMALLDATETIME_FORMAT_P
            | SQLPOOL
            | SNAPSHOT
            | SOURCE_P
            | SPACE_P
            | SPECIFICATION
            | SPILL
            | SPLIT
            | SQL_P
            | SQL_CALC_FOUND_ROWS
            | STABLE
            | STACKED_P
            | STANDBY
            | STANDALONE_P
            | START
            | STARTING
            | STARTS
            | STATEMENT
            | STATEMENT_ID
            | STATIC_P
            | STATISTICS
            | STDIN
            | STDOUT
            | STOP
            | STORAGE
            | STORE_P
            | STORED
            | STRATIFY
            | STREAM
            | STRICT_P
            | STRIP_P
            | SUBCLASS_ORIGIN
            | SUBPARTITION
            | SUBPARTITIONS
            | SUBSCRIPTION
            | SYNCPOINT
            | SYNONYM
            | SYSID
            | SYS_REFCURSOR                    { $$ = "refcursor"; }
            | SYSAUX
            | SYSTEM_P
            | TABLE_NAME
            | TABLES
            | TABLESPACE
            | TABLESPACES
            | TAG
            | TARGET
            | TEMP
            | TEMPFILE
            | TEMPLATE
            | TEMPORARY
            | TENANT
            | TERMINATED
            | TEXT_P
            | THAN
            | THRESHOLD
            | TIES
            | TIMESTAMP_FORMAT_P
            | TIMEZONE_HOUR_P
            | TIMEZONE_MINUTE_P
            | TIME_FORMAT_P
            | TRANSACTION
            | TRANSFORM
            | TRIGGER
            | TRIGGERS
            | TRUNCATE
            | TRUSTED
            | TSFIELD
            | TSTAG
            | TSTIME
            | TYPE_P
            | TYPES_P
            | UNBOUNDED
            | UNCOMMITTED
            | UNCONDITIONAL
            | UNDER
            | UNDO
            | UNENCRYPTED
            | UNKNOWN
            | UNLIMITED
            | UNLISTEN
            | UNLOCK
            | UNLOGGED
            | UNPIVOT
            | UNTIL
            | UNUSABLE
            | USE_P
            | USEEOF
            | VACUUM
            | VALID
            | VALIDATE
            | VALIDATION
            | VALIDATOR
            | VALUE_P
            | VARIABLES
            | VARRAY
            | VCGROUP
            | VERSION_P
            | VISIBLE
            | VOLATILE
            | WAIT
            | WARNINGS
            | WEAK
            | WHILE_P
            | WHITESPACE_P
            | WITHOUT
            | WORK
            | WORKLOAD
            | WRAPPER
            | WRITE
            | XML_P
            | YEAR_MONTH_P
            | YES_P
            | ZLIB
            | ZSTD
            | ZONE
            | BETWEEN
            | BIT
            | BUCKETCNT
            | BYTEAWITHOUTORDER
            | BYTEAWITHOUTORDERWITHEQUAL
            | COALESCE
            | DATE_P
            | DEC
            | DECODE
            | GREATEST
            | GROUPING_P
            | INOUT_P
            | INTERVAL %prec TYPE_NAME_END
            | LEAST
            | NATIONAL
            | NONE
            | NTH_VALUE_P
            | NULLIF
            | NVL
            | OVERLAY
            | POSITION
            | ROW
            | SETOF
            | SMALLDATETIME
            | TIME
            | TIMESTAMPDIFF
            | TIMEOUT
            | TREAT
            | XMLATTRIBUTES
            | XMLCONCAT
            | XMLELEMENT
            | XMLEXISTS
            | XMLFOREST
            | XMLPARSE
            | XMLPI
            | XMLROOT
            | XMLSERIALIZE
            | AUTHORIZATION
            | BINARY
            | COLLATION
            | COMPACT
            | CONCURRENTLY
            | CROSS
            | CSF
            | CSN
            | CURRENT_SCHEMA
            | DELTAMERGE
            | FREEZE
            | FULL
            | HDFSDIRECTORY
            | IGNORE
            | ILIKE
            | INNER_P
            | JOIN
            | LEFT
            | LFN
            | LIKE
            | NATURAL
            | NOTNULL
            | OUTER_P
            | OVERLAPS
            | RECYCLEBIN
            | RIGHT
            | SIMILAR
            | TABLESAMPLE
            | TIMECAPSULE
            | VERBOSE
        ;

col_name_keyword:
            BIGINT
            | BINARY_BIGINT
            | BINARY_DOUBLE
            | BINARY_FLOAT
            | BINARY_INTEGER
            | BOOLEAN_P
            | BOTH
            | BPCHAR
            | BUCKETS
            | CAST
            | CHARACTER
            | CONVERT_P
            | FLOAT_P
            | IF_P
            | INT_P
            /* JOIN before FROM is JOIN_KEY. Keep it out of bare table aliases. */
            | JOIN_KEY    { $$ = "join"; }
            | JSON
            | JSON_ARRAY
            | JSON_EXISTS
            | JSON_MERGEPATCH
            | JSON_OBJECT
            | JSON_QUERY
            | JSON_SET
            | JSON_VALUE
            | JSONB_EXISTS
            | JSONB_MERGEPATCH
            | JSONB_QUERY
            | JSONB_SET
            | JSONB_VALUE
            | LEADING
            | LONG_P
            | NCHAR
            | NUMERIC
            | NVARCHAR
            | NVARCHAR2
            | REAL
            | SUBSTR
            | SUBSTRING
            | TIMESTAMP
            | TINYINT
            | TRAILING
            | TRIM
            | LNNVL
            | GROUP_CONCAT
            | EXTRACT
            | PRIMARY       %prec UMINUS
            | UNIQUE
            | FOREIGN
            | OUT_P
            | OFFSET
        ;


/* Reserved keyword --- these keywords are usable only as a ColLabel.
 *
 * Keywords appear here if they could not be distinguished from variable,
 * type, or function names in some contexts.  Don't put things here unless
 * forced to.
 */
reserved_keyword:
              ALL
            | ANALYSE
            | ANALYZE
            | ALTER
            | AND
            | ANY
            | ARRAY
            | AS
            | ASC
            | ASYMMETRIC
            | AUTHID
            | CASE
            | CHECK
            | COLLATE
            | COLUMN
            | CONSTRAINT
            | CREATE
            | CRMODE
            | CURRENT_CATALOG
            | CURRENT_ROLE
            | CURRENT_TIME
            | DB_P
            | DEFAULT
            | DELETE_P
            | DESC
            | DISTINCT
            | DO
            | ELSE
            | END_P
            | EXCEPT
            | EXCLUDED
            | FALSE_P
            | FETCH
            | FOR
            | FROM
            | GRANT
            | GROUP_P
            | GROUPPARENT
            | HAVING
            | HBA
            | IMCSTORED
            | IN_P
            | INDEX_P
            | INITIALLY
            | INSERT
            | INTERSECT_P
            | INTO
            | IS
            | LESS
            | LEVEL
            | LIMIT
            | LOCALTIME
            | MINUS_P
            | MODIFY_P
            | NOCYCLE
            | NOT
            | NULL_P
            | ON
            | ONLINE
            | ONLY
            | OR
            | ORDER
            | PERFORMANCE
            | PLACING
            | PROCEDURE
            | REFERENCES
            | REJECT_P
            | RETURNING
            | ROWID
            | ROWNUM
            | ROWSCN
            | SHAREDPOOL
            | SHARE_MEMORY
            | SELECT
            | SESSION_USER
            | SHRINK
            | SOME
            | SYMMETRIC
            | SYSBACKUP_P
            | SYSDBA_P
            | SYSOPER_P
            | SYSDATE
            | TABLE_P
            | THEN
            | TO
            | TRUE_P
            | UNIMCSTORED
            | UNION
            | USER
            | USING
            | VARIADIC
            | VERIFY
            | WHEN
            | WHERE
            | WINDOW
            | WITH
            | VALUES
            | DECIMAL_P
            | EXISTS
            | VARCHAR
            | VARCHAR2
            | INTEGER
            | NUMBER_P
            | CHAR_P
            | CONNECT_BY_ROOT
            | PRIOR
            | UPDATE
            | VIEW
            | LIBRARY
        ;

/* Please note that the following line will be replaced with the contents of given file name even if with starting with a comment */
/*$$include "gram-dialect-rule.y"*/

%%

static const bison_keyword_name_t g_sql_bison_diag_keywords[] = {
#define OG_KEYWORD(kwname, value, category) {#value, kwname},
#include "kwlist.h"
#undef OG_KEYWORD
};

/*
 * Grammar actions must abort on semantic failure (YYABORT or BISON_ABORT_IFERR).
 * Continuing after reporting an error may let this callback overwrite it.
 * cm_get_error_code() reads thread-local state, not a per-parse failure flag;
 * using it as a guard could suppress a new diagnostic. Fatal scanner errors
 * are tracked separately by lex_failed.
 */
static int yyreport_syntax_error(const yypcontext_t *ctx, core_yyscan_t yyscanner)
{
    if (og_yyget_extra(yyscanner)->core_yy_extra.lex_failed) {
        return 0;
    }

    yysymbol_kind_t expected_tokens[BISON_DIAG_MAX_EXPECTED + 1];
    int token_count = yypcontext_expected_tokens(ctx, expected_tokens, ELEMENT_COUNT(expected_tokens));
    if (token_count < 0) {
        /* The Bison 3.6.4 caller recognizes 2 as memory exhaustion. */
        return 2;
    }

    char unexpected_label[BISON_DIAG_TOKEN_SIZE];
    const char *unexpected = NULL;
    yysymbol_kind_t unexpected_token = yypcontext_token(ctx);
    if (unexpected_token != YYSYMBOL_YYEMPTY &&
        bison_diag_token_label(yysymbol_name(unexpected_token), g_sql_bison_diag_keywords,
            ELEMENT_COUNT(g_sql_bison_diag_keywords), unexpected_label)) {
        unexpected = unexpected_label;
    }

    /* A fragment's CHECK wrapper can contribute the failing closing ')'.
     * Report the end of the original fragment, not that generated delimiter.
     * Traverse only identity maps; edited bodies need their own offset mapping. */
    const core_yy_extra_type *extra = &og_yyget_extra(yyscanner)->core_yy_extra;
    const lex_location_t *location = yypcontext_location(ctx);
    if (location->offset >= 0 && (size_t)location->offset < extra->scanbuflen) {
        uint64 offset = (uint32)location->offset;
        uint64 input_end = extra->scanbuflen;
        for (const bison_source_map_t *map = &extra->source_map; map != NULL; map = map->parent) {
            if (map->prefix_len != 0) {
                if (offset >= (uint64)map->prefix_len + map->body_len && offset < input_end) {
                    unexpected = "end of input";
                }
                break;
            }
            if (map->edits.count != 0 || map->body_len != map->source.len || offset > map->body_len) {
                break;
            }
            offset += map->parent_offset;
            input_end = (uint64)map->parent_offset + map->source.len;
        }
    }

    char expected_labels[BISON_DIAG_MAX_EXPECTED + 1][BISON_DIAG_TOKEN_SIZE];
    const char *expected[BISON_DIAG_MAX_EXPECTED];
    uint32 expected_count = 0;
    for (int i = 0; i < token_count; i++) {
        if (!bison_diag_token_label(yysymbol_name(expected_tokens[i]), g_sql_bison_diag_keywords,
            ELEMENT_COUNT(g_sql_bison_diag_keywords), expected_labels[expected_count])) {
            continue;
        }
        bool32 duplicate = OG_FALSE;
        for (uint32 j = 0; j < expected_count; j++) {
            if (strcmp(expected[j], expected_labels[expected_count]) == 0) {
                duplicate = OG_TRUE;
                break;
            }
        }
        if (duplicate) {
            continue;
        }
        if (expected_count == BISON_DIAG_MAX_EXPECTED) {
            expected_count = 0;
            break;
        }
        expected[expected_count] = expected_labels[expected_count];
        expected_count++;
    }

    char message[BISON_DIAG_MESSAGE_SIZE];
    bison_diag_message(message, unexpected, expected, expected_count);
    scanner_syntax_error(message, yypcontext_location(ctx), yyscanner);
    return 0;
}

static void
base_yyerror(YYLTYPE *yylloc, core_yyscan_t yyscanner, const char *msg)
{
    if (bison_report_stack_exhaustion(msg)) {
        return;
    }
    scanner_yyerror(msg, yyscanner);
}

/* A query block cannot replace an OFFSET/FETCH clause with another row limit. */
static status_t bison_assign_select_limit(limit_item_t *target, const limit_item_t *source)
{
    if (LIMIT_CLAUSE_OCCUR(target) && (target->row_limit != NULL || source->row_limit != NULL)) {
        OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "multiple row limiting clauses in the same query block");
        return OG_ERROR;
    }
    *target = *source;
    return OG_SUCCESS;
}

static void bison_json_column_advance_loc(const char *begin, const char *end, source_location_t *loc)
{
    for (const char *cursor = begin; cursor < end; cursor++) {
        if (*cursor == '\n') {
            loc->line++;
            loc->column = 1;
        } else {
            loc->column++;
        }
    }
}

static status_t bison_json_column_error(core_yyscan_t yyscanner, lex_location_t start, int json_end,
    lex_location_t target, const char *message)
{
    core_yy_extra_type *extra = &og_yyget_extra(yyscanner)->core_yy_extra;
    if (start.offset < 0 || target.offset < start.offset || (size_t)target.offset >= extra->scanbuflen) {
        OG_SRC_THROW_ERROR(target.loc, ERR_SQL_SYNTAX_ERROR, message);
        return OG_ERROR;
    }

    /*
     * Native JSON column attributes consume text without advancing its location.
     * Reproduce that location only on errors, using the same text-only matchers.
     * Include the first byte of the failing token so trailing whitespace is retained.
     */
    text_t prefix;
    prefix.len = (uint32)(target.offset - start.offset) + 1;
    OG_RETURN_IFERR(sql_alloc_mem(extra->stmt->context, prefix.len, (void **)&prefix.str));
    MEMS_RETURN_IFERR(memcpy_s(prefix.str, prefix.len, extra->scanbuf + start.offset, prefix.len));
    cm_text_upper(&prefix);
    text_t remaining = prefix;
    json_func_attr_t attr;
    json_func_att_init(&attr);
    attr.ignore_returning = OG_TRUE;
    cm_trim_text(&remaining);
    OG_RETURN_IFERR(json_func_att_match_returning(&remaining, &attr));

    source_location_t loc = start.loc;
    if (json_end >= start.offset && json_end <= target.offset) {
        char *json_end_ptr = prefix.str + (json_end - start.offset);
        bison_json_column_advance_loc(remaining.str, json_end_ptr, &loc);
        remaining.str = json_end_ptr;
        remaining.len = prefix.len - (uint32)(json_end_ptr - prefix.str);
        cm_trim_text(&remaining);
        OG_RETURN_IFERR(json_func_att_match_wrapper(&remaining, &attr));
        /*
         * If the text matcher rejects a WITH/WITHOUT clause, native reports the
         * missing PATH at that clause, before reaching the later string literal.
         */
        if (strcmp(message, "path expected") == 0 && !JSON_FUNC_ATT_HAS_WRAPPER(attr.ids) &&
            remaining.len >= sizeof("WITH") - 1 && strncmp(remaining.str, "WITH", sizeof("WITH") - 1) == 0) {
            OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, message);
            return OG_ERROR;
        }
    }
    bison_json_column_advance_loc(remaining.str, prefix.str + prefix.len - 1, &loc);
    OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, message);
    return OG_ERROR;
}

static status_t bison_init_rank_sort_items(sql_stmt_t *stmt, expr_node_t *node)
{
    /* Preserve UDF resolution; built-in rank verification rejects the empty sort list. */
    if (node->type == EXPR_NODE_FUNC && node->word.func.user.len == 0 && node->word.func.pack.len == 0 &&
        node->argument != NULL && node->sort_items == NULL &&
        (cm_text_str_equal_ins(&node->word.func.name.value, "RANK") ||
        cm_text_str_equal_ins(&node->word.func.name.value, "DENSE_RANK") ||
        cm_text_str_equal_ins(&node->word.func.name.value, "CUME_DIST"))) {
        return sql_create_list(stmt, &node->sort_items);
    }
    return OG_SUCCESS;
}

/*$$exclude in dialect begin*/

/* parser_init()
 * Initialize to parse one query string
 */
void
parser_init(base_yy_extra_type *yyext)
{
    yyext->parsetree = NULL;        /* in case grammar forgets to set it */
    //yyext->core_yy_extra.query_string_locationlist = NIL;
    yyext->core_yy_extra.paren_depth = 0;
    yyext->core_yy_extra.in_limit_expr = OG_FALSE;
}

/*$$exclude in dialect end*/

static status_t bison_create_delete_target_table(sql_stmt_t *stmt, char *name, galist_t *indirection,
    sql_table_t **table)
{
    sql_table_t *delete_target = NULL;
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_table_t), (void **)&delete_target));

    /*
     * A DELETE target can be an alias resolved by a following FROM/USING clause.
     * Keep it out of context->tables until the direct-delete branch establishes
     * that it is the physical source table.
     */
    if (indirection == NULL) {
        text_t user = { stmt->session->curr_schema, (uint32)strlen(stmt->session->curr_schema) };
        delete_target->user.implicit = OG_TRUE;
        delete_target->name.value.str = name;
        delete_target->name.value.len = strlen(name);
        if (IS_DUAL_TABLE_NAME(&delete_target->name.value)) {
            cm_text_upper(&delete_target->name.value);
        }
        OG_RETURN_IFERR(sql_copy_name(stmt->context, &user, (text_t *)&delete_target->user));
    } else {
        if (indirection->count != 1) {
            OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "improper qualified name (too many dotted names)");
            return OG_ERROR;
        }
        text_t user;
        cm_str2text(name, &user);
        OG_RETURN_IFERR(sql_copy_prefix_tenant(stmt, &user, &delete_target->user.value, sql_copy_name));
        delete_target->name.value = ((expr_tree_t *)cm_galist_get(indirection, 0))->root->value.v_text;
    }

    *table = delete_target;
    return OG_SUCCESS;
}

static status_t bison_create_delete_object(sql_stmt_t *stmt, sql_table_t *table, bool32 only,
    source_location_t only_loc, del_object_t **delete_obj)
{
    del_object_t *object = NULL;
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(del_object_t), (void **)&object));

    if (only) {
        if (table->alias.len > 0) {
            OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "invalid delete target");
            return OG_ERROR;
        }
        sql_text_t only_alias = { 0 };
        only_alias.value.str = (char *)"ONLY";
        only_alias.value.len = 4;
        only_alias.loc = only_loc;
        OG_RETURN_IFERR(sql_copy_name_loc(stmt->context, &only_alias, &table->alias));
    }

    object->user = table->user;
    object->name = (table->alias.len > 0) ? table->alias : table->name;
    object->alias = table->alias;
    object->table = table;
    *delete_obj = object;
    return OG_SUCCESS;
}

static status_t bison_rewind_native_alter(core_yyscan_t yyscanner, const char *object_word)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    lex_t *lex = stmt->session->lex;

    if (!stmt->parser_text_valid) {
        OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "invalid bison alter statement text");
        return OG_ERROR;
    }

    lex_init_for_native_type(lex, &stmt->parser_text, &stmt->session->curr_user, stmt->session->call_version,
        USE_NATIVE_DATATYPE);
    OG_RETURN_IFERR(lex_expected_fetch_word(lex, "ALTER"));
    return lex_expected_fetch_word(lex, object_word);
}

static status_t bison_parse_native_alter_table(core_yyscan_t yyscanner)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    OG_RETURN_IFERR(bison_rewind_native_alter(yyscanner, "TABLE"));
    OG_RETURN_IFERR(sql_parse_alter_table(stmt));
    return sql_verify_alter_table(stmt);
}

static status_t bison_parse_native_alter_database(core_yyscan_t yyscanner)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    OG_RETURN_IFERR(bison_rewind_native_alter(yyscanner, "DATABASE"));
    return sql_parse_alter_database_lead(stmt);
}

static status_t bison_set_column_aliases(sql_stmt_t *stmt, sql_table_t *table, galist_t *aliases,
    source_location_t loc)
{
    if (aliases == NULL) {
        return OG_SUCCESS;
    }

    if (table->type != SUBSELECT_AS_TABLE && table->type != WITH_AS_TABLE) {
        OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, "column alias list requires a derived table");
        return OG_ERROR;
    }

    OG_RETURN_IFERR(sql_create_temp_list(stmt, &table->column_aliases));
    for (uint32 i = 0; i < aliases->count; ++i) {
        text_t *alias = NULL;
        OG_RETURN_IFERR(cm_galist_new(table->column_aliases, sizeof(text_t), (pointer_t *)&alias));
        cm_str2text((char *)cm_galist_get(aliases, i), alias);
    }
    table->column_aliases_loc = loc;
    return OG_SUCCESS;
}

static status_t bison_prepare_withas_factor(core_yyscan_t yyscanner, char *name, sql_withas_factor_t **factor)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    sql_withas_t *withas = (sql_withas_t *)stmt->context->withas_entry;

    if (withas == NULL) {
        OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(sql_withas_t), &stmt->context->withas_entry));
        withas = (sql_withas_t *)stmt->context->withas_entry;
        OG_RETURN_IFERR(sql_create_list(stmt, &withas->withas_factors));
    }

    uint32 factor_id = withas->withas_factors->count;
    OG_RETURN_IFERR(cm_galist_new(withas->withas_factors, sizeof(sql_withas_factor_t), (void **)factor));

    (*factor)->id = factor_id;
    (*factor)->owner = NULL;
    (*factor)->prev_factor = (factor_id == 0) ? NULL :
        (sql_withas_factor_t *)cm_galist_get(withas->withas_factors, factor_id - 1);
    withas->cur_match_idx = factor_id;

    text_t user_name = { stmt->session->curr_schema, (uint32)strlen(stmt->session->curr_schema) };
    OG_RETURN_IFERR(sql_copy_name(stmt->context, &user_name, (text_t *)&(*factor)->user));

    (*factor)->name.value.str = name;
    (*factor)->name.value.len = (uint32)strlen(name);
    return OG_SUCCESS;
}

static bool32 insert_column_matches_target(const column_parse_info *column, const sql_table_t *table)
{
    if (column->owner.str != NULL && !cm_text_equal_ins(&column->owner, &table->user.value)) {
        return OG_FALSE;
    }
    return column->table.str == NULL || cm_text_equal_ins(&column->table, &table->name.value) ||
        cm_text_equal_ins(&column->table, &table->alias.value);
}

static status_t column_list_to_column_pairs(sql_stmt_t *stmt, galist_t *colname_list, sql_insert_t *insert_ctx)
{
    OG_RETURN_IFERR(sql_create_list(stmt, &insert_ctx->pairs));

    column_value_pair_t *pair = NULL;
    column_parse_info *column = NULL;
    for (uint32 i = 0; i < colname_list->count; i++) {
        column = (column_parse_info*)cm_galist_get(colname_list, i);
        if (!insert_column_matches_target(column, insert_ctx->table)) {
            OG_SRC_THROW_ERROR(column->loc, ERR_SQL_SYNTAX_ERROR, "invalid column name");
            return OG_ERROR;
        }
        OG_RETURN_IFERR(cm_galist_new(insert_ctx->pairs, sizeof(column_value_pair_t), (pointer_t *)&pair));
        pair->column_name.value = column->col_name;
    }
    return OG_SUCCESS;
}

static status_t make_type_word(core_yyscan_t yyscanner, type_word_t **type, char *str,
    galist_t *typemode, source_location_t loc)
{
    if (sql_alloc_mem(og_yyget_extra(yyscanner)->core_yy_extra.stmt->context,
        sizeof(type_word_t), (void **)type) != OG_SUCCESS) {
        return OG_ERROR;
    }
    errno_t ret = memset_s(*type, sizeof(type_word_t), 0, sizeof(type_word_t));
    knl_securec_check(ret);
    (*type)->str = str;
    (*type)->typemode = typemode;
    (*type)->loc = loc;
    return OG_SUCCESS;
}

static status_t make_type_modifiers(core_yyscan_t yyscanner, galist_t **list, int64 val, source_location_t loc)
{
    if (val < OG_MIN_INT32 || val > OG_MAX_INT32) {
        OG_SRC_THROW_ERROR(loc, ERR_TYPE_OVERFLOW, "INTEGER");
        return OG_ERROR;
    }

    expr_tree_t *expr = NULL;
    if (sql_create_int_const_expr(og_yyget_extra(yyscanner)->core_yy_extra.stmt,
        &expr, (int32)val, loc) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (sql_create_list(og_yyget_extra(yyscanner)->core_yy_extra.stmt, list) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (cm_galist_insert(*list, expr) != OG_SUCCESS) {
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static bool check_in_rows_match(galist_t *rows, uint32 cols, expr_tree_t **expr)
{
    expr_tree_t *head = (expr_tree_t*)cm_galist_get(rows, 0);
    expr_tree_t *tail = NULL;

    if (rows->count == 1 && head->next == NULL && head->root->type == EXPR_NODE_SELECT) {
        *expr = head;
        return true;
    }

    for (uint32 i = 0; i < rows->count; i++) {
        expr_tree_t *curr = (expr_tree_t*)cm_galist_get(rows, i);
        expr_tree_t *tmp = curr;
        uint32 count = 1;

        /* check each row if matched left side of in/not in */
        while (tmp->next != NULL) {
            count++;
            tmp = tmp->next;
        }
        if (count != cols) {
            return false;
        }

        if (tail != NULL) {
            tail->next = curr;
        }
        tail = tmp;
    }

    *expr = head;
    return true;
}

static void bison_set_select_node_type(select_node_t *node, select_type_t type)
{
    if (node == NULL) {
        return;
    }

    if (node->type == SELECT_NODE_QUERY) {
        if (node->query != NULL && node->query->owner != NULL) {
            node->query->owner->type = type;
        }
        return;
    }

    bison_set_select_node_type(node->left, type);
    bison_set_select_node_type(node->right, type);
}

static void bison_set_select_type(sql_select_t *select_ctx, select_type_t type)
{
    if (select_ctx == NULL) {
        return;
    }

    select_ctx->type = type;
    bison_set_select_node_type(select_ctx->root, type);
}

static void bison_report_invalid_table_alias(core_yyscan_t yyscanner, lex_location_t alias_loc,
    lex_location_t next_loc)
{
    base_yy_raw_parse_state_t *state = &og_yyget_extra(yyscanner)->raw_parse;
    source_location_t loc = next_loc.loc;

    /* Use original source offsets, including quotes and newlines, also at EOF. */
    if (state->sourcebuf != NULL && alias_loc.offset >= 0 && next_loc.offset >= alias_loc.offset &&
        (size_t)next_loc.offset <= state->sourcebuflen) {
        loc = alias_loc.loc;
        for (int pos = alias_loc.offset; pos < next_loc.offset; pos++) {
            if (state->sourcebuf[pos] == '\n') {
                loc.line++;
                loc.column = 1;
            } else {
                loc.column++;
            }
        }
    }
    OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, "invalid table alias");
}

static status_t bison_apply_table_snapshot(core_yyscan_t yyscanner, int next_token, sql_table_t *table,
    sql_snapshot_type_t type, expr_tree_t *expr, source_location_t clause_loc, source_location_t end_loc)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    base_yy_raw_parse_state_t *state = &og_yyget_extra(yyscanner)->raw_parse;

    /* A compatibility mode treats DAY/YEAR immediately after a grouped expression as an interval
     * suffix, not a bare alias. Function, CAST and partition parentheses differ. */
    if ((next_token == DAY_P || next_token == YEAR_P) && state->last_grouped_expr_close_offset >= 0 &&
        state->last_grouped_expr_close_offset == state->prev_returned_token_offset) {
        OG_SRC_THROW_ERROR(end_loc, ERR_SQL_SYNTAX_ERROR, "invalid interval expression");
        return OG_ERROR;
    }
    if (table->version.type != CURR_VERSION) {
        OG_SRC_THROW_ERROR(clause_loc, ERR_SQL_SYNTAX_ERROR, "duplicate AS OF clause");
        return OG_ERROR;
    }
#ifdef OG_RAC_ING
    if (IS_COORDINATOR && IS_APP_CONN(stmt->session)) {
        OG_SRC_THROW_ERROR(clause_loc, ERR_CAPABILITY_NOT_SUPPORT, "AS OF");
        return OG_ERROR;
    }
#endif
    OG_RETURN_IFERR(sql_verify_table_version(stmt, type, expr, end_loc));
    table->version.type = type;
    table->version.expr = expr;
    return OG_SUCCESS;
}

static status_t bison_create_pivot_clause(sql_stmt_t *stmt, source_location_t loc, pivot_type_t type,
    sql_array_t *pending_ssa, bison_pivot_clause_t **clause)
{
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(bison_pivot_clause_t), (void **)clause));
    (*clause)->pending_ssa = pending_ssa;
    return sql_create_pivot_items(stmt, &(*clause)->items, loc, type);
}

static status_t bison_apply_pivot_list(sql_stmt_t *stmt, sql_table_t *table, sql_query_t *query, galist_t *pivot_list)
{
    if (pivot_list == NULL) {
        return OG_SUCCESS;
    }

    for (uint32 i = 0; i < pivot_list->count; i++) {
        bison_pivot_clause_t *clause = (bison_pivot_clause_t *)cm_galist_get(pivot_list, i);
        OG_RETURN_IFERR(sql_create_pivot_sub_select(stmt, table, query, clause->items));
        if (clause->pending_ssa != NULL) {
            sql_table_t *pivot_table = table == NULL ? (sql_table_t *)sql_array_get(&query->tables, 0) : table;
            OG_RETURN_IFERR(attach_pending_subselects_to_query(pivot_table->select_ctx->first_query,
                clause->pending_ssa));
        }
    }
    return OG_SUCCESS;
}

static void fix_type_for_select_node(expr_tree_t *expr, select_type_t type)
{
    while (expr != NULL) {
        if (expr->root->type == EXPR_NODE_SELECT) {
            bison_set_select_type((sql_select_t *)expr->root->value.v_obj.ptr, type);
        }
        expr = expr->next;
    }
}

static void fix_type_for_compare_expr_list(expr_tree_t *expr)
{
    select_type_t type = (expr != NULL && expr->next == NULL && expr->root != NULL &&
        expr->root->type == EXPR_NODE_SELECT) ? SELECT_AS_LIST : SELECT_AS_VARIANT;
    fix_type_for_select_node(expr, type);
}

static status_t convert_expr_tree_to_galist(sql_stmt_t *stmt, expr_tree_t *expr, galist_t **list)
{
    if (sql_create_list(stmt, list) != OG_SUCCESS) {
        return OG_ERROR;
    }
    expr_tree_t *tmp = expr;
    while (tmp != NULL) {
        OG_RETURN_IFERR(cm_galist_insert(*list, tmp));
        tmp = expr->next;
        expr->next = NULL;
        expr = tmp;
    }
    return OG_SUCCESS;
}

static sql_array_t *bison_push_pending_ssa(core_yyscan_t yyscanner)
{
    sql_array_t *pending = NULL;
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (sql_alloc_mem(stmt->context, sizeof(sql_array_t), (void **)&pending) != OG_SUCCESS) {
        return NULL;
    }
    if (sql_create_array(stmt->context, pending, "SUB-SELECT", OG_MAX_SUBSELECT_EXPRS) != OG_SUCCESS) {
        return NULL;
    }
    if (SQL_SSA_PUSH(stmt, pending) != OG_SUCCESS) {
        return NULL;
    }
    return pending;
}

static void bison_pop_pending_ssa(core_yyscan_t yyscanner)
{
    SQL_SSA_POP(og_yyget_extra(yyscanner)->core_yy_extra.stmt);
}

static sql_array_t *bison_current_pending_ssa(core_yyscan_t yyscanner)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (stmt->ssa_stack.depth > 0) {
        return OGSQL_CURR_SSA(stmt);
    }
    return &og_yyget_extra(yyscanner)->core_yy_extra.ssa;
}

static void bison_finish_select_tail(core_yyscan_t yyscanner, sql_select_t *select_ctx)
{
    if (select_ctx->root->type != SELECT_NODE_QUERY) {
        return;
    }

    /* Tail subqueries extend the query's SSA so their expression IDs stay unique. */
    sql_query_t *query = select_ctx->first_query;
    for (uint32 i = 0; i < query->ssa.count; i++) {
        sql_select_t *subselect = (sql_select_t *)sql_array_get(&query->ssa, i);
        if (subselect->parent == NULL) {
            subselect->parent = query;
        }
    }
    bison_pop_pending_ssa(yyscanner);
}

static status_t attach_pending_subselects_to_query(sql_query_t *query, sql_array_t *pending)
{
    if (pending->count == 0) {
        return OG_SUCCESS;
    }

    /*
     * The bison parser reduces subselect expressions before the owning query is
     * built.  Attach them here so correlated subqueries can resolve parent
     * table aliases during verification.
     */
    for (uint32 i = 0; i < pending->count; i++) {
        sql_select_t *subselect = (sql_select_t *)sql_array_get(pending, i);
        if (subselect->parent == NULL) {
            subselect->parent = query;
        }
    }

    OG_RETURN_IFERR(sql_array_concat(&query->ssa, pending));
    sql_array_reset(pending);
    return OG_SUCCESS;
}

static bool32 bison_is_false_const_expr(expr_tree_t *expr)
{
    expr_node_t *node = (expr == NULL) ? NULL : expr->root;

    return (node != NULL && node->type == EXPR_NODE_CONST && node->value.type == OG_TYPE_BOOLEAN &&
        node->value.v_int == 0) ? OG_TRUE : OG_FALSE;
}

static expr_tree_t *bison_cond_node_to_bare_expr(cond_node_t *node)
{
    if (node == NULL || node->type != COND_NODE_COMPARE || node->cmp == NULL) {
        return NULL;
    }
    if (node->cmp->type != CMP_TYPE_NOT_EQUAL || !bison_is_false_const_expr(node->cmp->left)) {
        return NULL;
    }
    return node->cmp->right;
}

static bool32 bison_get_simple_column_name(expr_tree_t *expr, text_t **name)
{
    expr_node_t *node = (expr == NULL) ? NULL : expr->root;

    if (node == NULL || expr->chain.count != 1 || node->type != EXPR_NODE_COLUMN) {
        return OG_FALSE;
    }
    if (node->word.column.table.value.len != 0 || node->word.column.user.value.len != 0) {
        return OG_FALSE;
    }

    *name = &node->word.column.name.value;
    return OG_TRUE;
}

static bool32 bison_get_pl_attr_left_name(expr_tree_t *expr, text_t **name)
{
    expr_node_t *node = (expr == NULL) ? NULL : expr->root;
    var_address_pair_t *pair = NULL;

    if (bison_get_simple_column_name(expr, name)) {
        return cm_text_str_equal_ins(*name, "SQL");
    }

    if (node == NULL || expr->chain.count != 1 || node->type != EXPR_NODE_V_ADDR) {
        return OG_FALSE;
    }

    pair = sql_get_last_addr_pair(node);
    if (pair == NULL || pair->type != UDT_STACK_ADDR || pair->stack == NULL ||
        pair->stack->decl == NULL || pair->stack->decl->type != PLV_CUR) {
        return OG_FALSE;
    }

    *name = &pair->stack->decl->name;
    return OG_TRUE;
}

static expr_tree_t *bison_make_pl_cursor_attr_or_mod_expr(core_yyscan_t yyscanner, expr_tree_t *left,
    expr_tree_t *right, source_location_t attr_loc, source_location_t mod_loc)
{
    bool32 matched = OG_FALSE;
    expr_tree_t *expr = NULL;
    text_t *left_name = NULL;
    text_t *attr_name = NULL;
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (!bison_get_pl_attr_left_name(left, &left_name) || !bison_get_simple_column_name(right, &attr_name)) {
        return bison_make_oper_expr(yyscanner, left, right, EXPR_NODE_MOD, mod_loc);
    }
    if (sql_create_pl_attr_expr(stmt, &expr, left_name, attr_name, attr_loc, &matched) != OG_SUCCESS) {
        return NULL;
    }
    if (matched) {
        return expr;
    }

    return bison_make_oper_expr(yyscanner, left, right, EXPR_NODE_MOD, mod_loc);
}

static expr_tree_t *bison_make_oper_expr(core_yyscan_t yyscanner, expr_tree_t *left, expr_tree_t *right,
    expr_node_type_t node_type, source_location_t loc)
{
    expr_tree_t *expr = NULL;
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (left == NULL || left->root == NULL || right == NULL || right->root == NULL) {
        OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, "syntax error");
        return NULL;
    }
    if (sql_create_oper_expr(stmt, &expr, left->root, right->root, node_type, loc) != OG_SUCCESS) {
        return NULL;
    }
    return expr;
}

static cmp_type_t bison_cmpop_to_cmp_type(const char *op)
{
    if (strcmp(op, "<>") == 0) {
        return CMP_TYPE_NOT_EQUAL;
    } else if (strcmp(op, ">=") == 0) {
        return CMP_TYPE_GREAT_EQUAL;
    } else if (strcmp(op, "<=") == 0) {
        return CMP_TYPE_LESS_EQUAL;
    } else if (strcmp(op, "<=>") == 0) {
        return CMP_TYPE_NULL_CMP_OP;
    }
    return CMP_TYPE_UNKNOWN;
}

static cond_node_t *bison_make_null_cond(core_yyscan_t yyscanner, expr_tree_t *left, cmp_type_t cmp_type)
{
    cond_node_t *node = NULL;
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
        return NULL;
    }
    node->type = COND_NODE_COMPARE;
    if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
        return NULL;
    }
    node->cmp->type = cmp_type;
    node->cmp->left = left;
    fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
    return node;
}

static cond_node_t *bison_make_compare_cond(core_yyscan_t yyscanner, expr_tree_t *left, expr_tree_t *right,
    cmp_type_t cmp_type, source_location_t loc)
{
    cond_node_t *node = NULL;
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (left == NULL || right == NULL || cmp_type == CMP_TYPE_UNKNOWN) {
        OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, "syntax error");
        return NULL;
    }
    if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
        return NULL;
    }
    node->type = COND_NODE_COMPARE;
    if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
        return NULL;
    }
    node->cmp->type = cmp_type;
    node->cmp->left = left;
    node->cmp->right = right;
    fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
    fix_type_for_select_node(node->cmp->right, SELECT_AS_VARIANT);
    return node;
}

static status_t bison_make_logic_cond(core_yyscan_t yyscanner, cond_node_type_t type, cond_node_t *left,
    cond_node_t *right, cond_node_t **node)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)node));
    (*node)->type = type;
    (*node)->left = left;
    (*node)->right = right;
    return OG_SUCCESS;
}

static status_t bison_make_current_of_cond(core_yyscan_t yyscanner, lex_location_t start, name_with_owner *cursor,
    int next_token, cond_node_t **node)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    expr_tree_t *rowid = NULL;
    expr_tree_t *param = NULL;

    OG_RETURN_IFERR(sql_bison_create_cursor_rowid_param(stmt, cursor, &param));
    /* Deferred SQL replaces the whole CURRENT OF reference with ROWID = :bind. */
    OG_RETURN_IFERR(bison_set_pl_param_range(yyscanner, param, start.offset, next_token));
    OG_RETURN_IFERR(sql_create_reserved_expr(stmt, &rowid, RES_WORD_ROWID, OG_FALSE, start.loc));
    *node = bison_make_compare_cond(yyscanner, rowid, param, CMP_TYPE_EQUAL, start.loc);
    return (*node == NULL) ? OG_ERROR : OG_SUCCESS;
}

static cond_node_t *bison_make_in_list_cond(core_yyscan_t yyscanner, expr_tree_t *left, expr_tree_t *expr_list,
    cmp_type_t cmp_type)
{
    cond_node_t *node = NULL;
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (left == NULL || expr_list == NULL) {
        return NULL;
    }
    if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
        return NULL;
    }
    node->type = COND_NODE_COMPARE;
    if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
        return NULL;
    }
    node->cmp->type = cmp_type;
    node->cmp->left = left;
    node->cmp->right = expr_list;
    fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
    fix_type_for_compare_expr_list(node->cmp->right);
    return node;
}

static cond_node_t *bison_make_in_select_cond(core_yyscan_t yyscanner, expr_tree_t *left, sql_select_t *select_ctx,
    cmp_type_t cmp_type, source_location_t loc)
{
    cond_node_t *node = NULL;
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (left == NULL) {
        OG_SRC_THROW_ERROR(loc, ERR_SQL_SYNTAX_ERROR, "syntax error");
        return NULL;
    }
    if (sql_alloc_mem(stmt->context, sizeof(cond_node_t), (void **)&node) != OG_SUCCESS) {
        return NULL;
    }
    node->type = COND_NODE_COMPARE;
    if (sql_alloc_mem(stmt->context, sizeof(cmp_node_t), (void **)&node->cmp) != OG_SUCCESS) {
        return NULL;
    }
    node->cmp->type = cmp_type;
    node->cmp->left = left;
    if (sql_create_select_expr(stmt, &node->cmp->right, select_ctx, bison_current_pending_ssa(yyscanner),
        loc) != OG_SUCCESS) {
        return NULL;
    }
    fix_type_for_select_node(node->cmp->left, SELECT_AS_VARIANT);
    fix_type_for_select_node(node->cmp->right, SELECT_AS_LIST);
    return node;
}

static bool32 bison_sql_name_is_quoted(const char *scanbuf, size_t scanbuflen, int offset)
{
    if (scanbuf == NULL || offset < 0 || (size_t)offset >= scanbuflen) {
        return OG_FALSE;
    }
    if (scanbuf[offset] == '"' || scanbuf[offset] == '`') {
        return OG_TRUE;
    }
    return ((scanbuf[offset] == 'U' || scanbuf[offset] == 'u') &&
        (size_t)offset + 2 < scanbuflen && scanbuf[offset + 1] == '&' &&
        scanbuf[offset + 2] == '"') ? OG_TRUE : OG_FALSE;
}

static bool32 bison_sql_ident_char(unsigned char ch)
{
    return ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
        ch == '_' || ch == '$' || ch == '#' || ch >= 0x80) ? OG_TRUE : OG_FALSE;
}

static char *bison_alloc_sql_name(sql_stmt_t *stmt, uint32 len)
{
    char *text = NULL;

    if (stmt->pl_context == NULL) {
        if (sql_alloc_mem(stmt->context, len, (void **)&text) != OG_SUCCESS) {
            return NULL;
        }
    } else if (pl_alloc_mem(stmt->pl_context, len, (void **)&text) != OG_SUCCESS) {
        return NULL;
    }
    return text;
}

/*
 * Unquoted names follow UPPER_CASE_TABLE_NAMES. The lexer has already folded
 * IDENT, and keyword tokens carry the canonical lowercase spelling. When the
 * parameter is FALSE, recover the source bytes by token offset. Quoted names
 * keep the lexer text, which already preserves their interior spelling.
 */
static char *bison_sql_name(core_yyscan_t yyscanner, const char *parsed_name, int offset, bool32 keyword_form)
{
    const base_yy_raw_parse_state_t *state = &og_yyget_extra(yyscanner)->raw_parse;
    core_yy_extra_type *extra = &og_yyget_extra(yyscanner)->core_yy_extra;
    sql_stmt_t *stmt = extra->stmt;
    uint32 end;
    uint32 len;
    char *text = NULL;
    errno_t ret;

    if (parsed_name == NULL || stmt == NULL) {
        return NULL;
    }
    if (!IS_CASE_INSENSITIVE && !bison_sql_name_is_quoted(state->sourcebuf, state->sourcebuflen, offset)) {
        if (state->sourcebuf == NULL || offset < 0 || (size_t)offset >= state->sourcebuflen) {
            return NULL;
        }
        end = (uint32)offset;
        while (end < state->sourcebuflen && bison_sql_ident_char((unsigned char)state->sourcebuf[end])) {
            end++;
        }
        len = end - (uint32)offset;
        if (len == 0) {
            return NULL;
        }
        text = bison_alloc_sql_name(stmt, len + 1);
        if (text == NULL) {
            return NULL;
        }
        ret = memcpy_s(text, len + 1, state->sourcebuf + offset, len);
        knl_securec_check(ret);
        text[len] = '\0';
        return text;
    }
    if (!keyword_form) {
        return (char *)parsed_name;
    }

    len = (uint32)strlen(parsed_name);
    text = bison_alloc_sql_name(stmt, len + 1);
    if (text == NULL) {
        return NULL;
    }
    ret = memcpy_s(text, len + 1, parsed_name, len);
    knl_securec_check(ret);
    text[len] = '\0';
    cm_str_upper(text);
    return text;
}

/* These identifiers fold to uppercase independently of UPPER_CASE_TABLE_NAMES. */
static char *bison_sql_upper_name(core_yyscan_t yyscanner, char *parsed_name, int offset)
{
    const base_yy_raw_parse_state_t *state = &og_yyget_extra(yyscanner)->raw_parse;
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    char *name = NULL;
    uint32 len;
    errno_t ret;

    if (parsed_name == NULL || stmt == NULL) {
        return NULL;
    }
    if (IS_CASE_INSENSITIVE || bison_sql_name_is_quoted(state->sourcebuf, state->sourcebuflen, offset)) {
        return parsed_name;
    }
    len = (uint32)strlen(parsed_name);
    name = bison_alloc_sql_name(stmt, len + 1);
    if (name == NULL) {
        return NULL;
    }
    ret = memcpy_s(name, len + 1, parsed_name, len + 1);
    knl_securec_check(ret);
    cm_str_upper(name);
    return name;
}

static char *bison_copy_token_text(core_yyscan_t yyscanner, int offset)
{
    core_yy_extra_type *extra = &og_yyget_extra(yyscanner)->core_yy_extra;
    sql_stmt_t *stmt = extra->stmt;
    char *scan_end = extra->scanbuf + extra->scanbuflen;
    char *start = NULL;
    char *end = NULL;
    char *text = NULL;
    uint32 len;
    errno_t ret;

    if (offset < 0 || offset >= (int)extra->scanbuflen) {
        return NULL;
    }

    start = extra->scanbuf + offset;
    end = start;
    while (end < scan_end && *end != '\0' && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n' &&
        *end != ';' && *end != '(' && *end != ')' && *end != ',') {
        end++;
    }
    len = (uint32)(end - start);
    if (sql_alloc_mem(stmt->context, len + 1, (void **)&text) != OG_SUCCESS) {
        return NULL;
    }
    ret = memcpy_s(text, len + 1, start, len);
    knl_securec_check(ret);
    text[len] = '\0';
    return text;
}

static bool32 bison_word_at(const char *source, size_t len, uint32 pos, const char *word)
{
    uint32 word_len = (uint32)strlen(word);

    if (pos > len || word_len > len - pos) {
        return OG_FALSE;
    }
    if (pos > 0 && bison_sql_ident_char((unsigned char)source[pos - 1])) {
        return OG_FALSE;
    }
    size_t end = (size_t)pos + word_len;
    if (end < len && bison_sql_ident_char((unsigned char)source[end])) {
        return OG_FALSE;
    }

    text_t text = { (char *)source + pos, word_len };
    return cm_text_str_equal_ins(&text, word);
}

static status_t sql_bison_add_obj_priv(sql_stmt_t *stmt, galist_t *list, uint32 priv_id, source_location_t loc)
{
    knl_priv_def_t *priv_def = NULL;
    text_t priv_name;

    /* Flex can temporarily replace the comma after a privilege with a NUL. Use the parsed ID. */
    for (uint32 i = 0; i < list->count; i++) {
        priv_def = (knl_priv_def_t *)cm_galist_get(list, i);
        if (priv_def->priv_id == priv_id) {
            OG_SRC_THROW_ERROR_EX(loc, ERR_SQL_SYNTAX_ERROR, "duplicate privilege listed");
            return OG_ERROR;
        }
    }

    OG_RETURN_IFERR(knl_get_obj_priv_name(priv_id, &priv_name));
    OG_RETURN_IFERR(cm_galist_new(list, sizeof(knl_priv_def_t), (pointer_t *)&priv_def));
    OG_RETURN_IFERR(sql_copy_name(stmt->context, &priv_name, &priv_def->priv_name));
    priv_def->priv_id = priv_id;
    priv_def->priv_type = PRIV_TYPE_OBJ_PRIV;
    priv_def->start_loc = loc;
    return OG_SUCCESS;
}

static void sql_bison_sys_privilege_text(core_yyscan_t yyscanner, int start_offset, text_t *priv_name)
{
    core_yy_extra_type *extra = &og_yyget_extra(yyscanner)->core_yy_extra;
    uint32 start = (uint32)start_offset;
    uint32 end = start;

    while (end < extra->scanbuflen) {
        if (extra->scanbuf[end] == ',' ||
            bison_word_at(extra->scanbuf, extra->scanbuflen, end, "to") ||
            bison_word_at(extra->scanbuf, extra->scanbuflen, end, "from") ||
            bison_word_at(extra->scanbuf, extra->scanbuflen, end, "with")) {
            break;
        }
        end++;
    }

    priv_name->str = extra->scanbuf + start;
    priv_name->len = end - start;
    cm_trim_text(priv_name);
}

static bool32 sql_bison_lookup_role(sql_stmt_t *stmt, text_t *priv_name, char *role_buf, uint32 role_buf_len,
    uint32 *rid)
{
    text_t role_name;

    if (priv_name->len >= role_buf_len) {
        return OG_FALSE;
    }
    cm_text2str_with_upper(priv_name, role_buf, role_buf_len);

    cm_str2text(role_buf, &role_name);
    if (!knl_get_role_id(&stmt->session->knl_session, &role_name, rid)) {
        return OG_FALSE;
    }

    *priv_name = role_name;
    return OG_TRUE;
}

static status_t sql_bison_make_all_priv_list(sql_stmt_t *stmt, const char *name, source_location_t loc,
    galist_t **list)
{
    text_t priv_name;
    knl_priv_def_t *priv_def = NULL;

    OG_RETURN_IFERR(sql_create_list(stmt, list));
    OG_RETURN_IFERR(cm_galist_new(*list, sizeof(knl_priv_def_t), (pointer_t *)&priv_def));

    cm_str2text((char *)name, &priv_name);
    OG_RETURN_IFERR(sql_copy_name(stmt->context, &priv_name, &priv_def->priv_name));

    priv_def->priv_id = (uint32)ALL_PRIVILEGES;
    priv_def->priv_type = PRIV_TYPE_ALL_PRIV;
    priv_def->start_loc = loc;
    return OG_SUCCESS;
}

static void bison_keep_set_target(sql_stmt_t *stmt, expr_tree_t *expr)
{
    pl_compiler_t *compiler = (pl_compiler_t *)stmt->pl_compiler;
    if (compiler == NULL || compiler->last_line == NULL || compiler->last_line->type != LINE_SQL ||
        !((pl_line_sql_t *)compiler->last_line)->is_dynamic_sql || expr->root->type != EXPR_NODE_PARAM) {
        return;
    }
    /* SET targets name table columns even when a PL variable has the same name. */
    sql_param_mark_t *mark = (sql_param_mark_t *)cm_galist_get(stmt->context->params,
        VALUE(uint32, &expr->root->value));
    mark->offset = OG_INVALID_ID32;
}

/* Retain original spelling when PL inputs are rewritten for deferred SQL execution. */
static status_t bison_set_pl_param_range(core_yyscan_t yyscanner, expr_tree_t *expr, int offset,
    int next_token)
{
    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
    sql_stmt_t *stmt = extra->core_yy_extra.stmt;
    pl_compiler_t *compiler = (pl_compiler_t *)stmt->pl_compiler;
    base_yy_raw_parse_state_t *state = &extra->raw_parse;

    if (compiler == NULL || compiler->last_line == NULL || compiler->last_line->type != LINE_SQL ||
        !((pl_line_sql_t *)compiler->last_line)->is_dynamic_sql || expr->root->type != EXPR_NODE_PARAM) {
        return OG_SUCCESS;
    }
    if (next_token == LEX_ERROR_TOKEN) {
        return OG_ERROR;
    }
    /* With no lookahead (or EOF), the last returned token still belongs to the input. */
    int last = (next_token == YYEMPTY || next_token == 0) ?
        state->last_returned_token_offset : state->prev_returned_token_offset;
    if (offset < 0 || last < offset || (size_t)last >= state->sourcebuflen) {
        OG_SRC_THROW_ERROR(expr->loc, ERR_SQL_SYNTAX_ERROR, "invalid PL input source range");
        return OG_ERROR;
    }
    int end = last + 1;
    if ((state->sourcebuf[last] != ']' && pl_bison_raw_name_end(state, last, &end) != OG_SUCCESS) ||
        end <= offset || (size_t)end > state->sourcebuflen || end - offset > OG_MAX_UINT16) {
        OG_SRC_THROW_ERROR(expr->loc, ERR_SQL_SYNTAX_ERROR, "invalid PL input source range");
        return OG_ERROR;
    }
    sql_param_mark_t *mark = (sql_param_mark_t *)cm_galist_get(stmt->context->params,
        VALUE(uint32, &expr->root->value));
    mark->offset = (uint32)offset;
    mark->len = (uint16)(end - offset);
    return OG_SUCCESS;
}

static status_t sql_parse_table_cast_type(sql_stmt_t *stmt, expr_tree_t **expr, const name_with_owner *type_name)
{
    expr_tree_t *arg = NULL;
    if (sql_alloc_mem(stmt->context, sizeof(expr_tree_t), (void **)expr) != OG_SUCCESS) {
        return OG_ERROR;
    }
    arg = *expr;
    if (sql_alloc_mem(stmt->context, sizeof(expr_node_t), (void **)&arg->root) != OG_SUCCESS) {
        return OG_ERROR;
    }
    arg->root->value.type = OG_TYPE_TYPMODE;
    arg->root->type = EXPR_NODE_CONST;
    arg->loc = type_name->loc;
    arg->root->exec_default = OG_TRUE;
    if (type_name->owner.len == 0) {
        arg->root->word.func.name.value = type_name->name;
    } else {
        /* pl_get_type_name reads qualified collection names as name.args. */
        arg->root->word.func.name.value = type_name->owner;
        arg->root->word.func.args.value = type_name->name;
    }
    return OG_SUCCESS;
}

static inline int32 compare_int64_text(const char *str1, uint32 len1, const char *str2, uint32 len2)
{
    const text_t text1 = { (char *)str1, len1 };
    const text_t text2 = { (char *)str2, len2 };
    return cm_compare_text(&text1, &text2);
}

static status_t strGetInt64ByLen(const char *str, size_t len, int64 *value)
{
    OG_RETVALUE_IFTRUE((len > OG_MAX_INT64_PREC), OG_ERROR);

    if (len == OG_MAX_INT64_PREC) {
        int32 cmp_ret = compare_int64_text(str, len, g_pos_bigint_ceil.str, g_pos_bigint_ceil.len);
        if (cmp_ret > 0) {
            return OG_ERROR;
        } else if (cmp_ret == 0) {
            *value = OG_MAX_INT64;
            return OG_SUCCESS;
        }
    }

    *value = 0;
    for (uint32 i = 0; i < len; ++i) {
        *value = (*value) * CM_DEFAULT_DIGIT_RADIX + CM_C2D(str[i]);
    }
    return OG_SUCCESS;
}

static status_t strGetInt64(const char *str, int64 *value)
{
    return strGetInt64ByLen(str, strlen(str) - 1, value);
}

/* Align with lex_expected_fetch_seqval: the text must be an integer, values
 * beyond the int64 range are clamped to OG_MAX_INT64/OG_MIN_INT64. */
static status_t strGetSeqvalInt64(const char *str, bool32 is_neg, int64 *value)
{
    dec8_t dec;
    text_t text;

    cm_str2text((char *)str, &text);
    if (cm_text_to_dec8(&text, &dec) != OG_SUCCESS) {
        return OG_ERROR;
    }
    if (!cm_dec8_is_integer(&dec)) {
        OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "sequence value must be a bigint");
        return OG_ERROR;
    }
    if (is_neg) {
        cm_dec8_negate(&dec);
    }
    (void)cm_dec8_to_int64_range(&dec, value, ROUND_TRUNC);
    return OG_SUCCESS;
}

static interval_unit_t get_interval_unit(interval_unit_order_t order)
{
    const interval_unit_t itvl_uints[] = { IU_YEAR, IU_MONTH, IU_DAY, IU_HOUR, IU_MINUTE, IU_SECOND };
    if (order < (sizeof(itvl_uints) / sizeof(interval_unit_t))) {
        return itvl_uints[order];
    } else {
        return IU_NONE;
    }
}

static char* ds_unit_to_str(interval_unit_order_t order)
{
    switch (order) {
        case IUO_DAY:
            return "DAY";
        case IUO_HOUR:
            return "HOUR";
        case IUO_MINUTE:
            return "MINUTE";
        default:
            return "UNKNOWN";
    }
}

static interval_unit_t generate_interval_unit(interval_unit_order_t from, interval_unit_order_t to)
{
    const interval_unit_t itvl_uints[] = { IU_YEAR, IU_MONTH, IU_DAY, IU_HOUR, IU_MINUTE, IU_SECOND };
    const uint32 itvl_uints_size = sizeof(itvl_uints) / sizeof(interval_unit_t);
    if (from >= itvl_uints_size || to >= itvl_uints_size) {
        return IU_NONE;
    }

    interval_unit_t itvl_fmt = IU_NONE;
    for (uint32 i = from + 1; i <= to; ++i) {
        itvl_fmt |= itvl_uints[i];
    }
    return itvl_fmt;
}

static bool32 pl_bison_is_blank_before_slash(const char *scanbuf, int offset)
{
    int pos = offset - 1;

    while (pos >= 0 && (scanbuf[pos] == ' ' || scanbuf[pos] == '\t' || scanbuf[pos] == '\r')) {
        pos--;
    }
    return (pos < 0 || scanbuf[pos] == '\n') ? OG_TRUE : OG_FALSE;
}

static bool32 pl_bison_is_blank_after_slash(const char *scanbuf, size_t scanbuflen, int offset)
{
    size_t pos;

    if (offset < 0) {
        return OG_FALSE;
    }

    pos = (size_t)offset + 1;
    while (pos < scanbuflen && (scanbuf[pos] == ' ' || scanbuf[pos] == '\t' || scanbuf[pos] == '\r')) {
        pos++;
    }
    return (pos >= scanbuflen || scanbuf[pos] == '\n' || scanbuf[pos] == '\0') ? OG_TRUE : OG_FALSE;
}

static bool32 pl_bison_is_body_terminator_slash(const char *scanbuf, size_t scanbuflen, int offset)
{
    if (scanbuf == NULL || offset < 0 || (size_t)offset >= scanbuflen) {
        return OG_FALSE;
    }

    return (pl_bison_is_blank_before_slash(scanbuf, offset) &&
        pl_bison_is_blank_after_slash(scanbuf, scanbuflen, offset)) ? OG_TRUE : OG_FALSE;
}

static status_t sql_bison_copy_cstr_if_present(sql_stmt_t *stmt, char *src, text_t *dst)
{
    text_t src_text;

    if (src == NULL) {
        dst->str = NULL;
        dst->len = 0;
        return OG_SUCCESS;
    }

    cm_str2text(src, &src_text);
    return sql_copy_text(stmt->context, &src_text, dst);
}

static status_t sql_bison_copy_text_if_present(sql_stmt_t *stmt, text_t *src, text_t *dst)
{
    if (src->str == NULL) {
        dst->str = NULL;
        dst->len = 0;
        return OG_SUCCESS;
    }

    return sql_copy_text(stmt->context, src, dst);
}

static text_t *pl_prepend_body_start(core_yyscan_t yyscanner, text_t *body, int start_offset, source_location_t loc)
{
    sql_text_t *body_src = (sql_text_t *)body;
    char *start = og_yyget_extra(yyscanner)->core_yy_extra.scanbuf + start_offset;
    char *end = body_src->value.str + body_src->value.len;

    body_src->value.str = start;
    body_src->value.len = (uint32)(end - start);
    pl_trim_statement_terminator(&body_src->value);
    body_src->loc = loc;
    return (text_t *)body_src;
}

static text_t *pl_prepend_body_start_keep_semicolon(core_yyscan_t yyscanner, text_t *body, int start_offset,
    source_location_t loc)
{
    core_yy_extra_type *extra = &og_yyget_extra(yyscanner)->core_yy_extra;
    sql_stmt_t *stmt = extra->stmt;
    sql_text_t *body_src = (sql_text_t *)body;
    char *scan_end = extra->scanbuf + extra->scanbuflen;
    char *start = extra->scanbuf + start_offset;
    char *end = body_src->value.str + body_src->value.len;
    char *buffer = NULL;
    uint32 alloc_len;
    errno_t ret;

    while (end < scan_end && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')) {
        end++;
    }
    if (end < scan_end && *end == ';') {
        end++;
    }

    body_src->value.str = start;
    body_src->value.len = (uint32)(end - start);
    cm_trim_text(&body_src->value);
    if (body_src->value.len == 0 || body_src->value.str[body_src->value.len - 1] == ';') {
        body_src->loc = loc;
        return (text_t *)body_src;
    }

    alloc_len = body_src->value.len + 2;
    if (sql_alloc_mem(stmt->context, alloc_len, (void **)&buffer) != OG_SUCCESS) {
        return NULL;
    }
    ret = memcpy_s(buffer, alloc_len, body_src->value.str, body_src->value.len);
    knl_securec_check(ret);
    buffer[body_src->value.len] = ';';
    buffer[body_src->value.len + 1] = '\0';
    body_src->value.str = buffer;
    body_src->value.len++;
    body_src->loc = loc;
    return (text_t *)body_src;
}

static void pl_trim_statement_terminator(text_t *text)
{
    cm_trim_text(text);
    if (text->len > 0 && text->str[text->len - 1] == '/') {
        text->len--;
        cm_trim_text(text);
    }
    if (text->len > 0 && text->str[text->len - 1] == ';') {
        text->len--;
        cm_trim_text(text);
    }
}

static text_t *pl_wrap_statement_body(core_yyscan_t yyscanner, text_t *stmt_src)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    sql_text_t *src = (sql_text_t *)stmt_src;
    sql_text_t *body = NULL;
    char *buffer = NULL;
    text_t stmt_text = src->value;
    uint32 buf_len;

    pl_trim_statement_terminator(&stmt_text);
    buf_len = (uint32)strlen("begin\n") + stmt_text.len + (uint32)strlen(";\nend;");
    if (sql_stack_alloc(stmt, sizeof(sql_text_t), (void **)&body) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)sizeof(sql_text_t), "PL statement body");
        return NULL;
    }
    if (sql_stack_alloc(stmt, buf_len + 1, (void **)&buffer) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)(buf_len + 1), "PL statement body");
        return NULL;
    }

    body->value.str = buffer;
    body->value.len = 0;
    cm_concat_string(&body->value, buf_len + 1, "begin\n");
    cm_concat_text(&body->value, buf_len + 1, &stmt_text);
    cm_concat_string(&body->value, buf_len + 1, ";\nend;");
    body->loc = src->loc;
    body->implicit = OG_FALSE;
    return (text_t *)body;
}

static status_t pl_compile_anonymous_body(core_yyscan_t yyscanner, text_t *body)
{
    return sql_parse_bison_anonymous_directly(og_yyget_extra(yyscanner)->core_yy_extra.stmt, (sql_text_t *)body);
}

static status_t pl_compile_stored_body_source(core_yyscan_t yyscanner, text_t *body, int start_offset,
    source_location_t loc, bool32 has_program_body)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    text_t program_body;
    text_t *program_body_ptr = NULL;
    text_t *stored_body = NULL;
    pl_entity_t *entity = NULL;

    if (stmt->pl_context == NULL) {
        return OG_ERROR;
    }

    if (has_program_body) {
        program_body = *body;
        program_body_ptr = &program_body;
    }
    entity = (pl_entity_t *)stmt->pl_context;
    if (entity->pl_type == PL_TYPE_SPEC || entity->pl_type == PL_TYPE_BODY) {
        stored_body = pl_prepend_body_start_keep_semicolon(yyscanner, body, start_offset, loc);
    } else {
        stored_body = pl_prepend_body_start(yyscanner, body, start_offset, loc);
    }
    if (stored_body == NULL) {
        return OG_ERROR;
    }
    return pl_bison_compile_stored_body_source(stmt, program_body_ptr, stored_body);
}

static status_t pl_compile_stored_trigger_body_source(core_yyscan_t yyscanner,
    pl_bison_trigger_def_t *trigger_def)
{
    return pl_bison_compile_stored_trigger_body_source(
        og_yyget_extra(yyscanner)->core_yy_extra.stmt, trigger_def);
}

static void pl_bison_begin_object_name(core_yyscan_t yyscanner, base_yy_pl_name_suffix_t suffix)
{
    base_yy_raw_parse_state_t *state = &og_yyget_extra(yyscanner)->raw_parse;
    state->pl_object_name_mode = OG_TRUE;
    state->pl_object_name_part_complete = OG_FALSE;
    state->pl_object_name_suffix = suffix;
}

static bool32 pl_bison_is_identifier_char(char ch)
{
    uint8 uch = (uint8)ch;
    return (uch >= 0x80 || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
        (ch >= '0' && ch <= '9') || ch == '_' || ch == '$' || ch == '#');
}

static status_t pl_bison_raw_quoted_name_end(const char *source, size_t source_len, size_t quote_offset,
    char quote, size_t *end_offset)
{
    size_t pos = quote_offset + 1;

    while (pos < source_len) {
        if (source[pos] != quote) {
            pos++;
            continue;
        }
        if (quote == '"' && pos + 1 < source_len && source[pos + 1] == quote) {
            pos += 2;
            continue;
        }
        *end_offset = pos + 1;
        return OG_SUCCESS;
    }
    return OG_ERROR;
}

static bool32 pl_bison_is_scanner_whitespace(char ch)
{
    return (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f');
}

static size_t pl_bison_skip_scanner_whitespace(const char *source, size_t source_len, size_t pos)
{
    for (;;) {
        while (pos < source_len && pl_bison_is_scanner_whitespace(source[pos])) {
            pos++;
        }
        if (pos + 1 >= source_len || source[pos] != '-' || source[pos + 1] != '-') {
            return pos;
        }
        pos += 2;
        while (pos < source_len && source[pos] != '\n' && source[pos] != '\r') {
            pos++;
        }
    }
}

static void pl_bison_raw_unicode_name_end(const char *source, size_t source_len, size_t *end_offset)
{
    const char *uescape = "UESCAPE";
    size_t pos = *end_offset;
    size_t keyword_pos;

    pos = pl_bison_skip_scanner_whitespace(source, source_len, pos);
    keyword_pos = pos;
    if (source_len - keyword_pos < strlen(uescape) ||
        cm_strcmpni(source + keyword_pos, uescape, strlen(uescape)) != 0) {
        return;
    }

    pos += strlen(uescape);
    pos = pl_bison_skip_scanner_whitespace(source, source_len, pos);
    if (source_len - pos >= 3 && source[pos] == '\'' && source[pos + 1] != '\'' && source[pos + 2] == '\'') {
        *end_offset = pos + 3;
    }
}

static status_t pl_bison_raw_name_end(const base_yy_raw_parse_state_t *state, int name_offset, int *end_offset)
{
    const char *source = state->sourcebuf;
    size_t source_len = state->sourcebuflen;
    size_t pos;
    bool32 is_unicode_name = OG_FALSE;

    if (name_offset < 0 || (size_t)name_offset >= source_len) {
        return OG_ERROR;
    }

    pos = (size_t)name_offset;
    if (source[pos] == '"' || source[pos] == '`') {
        if (pl_bison_raw_quoted_name_end(source, source_len, pos, source[pos], &pos) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else if (pos + 2 < source_len && (source[pos] == 'U' || source[pos] == 'u') &&
        source[pos + 1] == '&' && source[pos + 2] == '"') {
        is_unicode_name = OG_TRUE;
        if (pl_bison_raw_quoted_name_end(source, source_len, pos + 2, '"', &pos) != OG_SUCCESS) {
            return OG_ERROR;
        }
    } else {
        while (pos < source_len && pl_bison_is_identifier_char(source[pos])) {
            pos++;
        }
    }

    if (pos == (size_t)name_offset) {
        return OG_ERROR;
    }
    if (is_unicode_name) {
        pl_bison_raw_unicode_name_end(source, source_len, &pos);
    }
    if (pos > INT_MAX) {
        return OG_ERROR;
    }
    *end_offset = (int)pos;
    return OG_SUCCESS;
}

static status_t pl_bison_object_name_end(core_yyscan_t yyscanner, int name_offset, int *end_offset)
{
    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
    if (pl_bison_raw_name_end(&extra->raw_parse, name_offset, end_offset) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "invalid PLSQL object name");
        return OG_ERROR;
    }
    return OG_SUCCESS;
}

static status_t pl_bison_validate_object_name(core_yyscan_t yyscanner, int name_offset, source_location_t loc)
{
    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
    const base_yy_raw_parse_state_t *state = &extra->raw_parse;

    if (name_offset < 0 || (size_t)name_offset >= state->sourcebuflen) {
        OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "invalid PLSQL object name");
        return OG_ERROR;
    }

    for (size_t pos = (size_t)name_offset; pos < state->sourcebuflen; pos++) {
        uint8 ch = (uint8)state->sourcebuf[pos];
        if (ch <= ' ' || ch == '(' || ch == ';' || ch == ',') {
            return OG_SUCCESS;
        }
        if (CM_IS_QUOTE_CHAR(ch) || ch == '$') {
            continue;
        }
        if (is_nonnaming_char(ch)) {
            OG_SRC_THROW_ERROR_EX(loc, ERR_PL_SYNTAX_ERROR_FMT,
                "Can not using this special char '%c' as object name", ch);
            return OG_ERROR;
        }
    }
    return OG_SUCCESS;
}

static bool32 pl_bison_object_name_is_quoted(const base_yy_raw_parse_state_t *state, int offset)
{
    if (offset < 0 || (size_t)offset >= state->sourcebuflen) {
        return OG_FALSE;
    }
    return (state->sourcebuf[offset] == '"' || state->sourcebuf[offset] == '`' ||
        ((state->sourcebuf[offset] == 'U' || state->sourcebuf[offset] == 'u') &&
        (size_t)offset + 2 < state->sourcebuflen && state->sourcebuf[offset + 1] == '&' &&
        state->sourcebuf[offset + 2] == '"'));
}

static status_t pl_bison_make_object_name_part(core_yyscan_t yyscanner, char *parsed_name, int offset,
    text_t *name, bool32 *sensitive, int *end_offset)
{
    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
    const base_yy_raw_parse_state_t *state = &extra->raw_parse;
    bool32 quoted;
    int raw_end;

    if (parsed_name == NULL || offset < 0) {
        OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "invalid PLSQL object name");
        return OG_ERROR;
    }
    OG_RETURN_IFERR(pl_bison_object_name_end(yyscanner, offset, &raw_end));
    quoted = pl_bison_object_name_is_quoted(state, offset);
    if (!quoted && !IS_CASE_INSENSITIVE) {
        name->str = (char *)state->sourcebuf + offset;
        name->len = (uint32)(raw_end - offset);
    } else {
        cm_str2text(parsed_name, name);
    }
    *sensitive = (quoted || !IS_CASE_INSENSITIVE);
    if (end_offset != NULL) {
        *end_offset = raw_end;
    }
    return OG_SUCCESS;
}

static status_t pl_bison_preserve_type_name(core_yyscan_t yyscanner, type_word_t *type, int name_offset)
{
    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
    sql_stmt_t *stmt = extra->core_yy_extra.stmt;
    text_t name;
    char *stored_name = NULL;

    OG_RETURN_IFERR(pl_bison_make_object_name_part(yyscanner, type->str, name_offset, &name,
        &type->name_sensitive, NULL));
    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, name.len + 1, (void **)&stored_name));
    if (name.len > 0) {
        errno_t ret = memcpy_s(stored_name, name.len + 1, name.str, name.len);
        knl_securec_check(ret);
    }
    stored_name[name.len] = '\0';
    type->str = stored_name;
    type->name_sensitive_set = OG_TRUE;
    return OG_SUCCESS;
}

static status_t pl_bison_make_raw_object_name(core_yyscan_t yyscanner, char *owner, char *name, int owner_offset,
    int name_offset, name_with_owner **object_name)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    bool32 ignored_sensitive;

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(name_with_owner), (void **)object_name));
    (*object_name)->loc = bison_source_map_location(&og_yyget_extra(yyscanner)->core_yy_extra.source_map,
        (uint32)(owner == NULL ? name_offset : owner_offset));
    if (owner == NULL) {
        (*object_name)->owner = CM_NULL_TEXT;
    } else {
        OG_RETURN_IFERR(pl_bison_make_object_name_part(yyscanner, owner, owner_offset, &(*object_name)->owner,
            &ignored_sensitive, NULL));
    }
    return pl_bison_make_object_name_part(yyscanner, name, name_offset, &(*object_name)->name,
        &ignored_sensitive, NULL);
}

static status_t pl_bison_make_object_name(core_yyscan_t yyscanner, char *owner, char *name, int owner_offset,
    int name_offset, source_location_t loc, name_with_owner **object_name)
{
    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
    base_yy_raw_parse_state_t *state = &extra->raw_parse;
    sql_stmt_t *stmt = extra->core_yy_extra.stmt;
    bool32 ignored_sensitive;

    OG_RETURN_IFERR(pl_bison_validate_object_name(yyscanner, owner == NULL ? name_offset : owner_offset, loc));

    OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(name_with_owner), (void **)object_name));
    (*object_name)->loc = bison_source_map_location(&og_yyget_extra(yyscanner)->core_yy_extra.source_map,
        (uint32)(owner == NULL ? name_offset : owner_offset));
    if (owner == NULL) {
        (*object_name)->owner = CM_NULL_TEXT;
    } else {
        OG_RETURN_IFERR(pl_bison_make_object_name_part(yyscanner, owner, owner_offset, &(*object_name)->owner,
            &ignored_sensitive, NULL));
    }
    return pl_bison_make_object_name_part(yyscanner, name, name_offset, &(*object_name)->name,
        &state->pl_object_name_sensitive, &state->pl_object_name_end);
}

static status_t pl_bison_source_from_offset(core_yyscan_t yyscanner, int source_offset, text_t *source)
{
    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
    const base_yy_raw_parse_state_t *state = &extra->raw_parse;

    if (source_offset < 0 || (size_t)source_offset > state->sourcebuflen) {
        OG_THROW_ERROR(ERR_SQL_SYNTAX_ERROR, "invalid PLSQL source offset");
        return OG_ERROR;
    }

    source->str = (char *)state->sourcebuf + source_offset;
    source->len = (uint32)(state->sourcebuflen - (size_t)source_offset);
    return OG_SUCCESS;
}

static status_t pl_bison_finish_create_source(core_yyscan_t yyscanner, int source_offset, text_t *source)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    stmt->bison_pl_create_pending = OG_FALSE;
    return pl_bison_source_from_offset(yyscanner, source_offset, source);
}

static status_t pl_bison_prepare_create_source(core_yyscan_t yyscanner, bool32 replace, bool32 if_not_exists,
    name_with_owner *object_name, uint32 type, bool32 force, int source_offset)
{
    text_t source;
    base_yy_extra_type *extra = og_yyget_extra(yyscanner);
    const base_yy_raw_parse_state_t *state = &extra->raw_parse;

    OG_RETURN_IFERR(pl_bison_source_from_offset(yyscanner, source_offset, &source));
    return pl_bison_prepare_create(extra->core_yy_extra.stmt, replace, if_not_exists, object_name,
        state->pl_object_name_sensitive, type, force, &source);
}

static status_t pl_bison_append_trigger_column(core_yyscan_t yyscanner, galist_t **columns, char *name,
    int name_offset, source_location_t loc)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    pl_bison_trigger_column_t *column = NULL;
    text_t column_name;
    bool32 sensitive;

    OG_RETURN_IFERR(pl_bison_make_object_name_part(yyscanner, name, name_offset, &column_name, &sensitive, NULL));

    if (*columns == NULL) {
        OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(galist_t), (void **)columns));
        cm_galist_init(*columns, stmt->context, sql_alloc_mem);
    }

    for (uint32 i = 0; i < (*columns)->count; i++) {
        pl_bison_trigger_column_t *existing = (pl_bison_trigger_column_t *)cm_galist_get(*columns, i);
        bool32 duplicate = sensitive ? cm_text_str_equal(&column_name, existing->column.col_name) :
            cm_text_str_equal_ins(&column_name, existing->column.col_name);
        if (duplicate) {
            OG_SRC_THROW_ERROR(loc, ERR_PL_DUP_OBJ_FMT, name);
            return OG_ERROR;
        }
    }

    OG_RETURN_IFERR(cm_galist_new(*columns, sizeof(pl_bison_trigger_column_t), (void **)&column));
    column->column.loc = loc;
    column->sensitive = sensitive;
    OG_RETURN_IFERR(cm_text2str(&column_name, column->column.col_name, OG_NAME_BUFFER_SIZE));
    return OG_SUCCESS;
}

static pl_bison_trigger_events_t *pl_bison_make_trigger_events(core_yyscan_t yyscanner, uint16 event,
    galist_t *columns)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    pl_bison_trigger_events_t *events = NULL;

    if (sql_alloc_mem(stmt->context, sizeof(pl_bison_trigger_events_t), (void **)&events) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)sizeof(pl_bison_trigger_events_t), "trigger events");
        return NULL;
    }
    events->events = event;
    events->columns = columns;
    return events;
}

static status_t pl_bison_copy_trigger_columns(sql_stmt_t *stmt, galist_t **dest, galist_t *src)
{
    if (*dest == NULL) {
        OG_RETURN_IFERR(sql_alloc_mem(stmt->context, sizeof(galist_t), (void **)dest));
        cm_galist_init(*dest, stmt->context, sql_alloc_mem);
    }

    if (src == NULL) {
        return OG_SUCCESS;
    }

    for (uint32 i = 0; i < src->count; i++) {
        pl_bison_trigger_column_t *src_column = (pl_bison_trigger_column_t *)cm_galist_get(src, i);
        pl_bison_trigger_column_t *dest_column = NULL;
        text_t column_name;

        cm_str2text(src_column->column.col_name, &column_name);
        for (uint32 j = 0; j < (*dest)->count; j++) {
            pl_bison_trigger_column_t *existing = (pl_bison_trigger_column_t *)cm_galist_get(*dest, j);
            bool32 duplicate = src_column->sensitive ?
                cm_text_str_equal(&column_name, existing->column.col_name) :
                cm_text_str_equal_ins(&column_name, existing->column.col_name);
            if (duplicate) {
                OG_SRC_THROW_ERROR(src_column->column.loc, ERR_PL_DUP_OBJ_FMT, src_column->column.col_name);
                return OG_ERROR;
            }
        }

        OG_RETURN_IFERR(cm_galist_new(*dest, sizeof(pl_bison_trigger_column_t), (void **)&dest_column));
        *dest_column = *src_column;
    }
    return OG_SUCCESS;
}

static pl_bison_trigger_events_t *pl_bison_merge_trigger_events(core_yyscan_t yyscanner,
    pl_bison_trigger_events_t *left, pl_bison_trigger_events_t *right)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;

    if (left == NULL || right == NULL) {
        return NULL;
    }
    if (pl_bison_copy_trigger_columns(stmt, &left->columns, right->columns) != OG_SUCCESS) {
        return NULL;
    }
    left->events |= right->events;
    return left;
}

static trigger_type_t pl_bison_apply_trigger_row(trigger_type_t type, bool32 for_each_row, source_location_t loc)
{
    if (!for_each_row) {
        return type;
    }

    if (type == TRIG_AFTER_STATEMENT) {
        type = TRIG_AFTER_EACH_ROW;
    } else if (type == TRIG_BEFORE_STATEMENT) {
        type = TRIG_BEFORE_EACH_ROW;
    } else if (type != TRIG_INSTEAD_OF) {
        OG_SRC_THROW_ERROR(loc, ERR_PL_SYNTAX_ERROR_FMT, "'FOR EACH ROW' only support 'AFTER' or 'BEFORE'");
        return type;
    }

#ifdef OG_RAC_ING
    if (IS_COORDINATOR) {
        OG_SRC_THROW_ERROR(loc, ERR_CAPABILITY_NOT_SUPPORT, "'FOR EACH ROW' on coordinator is");
    }
#endif
    return type;
}

static pl_bison_trigger_def_t *pl_bison_make_trigger_def(core_yyscan_t yyscanner, trigger_type_t type,
    pl_bison_trigger_events_t *events, name_with_owner *table_name, bool32 for_each_row, text_t *body,
    source_location_t trigger_loc, source_location_t table_loc, source_location_t action_loc)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    pl_bison_trigger_def_t *trigger_def = NULL;
    trigger_type_t actual_type = pl_bison_apply_trigger_row(type, for_each_row, trigger_loc);

    if (events == NULL) {
        return NULL;
    }
    if (cm_get_error_code() != 0) {
        return NULL;
    }
    if (sql_alloc_mem(stmt->context, sizeof(pl_bison_trigger_def_t), (void **)&trigger_def) != OG_SUCCESS) {
        OG_THROW_ERROR(ERR_ALLOC_MEMORY, (uint64)sizeof(pl_bison_trigger_def_t), "trigger definition");
        return NULL;
    }

    trigger_def->type = actual_type;
    trigger_def->events = events->events;
    trigger_def->columns = events->columns;
    trigger_def->table_name = table_name;
    trigger_def->body = body;
    trigger_def->trigger_loc = trigger_loc;
    trigger_def->table_loc = table_loc;
    trigger_def->action_loc = action_loc;
    return trigger_def;
}

static pl_bison_program_body_t *pl_bison_make_program_body(core_yyscan_t yyscanner, text_t *body,
    pl_bison_language_def_t *language)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    pl_bison_program_body_t *program_body = NULL;

    if (body == NULL || sql_alloc_mem(stmt->context, sizeof(pl_bison_program_body_t),
        (void **)&program_body) != OG_SUCCESS) {
        return NULL;
    }
    program_body->body = body;
    program_body->language = language;
    return program_body;
}

static pl_bison_language_def_t *pl_bison_make_language_def(core_yyscan_t yyscanner, char *func_name,
    name_with_owner *library)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    pl_bison_language_def_t *language = NULL;
    errno_t ret;

    if (func_name == NULL || library == NULL || sql_alloc_mem(stmt->context, sizeof(pl_bison_language_def_t),
        (void **)&language) != OG_SUCCESS) {
        return NULL;
    }
    ret = memset_s(language, sizeof(pl_bison_language_def_t), 0, sizeof(pl_bison_language_def_t));
    knl_securec_check(ret);
    cm_str2text(func_name, &language->func_name);
    language->lib_user = library->owner;
    language->lib_name = library->name;
    language->syntax_valid = OG_TRUE;
    return language;
}

static pl_bison_language_def_t *pl_bison_make_invalid_language_def(core_yyscan_t yyscanner,
    source_location_t error_loc)
{
    sql_stmt_t *stmt = og_yyget_extra(yyscanner)->core_yy_extra.stmt;
    pl_bison_language_def_t *language = NULL;
    errno_t ret;

    if (sql_alloc_mem(stmt->context, sizeof(pl_bison_language_def_t), (void **)&language) != OG_SUCCESS) {
        return NULL;
    }
    ret = memset_s(language, sizeof(pl_bison_language_def_t), 0, sizeof(pl_bison_language_def_t));
    knl_securec_check(ret);
    language->syntax_error_loc = error_loc;
    language->syntax_valid = OG_FALSE;
    return language;
}

static status_t process_alter_index_action(sql_stmt_t *stmt, alter_index_action_t *alter_idx_act, knl_alindex_def_t *def)
 	{
	    def->type = alter_idx_act->type;

        switch (alter_idx_act->type) {
            case ALINDEX_TYPE_UNUSABLE:
            case ALINDEX_TYPE_COALESCE:
                break;

            case ALINDEX_TYPE_INITRANS:
                if (alter_idx_act->idx_def.initrans <= 0 || alter_idx_act->idx_def.initrans > OG_MAX_TRANS) {
                    OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "%s must between 1 and %d", "initrans", OG_MAX_TRANS);
                    return OG_ERROR;
                }
                def->idx_def.initrans = alter_idx_act->idx_def.initrans;
                break;

            case ALINDEX_TYPE_RENAME:
                if (alter_idx_act->user.str != NULL && cm_compare_text(&alter_idx_act->user, &def->user) != 0) {
                    OG_THROW_ERROR_EX(ERR_SQL_SYNTAX_ERROR, "%s expected", T2S(&def->user));
                    return OG_ERROR;
                }
                def->idx_def.new_name = alter_idx_act->idx_def.new_name;
                break;

            case ALINDEX_TYPE_REBUILD:
            case ALINDEX_TYPE_REBUILD_PART:
            case ALINDEX_TYPE_REBUILD_SUBPART:
                def->rebuild = alter_idx_act->rebuild;
                break;

            case ALINDEX_TYPE_MODIFY_PART:
            case ALINDEX_TYPE_MODIFY_SUBPART:
                def->mod_idxpart = alter_idx_act->mod_idxpart;
                break;

            default:
                return OG_ERROR;
        }
        return OG_SUCCESS;
 	}

/*
 * Must undefine this stuff before including scan.c, since it has different
 * definitions for these macros.
 */
#undef yyerror
#undef yylval
#undef yylloc
#undef yylex

#define SCANINC

/* Please note that the following line will be replaced with the contents of given file name even if with starting with a comment */
/*$$include "gram-dialect-epilogue.y.c"*/

#ifdef SCANINC
#include "scan.inc"
#endif

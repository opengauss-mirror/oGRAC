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

/* -------------------------------------------------------------------------
 *
 * scanner.h
 *		API for the core scanner (flex machine)
 *
 * The core scanner is also used by PL/pgsql, so we provide a public API
 * for it.	However, the rest of the backend is only expected to use the
 * higher-level API provided by parser.h.
 *
 *
 * Portions Copyright (c) 1996-2012, PostgreSQL Global Development Group
 * Portions Copyright (c) 1994, Regents of the University of California
 *
 * pkg/src/ogsql/parser/scanner.h
 *
 * -------------------------------------------------------------------------
 */

#ifndef SCANNER_H
#define SCANNER_H

#include "ogsql_stmt.h"
#include "keywords.h"
#include "ogsql_cond.h"
#include "sysdba_defs.h"
#include "db_defs.h"

/*
 * The scanner returns extra data about scanned tokens in this union type.
 * Note that this is a subset of the fields used in YYSTYPE of the bison
 * parsers built atop the scanner.
 */
typedef union core_YYSTYPE {
    int ival;            /* for integer literals */
    int64 ival64;        /* for bigint literals */
    char* str;           /* for identifiers and non-integer literals */
    const char* keyword; /* canonical spelling of keywords */
} core_YYSTYPE;

typedef struct st_lex_locataion {
    source_location_t loc;
    int offset;
} lex_location_t;

/*
 * offset always indexes the current scanner input, including internal grammar
 * prefixes. loc identifies the corresponding byte in the user's source. Keep
 * both together when propagating the first-token location of a construct.
 */
#define YYLTYPE lex_location_t

typedef struct st_bison_source_edit {
    /* Half-open body offsets, excluding the map's synthetic prefix. */
    uint32 generated_start;
    uint32 generated_end;
    uint32 source_start;
    uint32 source_end;
} bison_source_edit_t;

/* Borrowed source text and ordered replacement ranges, private to Bison.
 * The source and parent maps must outlive every scope referring to this map.
 */
typedef struct st_bison_source_map {
    text_t source;
    source_location_t origin;
    struct st_bison_source_map *parent;
    uint32 parent_offset;
    uint32 prefix_len;
    uint32 body_len; /* Generated body length; source.len remains the original length. */
    galist_t edits;

    uint32 edit_index;
    uint32 edit_generated_offset;
    uint32 edit_source_offset;
    uint32 last_generated_offset;
    uint32 cached_offset;
    uint64 cached_line;
    uint64 cached_column;
    bool8 multi_line;
} bison_source_map_t;

typedef struct st_bison_source_scope {
    struct st_bison_source_scope *previous;
    sql_stmt_t *stmt;
    text_t text;
    bison_source_map_t *map;
} bison_source_scope_t;

void bison_source_map_init(bison_source_map_t *map, sql_stmt_t *stmt, const text_t *source,
    source_location_t fallback);
void bison_source_scope_enter(bison_source_scope_t *scope, sql_stmt_t *stmt, const text_t *generated,
    bison_source_map_t *map);
void bison_source_scope_leave(bison_source_scope_t *scope);
source_location_t bison_source_map_location(bison_source_map_t *map, uint32 generated_offset);

#define DELIMITER_LENGTH 16

/*
 * Another important component of the scanner's API is the token code numbers.
 * However, those are not defined in this file, because bison insists on
 * defining them for itself.  The token codes used by the core scanner are
 * the ASCII characters plus these:
 *	%token <str>	IDENT FCONST SCONST BCONST XCONST Op
 *	%token <ival>	ICONST PARAM
 *	%token <ival64>	I64CONST
 *	%token			TYPECAST DOT_DOT COLON_EQUALS PARA_EQUALS
 * The above token definitions *must* be the first ones declared in any
 * bison parser built atop this scanner, so that they will have consistent
 * numbers assigned to them (specifically, IDENT = 258 and so on).
 */

/*
 * The YY_EXTRA data that a flex scanner allows us to pass around.
 * Private state needed by the core scanner goes here.	Note that the actual
 * yy_extra struct may be larger and have this as its first component, thus
 * allowing the calling parser to keep some fields of its own in YY_EXTRA.
 */
typedef struct core_yy_extra_type {
    /*
     * The string the scanner is physically scanning.  We keep this mainly so
     * that we can cheaply compute the offset of the current token (yytext).
     */
    char* scanbuf;
    size_t scanbuflen;
    bool8 scanbuf_malloced;
    /* A fatal lexer diagnostic has already been reported for this scan. */
    bool32 lex_failed;
    bison_source_map_t source_map;
    bison_source_scope_t source_scope;

    sql_array_t ssa; /* for sub-selects */
    bool32 in_limit_expr; /* A LIMIT/OFFSET/FETCH parameter cannot contain a SELECT. */
    sql_stmt_t *stmt;
    object_stack_t withas_stack;
    sql_withas_factor_t *pending_prev_cte;
    char *origin_str;

    /*
     * The keyword list to use.
     */
    const ScanKeywordList *keywordlist;
    const uint16 *keyword_tokens;

    /*
     * literalbuf is used to accumulate literal values when multiple rules are
     * needed to parse a single literal.  Call startlit() to reset buffer to
     * empty, addlit() to add text.  NOTE: the string in literalbuf is NOT
     * necessarily null-terminated, but there always IS room to add a trailing
     * null at offset literallen.  We store a null only when we need it.
     */
    char* literalbuf; /* palloc'd expandable buffer */
    int literallen;   /* actual current string length */
    int literalalloc; /* current allocated buffer size */

    int xcdepth;     /* depth of nesting in slash-star comments */
    char* dolqstart; /* current $foo$ quote start string */

    /* first part of UTF16 surrogate pair for Unicode escapes */
    int32 utf16_first_part;

    /* state variables for literal-lexing warnings */
    bool8 warn_on_first_escape;
    bool8 saw_non_ascii;
    bool8 ident_quoted;
    bool8 warnOnTruncateIdent;

    /* record the message need by multi-query. */
    bool8 in_slash_proc_body;         /* check whether it's in a slash proc body */
    int paren_depth;                 /* record the current depth in  the '(' and ')' */
    bool8 is_createstmt;              /* check whether it's a create statement. */
    bool8 is_hint_str;                /* current identifier is in hint comment string */
    bool8 include_ora_comment;        /* dont igore comment when ture */
    int func_param_begin;            /* function and procedure param string start pos,exclude left parenthesis */
    int func_param_end;              /* function and procedure param string end pos,exclude right parenthesis */
    int return_pos_end;
    bool8 isPlpgsqlKeyWord;
    bool8 is_delimiter_name;
    bool8 is_last_colon;
    bool8 is_proc_end;
} core_yy_extra_type;

typedef struct column_parse_info {
    text_t owner;
    text_t table;
    text_t col_name;
    source_location_t loc;
} column_parse_info;

typedef struct swcb_clause {
    cond_tree_t *start_with_cond;
    cond_tree_t *connect_by_cond;
    bool32 connect_by_nocycle;
} swcb_clause;

typedef struct for_update_clause {
    galist_t *for_update_cols;
    rowmark_t for_update_params;
} for_update_clause;

typedef struct merge_when_clause {
    sql_insert_t *insert_ctx;
    cond_tree_t *insert_filter_cond;
    sql_update_t *update_ctx;
    cond_tree_t *update_filter_cond;
} merge_when_clause;

typedef struct name_with_owner {
    text_t owner;
    text_t name;
    source_location_t loc;
    int name_offset;  /* final ColId in any_name, including its opening quote */
} name_with_owner;

typedef enum createdb_opt_type {
    CREATEDB_USER_OPT,
    CREATEDB_CONTROLFILE_OPT,
    CREATEDB_CHARSET_OPT,
    CREATEDB_ARCHIVELOG_OPT,
    CREATEDB_DEFAULT_OPT,
    CREATEDB_NOLOGGING_UNDO_OPT,
    CREATEDB_NOLOGGING_OPT,
    CREATEDB_SYSAUX_OPT,
    CREATEDB_SYSTEM_OPT,
    CREATEDB_INSTANCE_OPT,
    CREATEDB_MAXINSTANCE_OPT,

    CREATEDB_INSTANCE_NODE_UNDO_OPT,
    CREATEDB_INSTANCE_NODE_LOGFILE_OPT,
    CREATEDB_INSTANCE_NODE_TEMPORARY_OPT,
    CREATEDB_INSTANCE_NODE_NOLOGGING_OPT,
    CREATEDB_DBCOMPATIBILITY_OPT
} createdb_opt_type;

typedef struct createdb_user_token {
    char *name;
    char *display_name;
    source_location_t loc;
} createdb_user_token;

typedef struct createdb_user {
    char *user_name;
    char *display_name;
    source_location_t user_loc;
    char *password;
} createdb_user;

typedef struct createdb_space {
    galist_t *datafiles;
    bool32 in_memory;
} createdb_space;

typedef struct createdb_instance_node {
    uint32 id;
    source_location_t loc;
    galist_t *opts;
} createdb_instance_node;

typedef struct createdb_opt {
    createdb_opt_type type;
    union {
        createdb_user user;
        galist_t *list;
        char *charset;
        archive_mode_t archivelog_enable;
        createdb_space space;
        uint32 max_instance;
        char dbcompatibility;
    };
} createdb_opt;

typedef enum createts_opt_type {
    CREATETS_ALL_OPT,
    CREATETS_NOLOGGING_OPT,
    CREATETS_AUTOOFFLINE_OPT,
    CREATETS_EXTENT_OPT
} createts_opt_type;

typedef struct createts_opt {
    createts_opt_type type;
    bool val;
    source_location_t loc;
} createts_opt;

typedef enum storage_opt_type {
    STORAGE_OPT_INITIAL,
    STORAGE_OPT_NEXT,
    STORAGE_OPT_MAXSIZE
} storage_opt_type;

typedef struct storage_opt_t {
    storage_opt_type type;
    int64 size;
} storage_opt_t;

typedef enum createseq_opt_type {
    CREATESEQ_INCREMENT_OPT,
    CREATESEQ_MINVALUE_OPT,
    CREATESEQ_NOMINVALUE_OPT,
    CREATESEQ_MAXVALUE_OPT,
    CREATESEQ_NOMAXVALUE_OPT,
    CREATESEQ_START_OPT,
    CREATESEQ_CACHE_OPT,
    CREATESEQ_NOCACHE_OPT,
    CREATESEQ_CYCLE_OPT,
    CREATESEQ_NOCYCLE_OPT,
    CREATESEQ_ORDER_OPT,
    CREATESEQ_NOORDER_OPT,
    CREATESEQ_RESTART_OPT
} createseq_opt_type;

typedef struct createseq_opt {
    createseq_opt_type type;
    int64 value;
    source_location_t loc;
} createseq_opt;

typedef enum ctrlfile_opt_type {
    CTRLFILE_LOGFILE_OPT,
    CTRLFILE_DATAFILE_OPT,
    CTRLFILE_CHARSET_OPT,
    CTRLFILE_ARCHIVELOG_OPT,
    CTRLFILE_NOARCHIVELOG_OPT
} ctrlfile_opt_type;

typedef struct ctrlfile_opt {
    ctrlfile_opt_type type;
    union {
        galist_t *file_list;
        char *charset;
    };
} ctrlfile_opt;

typedef struct alterdb_datafile_opt {
    galist_t *datafiles;
    alter_datafile_mode_t mode;
    uint64 size;
    knl_autoextend_def_t autoextend;
} alterdb_datafile_opt_t;

typedef struct alterdb_logfile_opt {
    galist_t *logfiles;
    bool32 is_standby;
} alterdb_logfile_opt_t;

typedef struct alterdb_delete_archivelog_opt {
    bool32 all_delete;
    bool32 delete_abnormal;
    bool32 force_delete;
    char *until_time;
    source_location_t until_loc;
} alterdb_delete_archivelog_opt_t;

typedef struct alterdb_delete_backupset_opt {
    char *tag;
    source_location_t tag_loc;
    bool32 force_delete;
} alterdb_delete_backupset_opt_t;

typedef struct alterdb_convert_opt {
    database_action_t convert_action;
    bool32 is_cascaded;
    bool32 is_mount;
} alterdb_convert_opt_t;

typedef struct alterdb_opt {
    database_action_t action;
    union {
        db_open_opt_t open_options;
        alterdb_datafile_opt_t datafile;
        alterdb_logfile_opt_t logfile;
        alterdb_delete_archivelog_opt_t delete_archivelog;
        alterdb_delete_backupset_opt_t delete_backupset;
        alterdb_convert_opt_t convert;
        alter_standby_mode_t standby_mode;
        char *timezone;
        char *charset;
        uint32 clear_logfile_id;
        uint32 switchover_timeout;
    };
} alterdb_opt_t;

typedef struct profile_limit_value {
    value_type_t type;
    expr_tree_t *expr;
} profile_limit_value_t;

typedef struct profile_limit_item {
    resource_param_t param_type;
    profile_limit_value_t *value;
    source_location_t loc;
} profile_limit_item_t;

/*
 * The type of yyscanner is opaque outside scan.l.
 */
typedef void* core_yyscan_t;
typedef void* yyscan_t;

/* Constant data exported from parser/scan.l */
extern const uint16 ScanKeywordTokens[];

/* Entry points in parser/scan.l */
extern core_yyscan_t scanner_init(const sql_text_t *str,
                                  core_yy_extra_type* yyext,
                                  const ScanKeywordList *keywordlist,
                                  const uint16 *keyword_tokens,
                                  sql_stmt_t *stmt);

extern core_yyscan_t a_scanner_init(const sql_text_t *str,
                                  core_yy_extra_type* yyext,
                                  const ScanKeywordList *keywordlist,
                                  const uint16 *keyword_tokens,
                                  sql_stmt_t *stmt);


extern core_yyscan_t b_scanner_init(const sql_text_t *str,
                                  core_yy_extra_type* yyext,
                                  const ScanKeywordList *keywordlist,
                                  const uint16 *keyword_tokens,
                                  sql_stmt_t *stmt);

extern core_yyscan_t c_scanner_init(const sql_text_t *str,
                                  core_yy_extra_type* yyext,
                                  const ScanKeywordList *keywordlist,
                                  const uint16 *keyword_tokens,
                                  sql_stmt_t *stmt);


extern void scanner_finish(core_yyscan_t yyscanner);
extern int core_yylex(core_YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);
extern int scanner_errposition(int location, core_yyscan_t yyscanner);
extern void scanner_yyerror(const char* message, core_yyscan_t yyscanner);
extern void scanner_syntax_error(const char *message, const lex_location_t *location, core_yyscan_t yyscanner);
extern void addErrorList(const char* message, int lines);
extern int ct_yyget_leng(core_yyscan_t yyscanner);
extern int ct_yyget_raw_token_end(core_yyscan_t yyscanner);
extern void *core_yyalloc(size_t bytes, core_yyscan_t yyscanner);
extern void *core_yyrealloc(void *ptr, size_t bytes, core_yyscan_t yyscanner);
extern void core_yyfree(void *ptr, core_yyscan_t yyscanner);

/* LAC allocation helpers have no parse parameters. Restore this thread-local
 * scanner after each nested yyparse so allocations retain the caller's context. */
extern core_yyscan_t bison_parser_set_alloc_scanner(core_yyscan_t scanner);
extern void *bison_parser_alloc(size_t bytes);
extern void bison_parser_free(void *ptr);

typedef int (*coreYYlexFunc)(core_YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);

extern int a_core_yylex(core_YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);
extern int b_core_yylex(core_YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);
extern int c_core_yylex(core_YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);


/*
 * User option type definition for CREATE USER statement
 */
typedef enum {
    USER_OPTION_DEFAULT_TABLESPACE,
    USER_OPTION_TEMPORARY_TABLESPACE,
    USER_OPTION_PASSWORD_EXPIRE,
    USER_OPTION_ACCOUNT_LOCK,
    USER_OPTION_ACCOUNT_UNLOCK,
    USER_OPTION_PROFILE,
    USER_OPTION_PROFILE_DEFAULT,
    USER_OPTION_PERMANENT,
    USER_OPTION_IDENTIFIED
} user_option_type_t;

/*
 * User option structure for CREATE USER statement
 */
typedef struct st_user_option {
    user_option_type_t type;
    char *value;
    char *old_value;
    source_location_t loc;
} user_option_t;

#endif /* SCANNER_H */


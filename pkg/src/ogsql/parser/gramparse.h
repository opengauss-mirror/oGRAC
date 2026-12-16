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
 * gramparse.h
 *		Shared definitions for the "raw" parser (flex and bison phases only)
 *
 * NOTE: this file is only meant to be included in the core parsing files,
 * ie, parser.c, gram.y, scan.l, and keywords.c.  Definitions that are needed
 * outside the core parser should be in parser.h.
 *
 *
 * Portions Copyright (c) 1996-2012, PostgreSQL Global Development Group
 * Portions Copyright (c) 1994, Regents of the University of California
 *
 * pkg/src/ogsql/parser/gramparse.h
 *
 * -------------------------------------------------------------------------
 */
#ifndef GRAMPARSE_H
#define GRAMPARSE_H

#include "scanner.h"
#include "scansup.h"
#include "ogsql_expr.h"
#include "func_parser.h"
#include "expr_parser.h"
#include "ogsql_cond.h"
#include "ogsql_json_utils.h"
#include "pivot_parser.h"
#include "persist_defs.h"
#include "ddl_index_parser.h"
#include "ddl_partition_parser.h"
#include "ddl_column_parser.h"
#include "ddl_table_attr_parser.h"
#include "pl_memory.h"
#include "pl_compiler.h"
#include "ddl_space_parser.h"
#include "dcl_alter_parser.h"
#include "dcl_database_parser.h"
#include "dcl_transaction_parser.h"
#include "dml_parser.h"

/*
 * NB: include gram.h only AFTER including scanner.h, because scanner.h
 * is what #defines YYLTYPE.
 */
#ifdef __HINT_PARSER_H__
#include "hint_gram.h"
#else
#include "gram.h"
#endif

/**
 * When dealing with some grammar, we must take more than one token lookahead.
 */
#define MAX_LOOKAHEAD_LEN 3

/**
 * States for the look ahead token.
 */
struct base_yy_lookahead {
    int token;
    core_YYSTYPE yylval;
    YYLTYPE yylloc;
    int yyleng;
    int prev_hold_char_loc;
    char prev_hold_char;
};

typedef enum en_base_yy_alter_system_value_mode {
    ALTER_SYSTEM_VALUE_CAPTURE_NONE = 0,
    ALTER_SYSTEM_VALUE_CAPTURE_NORMAL,
    ALTER_SYSTEM_VALUE_CAPTURE_ARCH,
    ALTER_SYSTEM_VALUE_CAPTURE_TO_END
} base_yy_alter_system_value_mode_t;

typedef enum en_base_yy_pl_name_suffix {
    PL_NAME_SUFFIX_NONE = 0,
    PL_NAME_SUFFIX_FORCE,
    PL_NAME_SUFFIX_AFTER_FORCE,
    PL_NAME_SUFFIX_TRIGGER_FOR,
    PL_NAME_SUFFIX_TRIGGER_HEADER
} base_yy_pl_name_suffix_t;

/**
 * Temporary state shared by grammar actions and base_yylex() during one raw
 * parse. The state owns no memory and is discarded with base_yy_extra_type.
 */
typedef struct st_base_yy_raw_parse_state {
    /* Immutable parser input used when an action must preserve original text. */
    const char *sourcebuf;
    size_t sourcebuflen;

    bool32 pending_pl_source;
    bool32 in_view_query;
    source_location_t for_update_loc;

    int pl_object_name_end;
    bool32 pl_object_name_mode;
    bool32 pl_object_name_part_complete;
    base_yy_pl_name_suffix_t pl_object_name_suffix;
    bool32 pl_object_name_sensitive;

    base_yy_alter_system_value_mode_t alter_system_value_mode;

    /* Distinguish a grouped expression's closing token from function/type parentheses. */
    int last_grouped_expr_close_offset;
    int last_returned_token_offset;
    int prev_returned_token_offset;
    int statement_lead_token;
} base_yy_raw_parse_state_t;

/**
 * The `YY_EXTRA` data that a flex scanner allows us to pass around. Private
 * state needed for raw parsing/lexing goes here.
 */
typedef struct base_yy_extra_type {
    /**
     * Fields used by the core scanner.
     */
    core_yy_extra_type core_yy_extra;

    /**
     * State variables for base_yylex().
     */
    int lookahead_len; /* Length of `lookaheads`. Max to `MAX_LOOKAHEAD_LEN` */
    struct base_yy_lookahead lookaheads[MAX_LOOKAHEAD_LEN];

    base_yy_raw_parse_state_t raw_parse;

    /**
     * State variables that belong to the grammar.
     */
    void* parsetree; /* Final parse result is delivered here */
} base_yy_extra_type;

typedef struct hint_yy_extra_type {
    /*
     * The string the scanner is physically scanning.  We keep this mainly so
     * that we can cheaply compute the offset of the current token (yytext).
     */
    char* scanbuf;
    size_t scanbuflen;

    sql_stmt_t *stmt;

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
    bool warn_on_first_escape;
    bool saw_non_ascii;
    bool ident_quoted;
    bool warnOnTruncateIdent;

    /* record the message need by multi-query. */
    // List* query_string_locationlist; /* record the end location of each single query */
    bool in_slash_proc_body;         /* check whether it's in a slash proc body */
    int paren_depth;                 /* record the current depth in	the '(' and ')' */
    bool is_createstmt;              /* check whether it's a create statement. */
    bool is_hint_str;                /* current identifier is in hint comment string */
    // List* parameter_list;            /* placeholder parameter list */
    galist_t *hint_lst;
} hint_yy_extra_type;

#define og_hint_yyget_extra(yyscanner) (*((hint_yy_extra_type**)(yyscanner)))

#ifdef __HINT_PARSER_H__
extern int yylex(YYSTYPE* lvalp, yyscan_t yyscanner);
extern int yyparse(yyscan_t yyscanner);
#else
/*
 * In principle we should use yyget_extra() to fetch the yyextra field
 * from a yyscanner struct.  However, flex always puts that field first,
 * and this is sufficiently performance-critical to make it seem worth
 * cheating a bit to use an inline macro.
 */
#define og_yyget_extra(yyscanner) (*((base_yy_extra_type**)(yyscanner)))

typedef int (*core_yylex_func)(core_YYSTYPE*, YYLTYPE*, core_yyscan_t);

/* from parser.c */
extern int base_yylex_common(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner, core_yylex_func yylex_func);
extern int base_yylex(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);
extern int a_base_yylex(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);
extern int b_base_yylex(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);
extern int c_base_yylex(YYSTYPE* lvalp, YYLTYPE* llocp, core_yyscan_t yyscanner);

/* from gram.y */
extern void parser_init(base_yy_extra_type* yyext);
extern int base_yyparse(core_yyscan_t yyscanner);

extern void a_parser_init(base_yy_extra_type* yyext);
extern int a_base_yyparse(core_yyscan_t yyscanner);
extern void a_scanner_finish(core_yyscan_t yyscanner);

extern void b_parser_init(base_yy_extra_type* yyext);
extern int b_base_yyparse(core_yyscan_t yyscanner);
extern void b_scanner_finish(core_yyscan_t yyscanner);

extern void c_parser_init(base_yy_extra_type* yyext);
extern int c_base_yyparse(core_yyscan_t yyscanner);
extern void c_scanner_finish(core_yyscan_t yyscanner);
#endif

typedef struct flex_mem_header {
    uint32 magic_number;
    size_t bytes;
} flex_mem_header;

#define FLEX_MEM_MAGIC_NUMBER 0xa1b2c3d4
#define FLEX_MEM_HEADER_SIZE CM_ALIGN8(sizeof(flex_mem_header))
#define FLEX_MEM_GET_HEADER(ptr) ((flex_mem_header*)(((char*)(ptr)) - FLEX_MEM_HEADER_SIZE))
#define FLEX_MEM_GET_POINTER(ptr) ((void*)(((char*)(ptr)) + FLEX_MEM_HEADER_SIZE))

#endif /* GRAMPARSE_H */

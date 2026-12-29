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
 * scansup.h
 *	  scanner support routines.  used by both the bootstrap lexer
 * as well as the normal lexer
 *
 * Portions Copyright (c) 1996-2012, PostgreSQL Global Development Group
 * Portions Copyright (c) 1994, Regents of the University of California
 *
 * pkg/src/ogsql/parser/scansup.h
 *
 * -------------------------------------------------------------------------
 */

#ifndef SCANSUP_H
#define SCANSUP_H

#include "cm_defs.h"

#define NAMEDATALEN 64
/* msb for char */
#define HIGHBIT 0x80
#define IS_HIGHBIT_SET(ch) ((unsigned char)(ch)&HIGHBIT)

extern char* scanstr(const char* s);

extern void downcase_truncate_identifier(const char* ident, int len, bool8 warn, char* result);

extern void upcase_truncate_identifier(const char* ident, int len, bool8 warn, char* result);

extern void truncate_identifier(char* ident, int len, bool8 warn);

extern bool8 scanner_isspace(char ch);

#endif
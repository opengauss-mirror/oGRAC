-- UPPER_CASE_TABLE_NAMES defaults to TRUE. Unquoted names fold to one object.
-- Quoted names keep their spelling. Both parsers follow that default.
select name, value from dv_parameters where name = 'UPPER_CASE_TABLE_NAMES';
alter system set use_bison_parser = true scope = memory;
drop table if exists bison_case_false_1;
drop table if exists bison_case_falsE_1;
drop table if exists "bison_case_QuOtEd";
drop table if exists bison_case_dot;
drop table if exists bison_case_native_1;
drop table if exists bison_case_nativE_1;
create table bison_case_false_1(col_MiX int);
create table bison_case_falsE_1(col_b int);
create table "bison_case_QuOtEd"("col_MiX" int);
create table SYS.bison_case_dot(col_a int);
insert into bison_case_false_1 values (1);
insert into "bison_case_QuOtEd"("col_MiX") values (2);
select col_MiX as als_MiX from bison_case_false_1;
select "col_MiX" from "bison_case_QuOtEd";
select table_name from my_tables where table_name in ('BISON_CASE_FALSE_1', 'bison_case_QuOtEd', 'BISON_CASE_DOT') order by table_name;
select table_name, column_name from my_tab_columns where table_name in ('BISON_CASE_FALSE_1', 'bison_case_QuOtEd') order by table_name, column_name;
alter system set use_bison_parser = false scope = memory;
create table bison_case_native_1(col_MiX int);
create table bison_case_nativE_1(col_b int);
select table_name, column_name from my_tab_columns where table_name = 'BISON_CASE_NATIVE_1';
drop table bison_case_false_1;
drop table "bison_case_QuOtEd";
drop table bison_case_dot;
drop table bison_case_native_1;

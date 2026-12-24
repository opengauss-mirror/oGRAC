-- Run in the standard regression instance with UPPER_CASE_TABLE_NAMES=TRUE.
-- FALSE needs a separately configured instance or the explicit Debug matrix; do not ALTER the readonly parameter here.
alter system set use_bison_parser = false scope = memory;
drop table if exists bison_case_tMiX;
drop function if exists "BisonCaseFuncMiX";
create table bison_case_tMiX(falsE_1 int, Abort int, "qMiX" int);
insert into bison_case_tMiX(falsE_1, Abort, "qMiX") values(1, 2, 3);
select falsE_1 as PlainMiX, Abort as "QuotedMiX", "qMiX" from sys.bison_case_tMiX;
create function "BisonCaseFuncMiX" return int as begin return 17; end;
/
select "BisonCaseFuncMiX"() as V from SYS.SYS_DUMMY;
alter system set use_bison_parser = true scope = memory;
select cast(case when VALUE = 'TRUE' then 1 else 0 end as int) as V from DV_PARAMETERS where NAME = 'UPPER_CASE_TABLE_NAMES';
select falsE_1 as PlainMiX, Abort as "QuotedMiX", "qMiX" from sys.bison_case_tMiX;
select Abort.falsE_1 as V from bison_case_tMiX Abort;
select "Ta"."qMiX" as V from bison_case_tMiX "Ta";
select 1 as Abort, 2 CoUnT from SYS.SYS_DUMMY;
select first_value(N ignore nulls) over (order by N) as V from (select 1 as N from SYS.SYS_DUMMY) T;
select Last_Value(N ignore nulls) over (order by N) as V from (select 1 as N from SYS.SYS_DUMMY) T;
select "BisonCaseFuncMiX"() as V from SYS.SYS_DUMMY;
select sys."BisonCaseFuncMiX"() as V from SYS.SYS_DUMMY;
select "sys"."BisonCaseFuncMiX"() as V from SYS.SYS_DUMMY;
create or replace function bison_case_param(p_val int, "p_val" in int) return int as
    v int := p_val;
    "v" int := "p_val";
begin
    return v * 10 + "v";
end;
/
select cast(bison_case_param("p_val" => 2, p_VaL => 1) as char(2)) as VV from SYS.SYS_DUMMY;
drop function bison_case_param;
create table sys.bison_case_schemaMiX(ID int, V int);
insert into "sys".bison_case_schemaMiX(ID,V) values(1,10);
update sys.bison_case_schemaMiX set V=11 where ID=1;
select V from "sys".bison_case_schemaMiX where ID=1;
select sys.bison_case_schemaMiX.V as V from sys.bison_case_schemaMiX where ID=1;
delete from "sys".bison_case_schemaMiX where ID=1;
select cast(count(*) as int) as V from sys.bison_case_schemaMiX;
alter table sys.bison_case_schemaMiX add EXTRA int;
insert into "sys".bison_case_schemaMiX(ID,V,EXTRA) values(2,20,30);
select EXTRA as V from sys.bison_case_schemaMiX;
drop table "sys".bison_case_schemaMiX purge;
create or replace profile bison_case_profMiX limit sessions_per_user unlimited;
select cast(count(*) as int) as V from ADM_PROFILES where PROFILE = 'BISON_CASE_PROFMIX' and RESOURCE_NAME = 'SESSIONS_PER_USER' and THRESHOLD = 'UNLIMITED';
alter profile bison_case_profMiX limit failed_login_attempts 11;
alter profile bison_case_profMiX limit sessions_per_user "unlimited";
drop profile bison_case_profMiX;
create or replace profile "BisonCaseProfQuoted" limit sessions_per_user unlimited;
select cast(count(*) as int) as V from ADM_PROFILES where PROFILE = 'BisonCaseProfQuoted' and RESOURCE_NAME = 'SESSIONS_PER_USER' and THRESHOLD = 'UNLIMITED';
drop profile "BisonCaseProfQuoted";
create or replace directory bison_case_dirMiX as './';
select cast(count(*) as int) as V from MY_OBJECTS where OBJECT_TYPE = 'DIRECTORY' and OBJECT_NAME = 'BISON_CASE_DIRMIX';
select cast("PMIX" as char(1)) as V from (select 1 as K, 9 as V from SYS.SYS_DUMMY) pivot (max(V) for K in (1 as "pMiX"));
drop directory bison_case_dirMiX;
select cast(count(*) as int) as V from MY_TAB_COLUMNS where TABLE_NAME = 'BISON_CASE_TMIX' and COLUMN_NAME in ('FALSE_1', 'ABORT', 'qMiX');
drop function "BisonCaseFuncMiX";
drop table bison_case_tMiX purge;
alter system set use_bison_parser = false scope = memory;

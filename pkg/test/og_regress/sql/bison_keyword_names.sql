alter system set use_bison_parser = true scope = memory;

-- Unquoted PL object names follow the built-in keyword and datatype rules.
create or replace function NOWAIT() return int as begin return 1; end;
/
create or replace function OF() return int as begin return 1; end;
/
create or replace function OFFLINE() return int as begin return 1; end;
/
create or replace function PRIVILEGES() return int as begin return 1; end;
/
create or replace function PUBLIC() return int as begin return 1; end;
/
create or replace function RAW() return int as begin return 1; end;
/
create or replace procedure sys.nOwAiT() as begin null; end;
/
create or replace function "NOWAIT"() return int as begin return 1; end;
/
select "NOWAIT"() from sys_dummy;
drop function "NOWAIT";

-- ONLY is a valid name, including in queries with a row limit and a DELETE alias.
create table bison_kw_only (only int, payload raw(8));
insert into bison_kw_only (only) values (1);
select only from bison_kw_only order by only;
update bison_kw_only set only = 2;
select t.only from bison_kw_only t order by only fetch first 1 row only;
delete from bison_kw_only only where only.only = 2;
select only from bison_kw_only order by only;
drop table bison_kw_only purge;

alter system set local_temporary_table_enabled = true scope = memory;
create temporary table #bison_kw_only (only int);
insert into #bison_kw_only values (1);
select only from #bison_kw_only order by only;
update #bison_kw_only set only = 2;
select only from #bison_kw_only order by only;
delete from #bison_kw_only where only = 2;
select only from #bison_kw_only order by only;
drop table #bison_kw_only;
alter system set local_temporary_table_enabled = false scope = memory;

alter system set use_bison_parser = false scope = memory;

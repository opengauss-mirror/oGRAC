alter system set use_bison_parser = true;

drop trigger if exists bison_ddl_trig_stmt;
drop trigger if exists bison_ddl_trig;
drop trigger if exists bison_ddl_252_trig;
drop trigger if exists bison_ddl_252_quoted_trig;
drop package if exists bison_ddl_252_invalid_pkg;
drop package body if exists bison_ddl_pkg_if;
drop package if exists bison_ddl_pkg_if;
drop package body if exists bison_ddl_pkg;
drop package if exists bison_ddl_pkg;
drop type if exists bison_ddl_type_arr force;
drop type if exists bison_ddl_type_tab force;
drop type if exists bison_ddl_type_force force;
drop type if exists bison_ddl_type force;
drop function if exists bison_ddl_func_if;
drop function if exists bison_ddl_func_args;
drop function if exists bison_ddl_func_empty_args;
drop function if exists bison_ddl_func;
drop function if exists bison_ddl_252_result_func;
drop function if exists bison_ddl_252_parallel_func;
drop function if exists bison_ddl_252_owner_func;
drop function if exists bison_ddl_252_quoted_type_func;
drop procedure if exists bison_ddl_proc_if;
drop procedure if exists bison_ddl_proc_modes;
drop procedure if exists bison_ddl_proc_args;
drop procedure if exists bison_ddl_proc_empty_args;
drop procedure if exists bison_ddl_proc;
drop procedure if exists bison_ddl_252_proc;
drop procedure if exists bison_ddl_252_unknown_proc;
drop procedure if exists bison_ddl_252_quoted_proc;
drop procedure if exists bison_ddl_252_multi3;
drop procedure if exists bison_ddl_252_multi6;
drop type if exists bison_ddl_252_invalid_type force;
drop type if exists bison_ddl_252_boundary_type;
drop type if exists "BisonDdl252QuotedType" force;
drop sequence if exists bison_ddl_seq_flags;
drop sequence if exists sys.bison_ddl_seq_schema;
drop sequence if exists bison_ddl_seq;
drop sequence if exists bison_ddl_seq_empty;
drop user if exists bison_ddl_user cascade;
drop user if exists bison_ddl_user cascade;
drop tenant if exists bison_ddl_tenant cascade;
drop table if exists bison_ddl_auto_tab;
drop table if exists bison_ddl_comp_tab;
drop table if exists bison_ddl_hash_tab;
drop table if exists bison_ddl_part_tab;
drop table if exists bison_ddl_tab_renamed;
drop table if exists "BisonDdl252QuotedTab";
drop table if exists bison_ddl_tab;
create table aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa (id number);
drop table aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
create table aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa (id number); --error
create table "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" (id number);
drop table "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
create table "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" (id number); --error

create or replace profile bison_ddl_profile limit sessions_per_user 1;
drop profile bison_ddl_profile;

create table bison_ddl_pctfree(id int) pctfree 81;
create table bison_ddl_pctfree(
    c varchar(2000) default 'a' on update cast(cast('c' as char(4000)) as char(4001)) primary key
) pctfree 85;
create table bison_ddl_pctfree(id int) pctfree 80;
drop table bison_ddl_pctfree;

create table bison_ddl_tab(id int, unique(id,id)); --error
create table bison_ddl_tab(id int, val int);
create table bison_ddl_type_array_tab (
    i_default_array interval day(4) to second[6],
    i_prec interval day(5) to second(3)[],
    ts_plain timestamp(2) without time zone[],
    ts_ltz timestamp(4) with local time zone[6]
);
drop table bison_ddl_type_array_tab;
-- A 65-byte quoted hint identifier exercises hint scanner truncation.
select /*+ full("ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc") */ count(*)
from bison_ddl_tab;
comment on table sys.bison_ddl_tab is 'bison table comment';
comment on column sys.bison_ddl_tab.id is 'bison id comment';
comment on column sys.bison_ddl_tab.id is '';

alter table bison_ddl_tab add column txt varchar(20) default 'x';
alter table bison_ddl_tab add (extra int, flag int default 0);
alter table bison_ddl_tab modify (extra bigint);
alter table bison_ddl_tab add constraint bison_ddl_ck check(id >= 0);
alter table bison_ddl_tab disable novalidate constraint bison_ddl_ck;
alter table bison_ddl_tab enable validate constraint bison_ddl_ck;
alter table bison_ddl_tab rename constraint bison_ddl_ck to bison_ddl_ck_new;
alter table bison_ddl_tab drop constraint bison_ddl_ck_new;
alter table bison_ddl_tab add constraint bison_ddl_uk unique(val);
alter table bison_ddl_tab drop constraint bison_ddl_uk cascade;
alter table bison_ddl_tab rename column val to value_col;
alter table bison_ddl_tab rename column value_col to val;
alter table bison_ddl_tab pctfree 20;
alter table bison_ddl_tab initrans 2;
alter table bison_ddl_tab storage (initial 64K next 64K maxsize 1M);
alter table bison_ddl_tab appendonly on;
alter table bison_ddl_tab appendonly off;
alter table bison_ddl_tab enable nologging;
alter table bison_ddl_tab disable nologging;
alter table bison_ddl_tab drop column flag;
alter table bison_ddl_tab drop extra;
alter table bison_ddl_tab rename to bison_ddl_tab_renamed;
alter table bison_ddl_tab_renamed rename to bison_ddl_tab;

create table bison_ddl_auto_tab(id bigint primary key auto_increment, val int);
alter table bison_ddl_auto_tab auto_increment = 10;
drop table if exists bison_ddl_auto_tab;

create table bison_ddl_auto_tab(id bigint primary key auto_increment, val int) auto_increment = 2147483648;
insert into bison_ddl_auto_tab(val) values (1);
select id from bison_ddl_auto_tab;
drop table bison_ddl_auto_tab;
create table bison_ddl_auto_tab(id int primary key auto_increment, val int) auto_increment = 2147483648;

create table bison_ddl_part_tab(id int, val int)
partition by range(id) (
    partition p1 values less than (10),
    partition p2 values less than (20)
);

alter table bison_ddl_part_tab add partition p3 values less than (30);
alter table bison_ddl_part_tab modify partition p2 initrans 2;
alter table bison_ddl_part_tab modify partition p2 storage (initial 64K next 64K maxsize 1M);
alter table bison_ddl_part_tab enable row movement;
alter table bison_ddl_part_tab disable row movement;
alter table bison_ddl_part_tab enable partition p2 nologging;
alter table bison_ddl_part_tab disable partition p2 nologging;
alter table bison_ddl_part_tab truncate partition p1 reuse storage;
alter table bison_ddl_part_tab drop partition p3;
alter table bison_ddl_part_tab drop partition if exists p_not_exists;
alter table bison_ddl_part_tab split partition p2 at(15) into (partition p2a, partition p2b);
alter table bison_ddl_part_tab drop partition p2a;
drop table if exists bison_ddl_part_tab;

create table bison_step_bound(n int) partition by range(n) interval(4)
(partition p0 values less than (4),
 partition p1 values less than (maxvalue));
create table bison_step_copy partition by range(n) interval(4)
(partition p0 values less than (maxvalue)) as select 1 n from sys_dummy;
select count(*) as remaining_tables from my_tables where table_name in ('BISON_STEP_BOUND','BISON_STEP_COPY');
create table bison_step_finite(n int, sub_key int) partition by range(n) interval(4)
subpartition by range(sub_key)
(partition p0 values less than (4) (subpartition sp0 values less than (maxvalue)));
insert into bison_step_finite values (1, 9), (7, 9);
select n from bison_step_finite order by n;
drop table bison_step_finite purge;

create table bison_date_bound(d date) partition by range(d) interval(numtodsinterval(1, 'DAY'))
(partition p0 values less than (cast(null as date))); --error
create table bison_date_bound partition by range(d) interval(numtodsinterval(1, 'DAY'))
(partition p0 values less than (date '2024-01-02')) as select date '2024-01-03' d from sys_dummy;
drop table bison_date_bound purge;

create table bison_ddl_hash_tab(id int, val int)
partition by hash(id) partitions 4;
alter table bison_ddl_hash_tab coalesce partition;
drop table if exists bison_ddl_hash_tab;

create table bison_ddl_comp_tab(id int, val int)
partition by hash(id) subpartition by hash(val)
(
    partition cp1 (
        subpartition cp11,
        subpartition cp12
    ),
    partition cp2 (
        subpartition cp21,
        subpartition cp22
    )
);

alter table bison_ddl_comp_tab enable subpartition cp21 nologging;
alter table bison_ddl_comp_tab disable subpartition cp21 nologging;
alter table bison_ddl_comp_tab truncate subpartition cp21 reuse storage;
alter table bison_ddl_comp_tab modify partition cp2 coalesce subpartition;
alter table bison_ddl_comp_tab modify partition cp2 add subpartition cp23;
drop table if exists bison_ddl_comp_tab;

create procedure bison_ddl_proc as
begin
    null;
end;
/

create procedure bison_ddl_proc_empty_args() as
begin
    null;
end;
/

create or replace procedure bison_ddl_proc_args(
    p_plain int,
    p_default int default 1,
    p_assign int := 2
) authid current_user is
begin
    null;
end;
/

create procedure bison_ddl_proc_modes(
    p_in in int,
    p_out out int,
    p_io in out int
) is
begin
    p_out := p_in;
    p_io := p_in;
end;
/

create procedure if not exists bison_ddl_proc_if as
begin
    null;
end;
/

create function bison_ddl_func return int as
begin
    return 1;
end;
/

create function bison_ddl_func_empty_args() return int is
begin
    return 1;
end;
/

create or replace function bison_ddl_func_args(
    p_plain int,
    p_default int default 1,
    p_assign int := 2
) return int is
begin
    return p_plain;
end;
/

create function if not exists bison_ddl_func_if return int as
begin
    return 1;
end;
/

create procedure pivot() as
begin
    null;
end;
/
select object_name, object_type, status
from my_objects
where object_name = 'PIVOT';
drop procedure pivot;

create procedure bison_ddl_252_proc(p_id int) as
begin
    null;
end;
/
create function bison_ddl_252_result_func(p_id int) return int as
begin
    return p_id;
end;
/
create type bison_ddl_252_boundary_type as object(id int);
/
create or replace procedure bison_ddl_252_proc(p_id int) authid definer as
begin
    null;
end;
/
create or replace function bison_ddl_252_result_func(p_id int)
return int result_cache authid definer
is
begin
    return p_id + 10;
end;
/
create or replace function bison_ddl_252_parallel_func(p_id int) return int parallel_enable
is
begin
    return p_id * 2;
end;
/
select object_name, object_type, status
from my_objects
where object_name in ('BISON_DDL_252_PROC', 'BISON_DDL_252_RESULT_FUNC',
    'BISON_DDL_252_PARALLEL_FUNC')
order by object_name, object_type;

create or replace function bison_ddl_252_owner_func(
    p_obj sys.bison_ddl_252_boundary_type)
return sys.bison_ddl_252_boundary_type as
begin
    return p_obj;
end;
/
create procedure bison_ddl_252_unknown_proc(
    p_obj sys.bison_ddl_252_missing_type) as
begin
    null;
end;
/
select object_name, object_type, status
from my_objects
where object_name in ('BISON_DDL_252_OWNER_FUNC', 'BISON_DDL_252_UNKNOWN_PROC')
order by object_name, object_type;

create package bison_ddl_252_invalid_pkg invalid_header as
    procedure p;
end bison_ddl_252_invalid_pkg;
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_INVALID_PKG'
order by object_type;
create or replace package bison_ddl_252_invalid_pkg as
    procedure p;
end bison_ddl_252_invalid_pkg;
/
create package body bison_ddl_252_invalid_pkg as
    procedure p as
    begin
        bison_ddl_252_missing_symbol := 1;
    end;
end bison_ddl_252_invalid_pkg;
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_INVALID_PKG'
order by object_type;
create or replace package body bison_ddl_252_invalid_pkg as
    procedure p as
    begin
        null;
    end;
end bison_ddl_252_invalid_pkg;
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_INVALID_PKG'
order by object_type;

create type bison_ddl_252_invalid_type force
invalid_header as object(id int);
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_INVALID_TYPE';
-- LAC must also preserve deferred compilation when FORCE is absent.
create or replace type bison_ddl_252_invalid_type
invalid_header as object(id int);
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_INVALID_TYPE';
create or replace type bison_ddl_252_invalid_type force as object(id int);
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_INVALID_TYPE';

-- An invalid body still leaves an INVALID trigger without FOR EACH ROW.
create trigger bison_ddl_252_lac_trig
before insert on bison_ddl_tab
select 1 from sys_dummy;
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_LAC_TRIG';
drop trigger bison_ddl_252_lac_trig;

create trigger bison_ddl_252_trig
before insert on bison_ddl_tab
begin
    null;
end;
/
create or replace trigger bison_ddl_252_trig
before insert on bison_ddl_tab
begin
    bison_ddl_252_missing_symbol := 1;
end;
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_TRIG';
create or replace trigger bison_ddl_252_trig
before insert on bison_ddl_tab
begin
    null;
end;
/
-- descriptor validation remains a hard error and must preserve the VALID trigger.
create or replace trigger bison_ddl_252_trig
before update of bison_ddl_252_missing_col on bison_ddl_tab
begin
    null;
end;
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_TRIG';

create procedure sys."BISON_DDL_252_QUOTED_PROC" select
as
begin
    null;
end;
/
select object_name, object_type, status
from my_objects
where object_name = 'BISON_DDL_252_QUOTED_PROC';
create or replace procedure sys.bison_ddl_252_quoted_proc as
begin
    null;
end;
/

create type "BisonDdl252QuotedType" as object(id int);
/
create function bison_ddl_252_quoted_type_func(
    p_obj sys."BisonDdl252QuotedType")
return sys."BisonDdl252QuotedType" as
begin
    return p_obj;
end;
/
create table "BisonDdl252QuotedTab"(id int);
create trigger bison_ddl_252_quoted_trig
before insert on "BisonDdl252QuotedTab"
begin
    null;
end;
/
select object_name, object_type, status
from my_objects
where object_name in ('BisonDdl252QuotedType', 'BISON_DDL_252_QUOTED_TYPE_FUNC',
    'BISON_DDL_252_QUOTED_TRIG')
order by object_name, object_type;

-- Native PL keeps the first component of three-to-six-part object names.
create procedure bison_ddl_252_multi3.a.b as begin null; end;
/
create procedure bison_ddl_252_multi6.a.b.c.d.e as begin null; end;
/
create procedure bison_ddl_252_multi7.a.b.c.d.e.f as begin null; end;
/
select object_name, object_type, status
from my_objects
where object_name in ('BISON_DDL_252_MULTI3', 'BISON_DDL_252_MULTI6', 'BISON_DDL_252_MULTI7')
order by object_name;

-- Errors before a complete object name stay hard errors.
create procedure () as begin null; end;
/
create procedure sys.() as begin null; end;
/

create package bison_ddl_pkg as
    procedure p;
    function f return int;
end;
/

create package body bison_ddl_pkg as
    procedure p as
    begin
        null;
    end;

    function f return int as
    begin
        return 1;
    end;
end;
/

create or replace package bison_ddl_pkg as
    procedure p;
    function f return int;
end;
/

create or replace package body bison_ddl_pkg as
    procedure p as
    begin
        null;
    end;

    function f return int as
    begin
        return 1;
    end;
end;
/

create package if not exists bison_ddl_pkg_if as
    procedure p;
end;
/

create package body if not exists bison_ddl_pkg_if as
    procedure p as
    begin
        null;
    end;
end;
/

create type bison_ddl_type as object(id int);
/

create or replace type bison_ddl_type force as object(id int, val int);
/

create type if not exists bison_ddl_type_force force as object(id int, val int);
/

create type bison_ddl_type_tab is table of int;
/

create type bison_ddl_type_arr is varray(3) of bison_ddl_type_tab;
/

create trigger bison_ddl_trig
before insert on bison_ddl_tab
for each row
begin
    null;
end;
/

create or replace trigger bison_ddl_trig
before insert on bison_ddl_tab
for each row
begin
    null;
end;
/

create trigger if not exists bison_ddl_trig_stmt
after update on bison_ddl_tab
begin
    null;
end;
/

alter trigger bison_ddl_trig disable;
alter trigger bison_ddl_trig enable;
alter trigger bison_ddl_trig_stmt disable;
alter trigger bison_ddl_trig_stmt enable;
alter table bison_ddl_tab disable all triggers;
alter table bison_ddl_tab enable all triggers;

create sequence bison_ddl_seq_empty;
create sequence sys.bison_ddl_seq_schema;
alter sequence sys.bison_ddl_seq_schema restart;
create sequence bison_ddl_seq increment by 2 minvalue 1 maxvalue 100 start with 10 cache 20 cycle order;
alter sequence bison_ddl_seq increment by +3 minvalue 1 maxvalue 200 cache 10 nocycle noorder;
alter sequence bison_ddl_seq restart start with 50;
create sequence bison_ddl_seq_flags increment by -1 nominvalue nomaxvalue nocache nocycle noorder;
alter sequence bison_ddl_seq_flags restart;

create profile bison_ddl_profile limit
    sessions_per_user 10
    password_life_time 30
    password_reuse_time 10
    password_reuse_max 5
    password_min_len 8;
create or replace profile bison_ddl_profile limit
    failed_login_attempts default
    password_lock_time unlimited;
alter profile bison_ddl_profile limit
    failed_login_attempts 5
    password_grace_time default
    sessions_per_user unlimited;
drop profile bison_ddl_profile;
create user "bison@Quoted" identified by 'Bison_ddl_123' account lock;
drop user "bison@Quoted";
create user `bison_bt_user` identified by 'Bison_ddl_123' account lock;
drop user `bison_bt_user`;
create user bison_ddl_user identified by 'Bison_ddl_123'
    password expire account unlock profile default permanent;
alter user bison_ddl_user identified by 'Bison_ddl_456';
alter user bison_ddl_user identified by 'Bison_ddl_789' replace 'Bison_ddl_456' account lock;
alter user bison_ddl_user account unlock password expire profile default;
alter system set use_bison_parser = false;
alter system set recyclebin = true;
alter system set use_bison_parser = true;
create table bison_ddl_user.purge_owner_tab(a int);
drop table bison_ddl_user.purge_owner_tab;
purge table bison_ddl_user.purge_owner_tab;
create table bison_ddl_user.purge_local_tab(a int);
alter session set current_schema = bison_ddl_user;
drop table purge_local_tab;
purge table purge_local_tab;
create table bison_ddl_user.purge_quoted_tab(a int);
drop table bison_ddl_user.purge_quoted_tab;
declare
    v_name varchar(128);
begin
    select lower(name) into v_name from sys.sys_recyclebin where org_name = 'PURGE_QUOTED_TAB' limit 1;
    execute immediate 'purge table ''' || v_name || '''';
end;
/
select count(*) as purge_quoted_left from sys.sys_recyclebin where org_name = 'PURGE_QUOTED_TAB';
alter session set current_schema = sys;
-- ALTER TENANT requires environment-specific tablespaces, keep its bison syntax samples non-executed here.
create tenant bison_ddl_tenant tablespaces (bison_ddl_ts1) default tablespace bison_ddl_ts1;
alter tenant bison_ddl_tenant add tablespaces (bison_ddl_ts2);
alter tenant bison_ddl_tenant default tablespace bison_ddl_ts2;
drop tenant if exists bison_ddl_tenant cascade;

create tenant bison_ddl_tenant tablespaces (USERS) default tablespace USERS;
alter session set tenant = bison_ddl_tenant;
create user bison_tu identified by 'Bison_ddl_123' account lock; -- Keep the user offline for the DROP TENANT check.
alter session set tenant = tenant$root;
select count(*) from sys.sys_users u join adm_tenants t on u.tenant_id = t.tenant_id
where t.name = 'BISON_DDL_TENANT' and u.name = 'BISON_DDL_TENANT$BISON_TU';
drop tenant bison_ddl_tenant; --error
drop tenant bison_ddl_tenant cascade;
select count(*) from sys.sys_users where name = 'BISON_DDL_TENANT$BISON_TU';

-- CREATE/DROP DATABASE and temporary tablespace syntax is environment-sensitive or unsupported.
-- Keep these samples here to cover the bison grammar paths without executing them in regress.
create database bison_ddl_db;
create database clustered bison_ddl_db;
drop database bison_ddl_db;
create temporary tablespace bison_ddl_temp_ts tempfile 'bison_ddl_temp_ts.dbf';

ALTER FUNCTION is unsupported by the native parser; bison keeps the same capability error.
alter function bison_ddl_func;

alter database set time_zone='+08:00';
alter database set time_zone='+00:00';
alter database enable_logic_replication on;
alter database enable_logic_replication off;

comment on table bison_ddl_issue268_missing is 'desc'; --error

drop table if exists bison_ddl_issue269_basic;
create table bison_ddl_issue269_basic(id number, name varchar2(50));
comment on column bison_ddl_issue269_basic.nonexistent_col is 'desc'; --error
drop table bison_ddl_issue269_basic;

create index bison_ddl_trim on bison_ddl_tab(trim(leading from txt), trim(trailing from txt), trim(trailing from txt)); --error
create index bison_ddl_trim on bison_ddl_tab(trim(leading from txt), trim(trailing from txt));
drop trigger if exists bison_ddl_trig_stmt;
drop trigger if exists bison_ddl_trig;
drop trigger if exists bison_ddl_252_trig;
drop trigger if exists bison_ddl_252_quoted_trig;
drop type if exists bison_ddl_type_arr force;
drop type if exists bison_ddl_type_tab force;
drop type if exists bison_ddl_type_force force;
drop type if exists bison_ddl_type force;
drop package body if exists bison_ddl_pkg_if;
drop package if exists bison_ddl_pkg_if;
drop package body if exists bison_ddl_pkg;
drop package if exists bison_ddl_pkg;
drop package if exists bison_ddl_252_invalid_pkg;
drop function if exists bison_ddl_func_if;
drop function if exists bison_ddl_func_args;
drop function if exists bison_ddl_func_empty_args;
drop function if exists bison_ddl_func;
drop function if exists bison_ddl_252_result_func;
drop function if exists bison_ddl_252_parallel_func;
drop function if exists bison_ddl_252_owner_func;
drop function if exists bison_ddl_252_quoted_type_func;
drop procedure if exists bison_ddl_proc_if;
drop procedure if exists bison_ddl_proc_modes;
drop procedure if exists bison_ddl_proc_args;
drop procedure if exists bison_ddl_proc_empty_args;
drop procedure if exists bison_ddl_proc;
drop procedure if exists bison_ddl_252_proc;
drop procedure if exists bison_ddl_252_unknown_proc;
drop procedure if exists bison_ddl_252_quoted_proc;
drop procedure if exists bison_ddl_252_multi3;
drop procedure if exists bison_ddl_252_multi6;
drop type if exists bison_ddl_252_invalid_type force;
drop type if exists bison_ddl_252_boundary_type;
drop type if exists "BisonDdl252QuotedType" force;
drop sequence if exists bison_ddl_seq_flags;
drop sequence if exists sys.bison_ddl_seq_schema;
drop sequence if exists bison_ddl_seq;
drop sequence if exists bison_ddl_seq_empty;
drop user if exists bison_ddl_user cascade;
drop user if exists bison_ddl_user cascade;
drop tenant if exists bison_ddl_tenant cascade;
drop table if exists bison_ddl_auto_tab;
drop table if exists bison_ddl_comp_tab;
drop table if exists bison_ddl_hash_tab;
drop table if exists bison_ddl_part_tab;
drop table if exists bison_ddl_tab_renamed;
drop table if exists "BisonDdl252QuotedTab";
drop table if exists bison_ddl_tab;

-- Semantic diagnostics retain the source token across delayed DDL checks.
drop table sys.bison_diag_loc_missing;
create or replace view bison_diag_loc_view as
select a from sys.bison_diag_loc_missing;
create table bison_diag_loc_rowid(
    "ROWID" int);
create table bison_diag_loc_array(c1
    clob[5]);
create sequence bison_diag_loc_seq increment by -1 cycle;
create sequence bison_diag_loc_seq minvalue 1 nominvalue cycle;
create table bison_diag_loc_ctas(a, b int) as select 1, 'd';
create table bison_diag_loc_ctas as select 1 a, 'd';
create table bison_diag_loc_ctas(a nosuchtype, b int) as select 1, 2;
create table bison_diag_loc_ctas(a cursor[]);
create table bison_diag_loc_ctas(a cursor[]) as select 1 from sys_dummy;
create table bison_diag_loc_ctas(id tinyints not null, age tinyint, name varchar2(10));
create table bison_diag_loc_ctas(a tinyints not null) as select 1 from sys_dummy;
create table bison_diag_loc_ctas(primary key(a)) as select 1;
create table bison_diag_loc_ctas(
    a int, b default 'c');
select '中文', interval '2022' year from sys_dummy;
select
    X'5734567' from sys_dummy;
select interval '22' year, X'5734' from sys_dummy;

-- Review regressions: delayed semantic errors keep their own anchors.
create sequence bison_diag_loc_seq nominvalue minvalue 1 cycle;
create sequence bison_diag_loc_seq maxvalue 9 nomaxvalue cycle;
create sequence bison_diag_loc_seq cache 4 nocache cycle;
create sequence bison_diag_loc_seq cache 4 nocache minvalue 1 nominvalue cycle;
create sequence bison_diag_loc_seq minvalue 1 minvalue 2;
alter sequence bison_diag_loc_seq nomaxvalue maxvalue 9;
create table bison_diag_loc_ctas(a, b) as select 1;
create table bison_diag_loc_ctas(a) as select 1, 2;
create table bison_diag_loc_ctas(a int, b int) as select 1;
create table bison_diag_loc_ctas(a,
    b) as
select 1;
create table bison_diag_loc_ctas(a) as select * from (select 1 x, 2 y);

-- LAC must hand literal, parameter and parenthesis starts to the PL compiler.
create or replace procedure bison_diag_first_token as 1;
/
create or replace procedure bison_diag_first_token as 2147483648;
/
create or replace procedure bison_diag_first_token as 1.2;
/
create or replace procedure bison_diag_first_token as 1.2f;
/
create or replace procedure bison_diag_first_token as 1.2d;
/
create or replace procedure bison_diag_first_token as 'x';
/
create or replace procedure bison_diag_first_token as X'11';
/
create or replace procedure bison_diag_first_token as (1);
/
create or replace procedure bison_diag_first_token as :x;
/
create or replace procedure bison_diag_first_token as -1;
/
create or replace procedure bison_diag_first_token as +1;
/
create or replace function bison_diag_first_func return int as 'x';
/
create or replace function bison_diag_first_func return int as (1);
/
select object_name, status from sys.db_objects
where owner = 'SYS' and object_name in ('BISON_DIAG_FIRST_TOKEN', 'BISON_DIAG_FIRST_FUNC')
order by object_name;
create or replace procedure bison_diag_first_token as begin null; end;
/
call bison_diag_first_token();
create or replace function bison_diag_first_func return int as begin return 7; end;
/
select bison_diag_first_func() from sys_dummy;
drop procedure bison_diag_first_token;
drop function bison_diag_first_func;

-- Build newline bytes on the server; the client must not normalize this SQL.
declare
    v number;
begin
    execute immediate 'select 1 -- comment' || chr(10) || 'from from sys_dummy' into v;
end;
/
declare
    v number;
begin
    execute immediate 'select 1 -- comment' || chr(13) || 'from from sys_dummy' into v;
end;
/
declare
    v number;
begin
    execute immediate 'select 1 -- comment' || chr(13) || chr(10) || 'from from sys_dummy' into v;
end;
/

alter system set use_bison_parser = false;

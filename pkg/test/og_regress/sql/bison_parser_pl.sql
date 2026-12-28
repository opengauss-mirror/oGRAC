alter system set use_bison_parser = true;

declare sid int;
begin
    sid := dbe_debug.init(1);
    dbe_debug.uninit;
end;
/

drop view if exists bison_pl_c_alias_view;
create view bison_pl_c_alias_view as select 1 c from sys_dummy;
drop view bison_pl_c_alias_view;
drop function if exists bison_pl_func;
drop function if exists bison_pl_refcur;
drop procedure if exists bison_pl_inout_proc;
drop procedure if exists bison_pl_out_proc;
drop procedure if exists bison_pl_noarg_proc;
drop procedure if exists bison_pl_proc;
drop trigger if exists bison_pl_stmt_trg;
drop trigger if exists bison_pl_trg;
drop package body if exists bison_pl_pkg;
drop package if exists bison_pl_pkg;
drop table if exists bison_pl_src;
drop table if exists bison_pl_type_t;
drop table if exists bison_pl_t;
create or replace function bison_pl_depth_if_guard(num int) return clob
is
    v_lang clob := 'abc';
BEGIN
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    FOR I IN 1 .. num
    LOOP
    if num > -1 then
    if num > 0 then
        v_lang := v_lang || 'e';
    end if;
    end if;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    end loop;
    return v_lang;
end;
/

drop function if exists bison_pl_depth_if_guard;

create or replace procedure bison_pl_depth_block_guard as
begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
    begin
        null;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
    end;
end;
/

drop procedure if exists bison_pl_depth_block_guard;
drop function if exists bison_pl_c_semicolon;
drop function if exists bison_pl_c_missing_library;
drop function if exists bison_pl_c_missing_name;
drop function if exists bison_pl_c_extra_token;
drop library if exists bison_pl_c_noexists;
--error
create or replace library bison_pl_c_noexists as '/tmp/bison_pl_noexists.so';
create or replace function bison_pl_c_semicolon(p varchar2)
return int
as language c name og_ext_len library bison_pl_c_noexists;
/
create or replace function bison_pl_c_missing_library return int
as language c name og_ext_len;
/
create or replace function bison_pl_c_missing_name return int
as language c library bison_pl_c_noexists;
/
create or replace function bison_pl_c_extra_token return int
as language c name og_ext_len library bison_pl_c_noexists extra;
/
declare
    invalid_count int;
    invalid_status exception;
begin
    select count(*) into invalid_count from my_objects
    where object_name in ('BISON_PL_C_MISSING_LIBRARY', 'BISON_PL_C_MISSING_NAME', 'BISON_PL_C_EXTRA_TOKEN')
    and status = 'INVALID';
    if invalid_count <> 3 then
        raise invalid_status;
    end if;
end;
/
drop function if exists bison_pl_c_semicolon;
drop function if exists bison_pl_c_missing_library;
drop function if exists bison_pl_c_missing_name;
drop function if exists bison_pl_c_extra_token;
drop library if exists bison_pl_c_noexists;

create table bison_pl_t(id int, name varchar(32));
create table bison_pl_src(id int, name varchar(32));
create table bison_pl_type_t(type varchar(4), id int);
insert into bison_pl_src values(202, 'merge');
insert into bison_pl_type_t values('T', 1);

create or replace procedure bison_pl_proc(p_id in int) as
begin
    insert into bison_pl_t values(p_id, 'proc');
    return;
end;
/

create or replace procedure bison_pl_out_proc(p_id in int, p_out out int) as
begin
    p_out := p_id + 10;
end;
/

create or replace procedure bison_pl_inout_proc(p_value in out int) as
begin
    p_value := p_value + 1;
end;
/

create or replace procedure bison_pl_noarg_proc as
begin
    null;
end;
/

create or replace function bison_pl_current_user(current_user int) return int as begin return current_user + 1; end;
/
select bison_pl_current_user(1) as result from sys_dummy;
drop function bison_pl_current_user;

create or replace function bison_pl_func(p_id in int) return int as
begin
    return p_id + 1;
end;
/

create or replace function bison_pl_refcur return sys_refcursor as
    rc sys_refcursor;
begin
    open rc for select id, name from bison_pl_t;
    return rc;
end;
/

declare
    rc sys_refcursor;
begin
    rc := bison_pl_refcur;
    close rc;
end;
/

create or replace package bison_pl_pkg as
    procedure p(p_id in int);
end;
/

create or replace package body bison_pl_pkg as
    procedure p(p_id in int) as
    begin
        insert into bison_pl_t values(p_id, 'pkg');
    end;
end;
/

create or replace trigger bison_pl_trg
before insert on bison_pl_t
for each row
begin
    :new.name := 'trg';
end;
/

create or replace trigger bison_pl_stmt_trg
after update of name or delete on bison_pl_t
begin
    null;
end;
/

call bison_pl_proc(1);
exec bison_pl_proc(2);
execute bison_pl_proc(3);

begin
    execute immediate 'insert into bison_pl_t values(30, ''top dynamic'')';
end;
/

call bison_pl_pkg.p(7);

begin
    bison_pl_proc(4);
    bison_pl_proc(6);
end;
/

begin
    bison_pl_proc(4);
    execute immediate 'insert into bison_pl_t values(5, ''dynamic'')';
end;
/

begin
    bison_pl_noarg_proc;
end
/

declare
    v_id int := 0;
    v_required int not null := 1;
    v_name varchar(32);
    v_id_copy bison_pl_t.id%type;
    v_row bison_pl_t%rowtype;
    type rec_t is record(id int, name varchar(32));
    type rec_opt_t is record(id int not null := 1, name varchar(32) default 'opt');
    type refcur_t is ref cursor;
    type name_arr_t is varray(4) of varchar(32);
    type rec_tab_t is table of rec_t;
    v_rec rec_t;
    v_rec_opt rec_opt_t;
    v_names name_arr_t;
    v_recs rec_tab_t;
begin
    v_id := bison_pl_func(1);
    v_id_copy := v_id;
    v_row.id := v_id;
    v_row.name := 'rowtype';
    v_rec.id := v_id;
    v_rec.name := 'record';
    v_rec_opt.id := v_required;
    v_rec_opt.name := 'record default';
    v_name := 'using';
end;
/

declare
    v_diff interval day to second;
    v_precise interval day(2) to second(3);
    v_period interval year to month;
    v_period_precise interval year(2) to month;
begin
    null;
end;
/

--error
declare
    v_diff interval day to second;
begin
    DBMS_OUTPUT.PUT_LINE('interval');
end;
/

declare
    v_id int := 0;
    v_name varchar(32) := 'using';
    v_count int := 0;
    type id_tab_t is table of int index by binary_integer;
    v_ids id_tab_t;
begin
    execute immediate 'insert into bison_pl_t values(:1, :2)' using in v_id, in v_name;
    execute immediate 'call bison_pl_out_proc(:1, :2)' using in v_id, out v_count;
    execute immediate 'call bison_pl_inout_proc(:1)' using in out v_count;
    execute immediate 'select count(*) from bison_pl_t' into v_count;
    execute immediate 'select id from bison_pl_t' bulk collect into v_ids;
end;
/

declare
    type id_tab_t is table of int index by binary_integer;
    v_ids id_tab_t;
begin
    v_ids(1) := 301;
    v_ids(2) := 302;

    forall i in 1..2
        insert into bison_pl_t values(v_ids(i), 'forall');
end;
/

declare
    v_id int := 1;
    v_count int := 0;
begin
    select count(*) into v_count from bison_pl_t;
    with q as (select id from bison_pl_t) select count(*) into v_count from q;

    update bison_pl_t set name = 'updated' where id = v_id;
    delete from bison_pl_t where id = -1;
    insert into bison_pl_t values(201, 'insert');

    merge into bison_pl_t t
    using bison_pl_src s
    on (t.id = s.id)
    when matched then update set t.name = s.name
    when not matched then insert (id, name) values (s.id, s.name);
end;
/

declare
    v_count int := 0;
begin
    select count(*) into v_count from bison_pl_type_t where type = 'T';
end;
/

declare
    v_id int := 1;
    v_count int := 0;
begin
    declare
        v_nested int := 1;
    begin
        v_id := v_id + v_nested;
    end;

    if v_id > 0 then
        null;
    elsif v_id = 0 then
        null;
    else
        null;
    end if;

    case v_id
        when 1 then
            null;
        when 2 then
            null;
        else
            null;
    end case;

    case
        when v_id > 0 then
            null;
        else
            null;
    end case;

    <<goto_start>>
    null;
    goto goto_done;
    v_id := -100;
    <<goto_done>>
    null;

    <<block_label>>
    begin
        null;
    end block_label;

    loop
        exit;
    end loop;

    v_count := 0;
    loop
        v_count := v_count + 1;
        if v_count = 1 then
            continue;
        end if;
        exit;
    end loop;

    <<named_loop>>
    loop
        exit named_loop when v_id > 0;
    end loop named_loop;

    while v_count < 2 loop
        v_count := v_count + 1;
        continue when v_count < 2;
    end loop;

    <<while_loop>>
    while v_count < 3 loop
        v_count := v_count + 1;
    end loop while_loop;

    for i in 1..2 loop
        v_id := v_id + i;
    end loop;

    <<for_loop>>
    for i in 1..2 loop
        v_id := v_id + i;
    end loop for_loop;

    for i in reverse 1..2 loop
        v_id := v_id + i;
    end loop;
end;
/

drop table if exists bison_pl_for_shadow;
create table bison_pl_for_shadow(a int, b int, c varchar(20));

create or replace procedure bison_pl_for_shadow_proc(startnum int, endnum int) is
    i int := 99;
begin
    for i in startnum..endnum loop
        insert into bison_pl_for_shadow values(i, i % 10, 'x' || i);
    end loop;
end;
/

call bison_pl_for_shadow_proc(1, 5);
select * from bison_pl_for_shadow order by a;

drop procedure bison_pl_for_shadow_proc;
drop table if exists bison_pl_for_shadow;

declare
    v_id int := 0;
    v_name varchar(32);
    type id_tab_t is table of int index by binary_integer;
    v_ids id_tab_t;
    rc sys_refcursor;
    cursor c is select id, name from bison_pl_t;
    cursor c_ids is select id from bison_pl_t;
    cursor c_empty is select id, name from bison_pl_t;
    cursor c_arg(p_min in int default 0) is select id, name from bison_pl_t where id >= p_min;
    v_crow c%rowtype;
begin
    for r in (select id, name from bison_pl_t) loop
        v_id := r.id;
    end loop;

    for r in c_arg(0) loop
        v_name := r.name;
    end loop;

    for r in c_arg(coalesce(v_id, 0)) loop
        v_name := r.name;
    end loop;

    for r in c_empty loop
        v_name := r.name;
    end loop;

    open c;
    fetch c into v_crow;
    close c;

    open c;
    fetch c into v_id, v_name;
    close c;

    open c_ids;
    fetch c_ids bulk collect into v_ids limit 10;
    close c_ids;

    open c_empty;
    fetch c_empty into v_id, v_name;
    close c_empty;

    open c_arg(v_id);
    fetch c_arg into v_id, v_name;
    close c_arg;

    open c_arg(coalesce(v_id, 0));
    fetch c_arg into v_id, v_name;
    close c_arg;

    open rc for select id, name from bison_pl_t;
    close rc;

    open rc for 'select id, name from bison_pl_t where id = :1' using v_id;
    close rc;
end;
/

declare
    e_user exception;
begin
    begin
        raise e_user;
    exception
        when e_user then
            null;
        when others then
            raise;
    end;

    savepoint bison_pl_sp;
    rollback to savepoint bison_pl_sp;
    savepoint bison_pl_sp2;
    rollback to bison_pl_sp2;
    rollback;
    commit;
end;
/

drop table if exists bison_pl_insert_subq;
create table bison_pl_insert_subq(id int, total int);

declare
    v_id int := 500;
begin
    insert into bison_pl_insert_subq values(v_id, (select count(*) from bison_pl_t));
    insert into bison_pl_insert_subq(id, total)
        select v_id + 1, count(*) from bison_pl_t;
end;
/

drop table if exists bison_pl_insert_subq;

drop table if exists bison_pl_reload_div_t;
create table bison_pl_reload_div_t(a number);

create or replace procedure bison_pl_reload_div_proc as
    v_left number := 5;
    v_right number := 3;
    v_div number := 2;
begin
    insert into bison_pl_reload_div_t(a) values(round((v_left - v_right) / v_div * 100, 2));
end;
/

alter table bison_pl_reload_div_t add b number;

declare
begin
    bison_pl_reload_div_proc;
end;
/

select a from bison_pl_reload_div_t;

drop procedure bison_pl_reload_div_proc;
drop table if exists bison_pl_reload_div_t;

drop table if exists bison_pl_char_concat;
create table bison_pl_char_concat(stage varchar(40), val int, info varchar(100));

declare
    v varchar(100);
    c char(1);
    vc varchar(1);
begin
    c := 'w';
    vc := 'w';

    v := '';
    v := v || c;
    insert into bison_pl_char_concat values('varchar concat char', nvl(length(v), -1), substr(v, 1, 20));

    v := '';
    v := v || vc;
    insert into bison_pl_char_concat values('varchar concat varchar', nvl(length(v), -1), substr(v, 1, 20));
end;
/

select * from bison_pl_char_concat order by stage;

drop table if exists bison_pl_char_concat;

drop table if exists bison_pl_sql_found_t;
drop table if exists bison_pl_sql_found_log;
create table bison_pl_sql_found_t(id int);
create table bison_pl_sql_found_log(stage varchar(30), val int);
insert into bison_pl_sql_found_t values(1);

create or replace procedure bison_pl_sql_isopen_proc(p_id int) is
begin
    delete from bison_pl_sql_found_t where id = p_id;
    if SQL%ISOPEN then
        insert into bison_pl_sql_found_log values('sql_isopen', 1);
    else
        insert into bison_pl_sql_found_log values('sql_isopen', 0);
    end if;
end;
/

create or replace procedure bison_pl_sql_found_proc(p_id int) is
begin
    delete from bison_pl_sql_found_t where id = p_id;
    if SQL%FOUND then
        insert into bison_pl_sql_found_log values('sql_found', 1);
    else
        insert into bison_pl_sql_found_log values('sql_found', 0);
    end if;
end;
/

declare
begin
    bison_pl_sql_isopen_proc(99);
    bison_pl_sql_found_proc(1);
end;
/

select stage, val from bison_pl_sql_found_log order by stage;

drop procedure bison_pl_sql_found_proc;
drop procedure bison_pl_sql_isopen_proc;
drop table if exists bison_pl_sql_found_log;
drop table if exists bison_pl_sql_found_t;

drop table if exists bison_pl_cursor_attr_t;
drop table if exists bison_pl_cursor_attr_log;
create table bison_pl_cursor_attr_t(id int, note varchar(20));
create table bison_pl_cursor_attr_log(stage varchar(30), val int);
insert into bison_pl_cursor_attr_t values(1, 'one');
insert into bison_pl_cursor_attr_t values(2, 'two');

create or replace procedure bison_pl_sql_notfound_proc(p_id int) is
begin
    update bison_pl_cursor_attr_t set note = note where id = p_id;
    if SQL%NOTFOUND then
        insert into bison_pl_cursor_attr_log values('sql_notfound', 1);
    else
        insert into bison_pl_cursor_attr_log values('sql_notfound', 0);
    end if;
end;
/

declare
begin
    bison_pl_sql_notfound_proc(9);
end;
/

declare
    v_count int;
begin
    update bison_pl_cursor_attr_t set note = note where id = 1;
    v_count := SQL%ROWCOUNT;
    insert into bison_pl_cursor_attr_log values('sql_rowcount', v_count);
end;
/

declare
    cursor c1 is select id from bison_pl_cursor_attr_t order by id;
    v_id int;
    v_count int;
begin
    open c1;
    if c1%ISOPEN then
        insert into bison_pl_cursor_attr_log values('cursor_isopen', 1);
    end if;
    fetch c1 into v_id;
    if c1%FOUND then
        insert into bison_pl_cursor_attr_log values('cursor_found', v_id);
    end if;
    v_count := c1%ROWCOUNT;
    insert into bison_pl_cursor_attr_log values('cursor_rowcount', v_count);
    loop
        fetch c1 into v_id;
        exit when c1%NOTFOUND;
    end loop;
    insert into bison_pl_cursor_attr_log values('cursor_notfound', 1);
    close c1;
end;
/

declare
    rc sys_refcursor;
    v_id int;
begin
    open rc for select id from bison_pl_cursor_attr_t order by id;
    loop
        fetch rc into v_id;
        exit when rc%NOTFOUND;
    end loop;
    insert into bison_pl_cursor_attr_log values('refcursor_notfound', 1);
    close rc;
end;
/

-- Position an update on the fetched row of a reference cursor.
declare
    rc sys_refcursor;
    n int;
begin
    open rc for select id from bison_pl_cursor_attr_t where id = 2 for update of id;
    fetch rc into n;
    update bison_pl_cursor_attr_t set id = id + n where current of rc;
    close rc;
end;
/
select id from bison_pl_cursor_attr_t order by id;

-- The outer sort reverses the window order. Both operations must target the fetched base row.
savepoint before_window_dml;
declare
    cursor c is select id, row_number() over (order by id desc)
        from bison_pl_cursor_attr_t order by id for update;
    n int;
    pos int;
begin
    open c;
    fetch c into n, pos;
    update bison_pl_cursor_attr_t set note = to_char(pos) where current of c;
    fetch c into n, pos;
    delete from bison_pl_cursor_attr_t where current of c;
    close c;
end;
/
select id, note from bison_pl_cursor_attr_t order by id;
rollback to before_window_dml;

declare
    cursor c is select id from bison_pl_cursor_attr_t order by id desc for update;
    rc sys_refcursor;
    n int;
begin
    open c;
    fetch c into n;
    update bison_pl_cursor_attr_t set id = id + n where current of c;
    close c;
    open rc for select id from bison_pl_cursor_attr_t order by id limit 1 for update;
    fetch rc into n;
    delete from bison_pl_cursor_attr_t where current of rc;
    close rc;
end;
/
select id from bison_pl_cursor_attr_t order by id;

create or replace procedure bison_pl_auto_proc is
    pragma autonomous_transaction;
begin
    insert into bison_pl_cursor_attr_log values('pragma_auto', 1);
    commit;
end;
/

declare
begin
    bison_pl_auto_proc;
end;
/

create or replace procedure bison_pl_exception_init_proc is
    snapshot_too_old exception;
    v_part varchar(130);
    pragma exception_init(snapshot_too_old, 715);
begin
    v_part := 'pragma_exception_init';
    insert into bison_pl_cursor_attr_log values(v_part, 1);
end;
/

begin
    bison_pl_exception_init_proc;
end;
/

drop table if exists bison_pl_cursor_loop_t;
create table bison_pl_cursor_loop_t(owner varchar(20), table_name varchar(20), partition_name varchar(20));
insert into bison_pl_cursor_loop_t values('USR', 'TAB', 'P1');

create or replace procedure bison_pl_cursor_assign_proc is
    v_table varchar(130);
    v_part varchar(130);
    v_owner varchar(130);
begin
    for item in (select owner, table_name, partition_name from bison_pl_cursor_loop_t) loop
        v_table := '"'||ITEM.TABLE_NAME||'"';
        v_part  := '"'||ITEM.PARTITION_NAME||'"';
        v_owner := '"'||ITEM.OWNER||'"';
        if v_table = '"TAB"' and v_part = '"P1"' and v_owner = '"USR"' then
            insert into bison_pl_cursor_attr_log values('cursor_for_assign', 1);
        end if;
    end loop;
end;
/

begin
    bison_pl_cursor_assign_proc;
end;
/

select stage, val from bison_pl_cursor_attr_log order by stage;

drop procedure bison_pl_cursor_assign_proc;
drop procedure bison_pl_exception_init_proc;
drop procedure bison_pl_auto_proc;
drop procedure bison_pl_sql_notfound_proc;
drop table if exists bison_pl_cursor_loop_t;
drop table if exists bison_pl_cursor_attr_log;
drop table if exists bison_pl_cursor_attr_t;

drop table if exists bison_pl_trig_event_log;
drop table if exists bison_pl_trig_event_t;
create table bison_pl_trig_event_t(id int, status varchar(10));
create table bison_pl_trig_event_log(event_name varchar(10));
insert into bison_pl_trig_event_t values(1, 'old');

create or replace trigger bison_pl_trig_event_trg
after insert or update or delete on bison_pl_trig_event_t
for each row
begin
    case
        when inserting then
            insert into bison_pl_trig_event_log values('insert');
        when updating then
            insert into bison_pl_trig_event_log values('update');
        when deleting then
            insert into bison_pl_trig_event_log values('delete');
        else
            insert into bison_pl_trig_event_log values('other');
    end case;
end;
/

insert into bison_pl_trig_event_t values(2, 'new');
update bison_pl_trig_event_t set status = 'new' where id = 1;
delete from bison_pl_trig_event_t where id = 2;
select event_name, count(*) as cnt from bison_pl_trig_event_log group by event_name order by event_name;
select count(*) as updated_rows from bison_pl_trig_event_t where status = 'new';

drop trigger bison_pl_trig_event_trg;
drop table if exists bison_pl_trig_event_log;
drop table if exists bison_pl_trig_event_t;
declare
    res varchar2(100);
begin
--  res := dbms_debug.initialize();
exception
    when others then
        null;
end;
/

declare
    res varchar2(100);
begin
    null;
exception
    when others then
        res := 'handled';
end;
/

drop table if exists bison_pl_issue245_log;
create table bison_pl_issue245_log(name varchar(40), val int);

declare
    n PLS_INTEGER := 1;
begin
    insert into bison_pl_issue245_log values('pls_integer', n);
end;
/

drop table if exists bison_pls_integer_name_t;
create table bison_pls_integer_name_t(pls_integer int);
insert into bison_pls_integer_name_t values(7);
update bison_pls_integer_name_t set pls_integer = pls_integer where pls_integer = 7;
drop table bison_pls_integer_name_t;

declare
    first integer := 1;
    last integer := 3;
    high integer := 10;
    low integer := 5;
begin
    for k in reverse first..last loop
        null;
    end loop;
    for step in 0..(trunc(high / low) * 2) loop
        null;
    end loop;
    first := last;
    insert into bison_pl_issue245_log values('keyword_bounds', first);
end;
/

declare
    type bison_arr is varray(4) of varchar2(10);
    team bison_arr := bison_arr();
begin
    if team.count = 0 then
        insert into bison_pl_issue245_log values('empty_constructor', 0);
    end if;
end;
/

declare
    type roster is table of varchar2(15);
    names roster := roster('A', 'B');
    v varchar2(15);
begin
    for i in names.first .. names.last loop
        v := names(i);
    end loop;
    insert into bison_pl_issue245_log values('collection_bounds', names.count);
end;
/

drop function if exists bison_pl_issue245_return_type;
drop function if exists bison_pl_issue245_body_type;
drop table if exists bison_pl_issue245_type_t;
create table bison_pl_issue245_type_t(id int, note varchar2(20));
insert into bison_pl_issue245_type_t values(1, 'one');

create or replace function bison_pl_issue245_return_type(p_id int)
return bison_pl_issue245_type_t.id%TYPE
is
begin
    return p_id;
end;
/
select bison_pl_issue245_return_type(1) as return_type_result from sys_dummy;

create or replace function bison_pl_issue245_body_type(p_id int)
return int
is
    v_id bison_pl_issue245_type_t.id%TYPE;
    r bison_pl_issue245_type_t%ROWTYPE;
begin
    select * into r from bison_pl_issue245_type_t where id = p_id;
    v_id := r.id;
    return v_id;
end;
/
select bison_pl_issue245_body_type(1) as body_type_result from sys_dummy;

drop function bison_pl_issue245_return_type;
drop function bison_pl_issue245_body_type;
drop table bison_pl_issue245_type_t;

select name, val from bison_pl_issue245_log order by name;

drop table if exists bison_pl_issue245_log;

drop table if exists bison_pl_scope_log;
drop table if exists bison_pl_scope_src;
create table bison_pl_scope_src(id int, note varchar2(20));
create table bison_pl_scope_log(parser_name varchar2(10), stage varchar2(20), val int, note varchar2(20));
insert into bison_pl_scope_src values(1, 'one');
insert into bison_pl_scope_src values(2, 'two');

alter system set use_bison_parser = true;

declare
    v_scope int := 100;
    rc sys_refcursor;
    v_filter int := 2;
    v_id int;
begin
    declare
        type local_row_t is record(id int, note varchar2(20));
        v_scope local_row_t;
        v_row bison_pl_scope_src%rowtype;
    begin
        select * into v_row from bison_pl_scope_src where id = 1;
        v_scope.id := v_row.id;
        v_scope.note := v_row.note;
        insert into bison_pl_scope_log values('bison', 'first', v_scope.id, v_scope.note);
    end;

    declare
        type local_row_t is record(code int, label varchar2(20));
        v_scope local_row_t;
        v_row bison_pl_scope_src%rowtype;
    begin
        select * into v_row from bison_pl_scope_src where id = 2;
        v_scope.code := v_row.id;
        v_scope.label := v_row.note;
        insert into bison_pl_scope_log values('bison', 'second', v_scope.code, v_scope.label);
    end;

    open rc for select id from bison_pl_scope_src where id = v_filter;
    fetch rc into v_id;
    close rc;
    insert into bison_pl_scope_log values('bison', 'outer', v_scope, 'unchanged');
    insert into bison_pl_scope_log values('bison', 'refcursor', v_id, 'mapped');
end;
/

alter system set use_bison_parser = false;

declare
    v_scope int := 100;
    rc sys_refcursor;
    v_filter int := 2;
    v_id int;
begin
    declare
        type local_row_t is record(id int, note varchar2(20));
        v_scope local_row_t;
        v_row bison_pl_scope_src%rowtype;
    begin
        select * into v_row from bison_pl_scope_src where id = 1;
        v_scope.id := v_row.id;
        v_scope.note := v_row.note;
        insert into bison_pl_scope_log values('native', 'first', v_scope.id, v_scope.note);
    end;

    declare
        type local_row_t is record(code int, label varchar2(20));
        v_scope local_row_t;
        v_row bison_pl_scope_src%rowtype;
    begin
        select * into v_row from bison_pl_scope_src where id = 2;
        v_scope.code := v_row.id;
        v_scope.label := v_row.note;
        insert into bison_pl_scope_log values('native', 'second', v_scope.code, v_scope.label);
    end;

    open rc for select id from bison_pl_scope_src where id = v_filter;
    fetch rc into v_id;
    close rc;
    insert into bison_pl_scope_log values('native', 'outer', v_scope, 'unchanged');
    insert into bison_pl_scope_log values('native', 'refcursor', v_id, 'mapped');
end;
/

alter system set use_bison_parser = true;

select parser_name, stage, val, note from bison_pl_scope_log order by parser_name, stage;

drop table bison_pl_scope_log;
drop table bison_pl_scope_src;

drop function if exists sys.bison_pl_issue259_func_end3;
create or replace function sys.bison_pl_issue259_func_end3 return number is
begin
    return 1;
end sys.bison_pl_issue259_func_end3;
/
select sys.bison_pl_issue259_func_end3() as issue259_func_end from sys_dummy;
drop function sys.bison_pl_issue259_func_end3;

drop procedure if exists sys.bison_pl_issue261_proc_end3;
create or replace procedure sys.bison_pl_issue261_proc_end3 is
begin
    null;
end sys.bison_pl_issue261_proc_end3;
/
drop procedure sys.bison_pl_issue261_proc_end3;

drop trigger if exists bison_pl_issue262_trg;
drop table if exists bison_pl_issue262_log;
create table bison_pl_issue262_log(id number, action varchar2(50));
create or replace trigger bison_pl_issue262_trg
before insert on bison_pl_issue262_log
for each row
declare
    v$$ number := 0;
begin
    /* outer
       /* inner */
       :new.not_exists := 1;
    */
    if :new.id is null then
        :new.id := 1;
    elsif :new.id < 0 then
        :new.id := 0;
    end if;
    while :new.id < 2 loop
        :new.id := :new.id + 1;
    end loop;
    case
        when :new.id = 2 then
            v$$ := :new.id;
            if v$$ = :new.id then
                :new.action := 'p\' || to_char(:new.id) || '|' || ':new.id' || '|' || $$:old.id$$ || '|' || E'e\':old.id';
            else
                :new.action := 'unexpected';
            end if;
        else
            :new.action := 'unexpected';
    end case;
end;
/
insert into bison_pl_issue262_log values(null, 'INSERT');
select id, action from bison_pl_issue262_log;
drop trigger bison_pl_issue262_trg;
drop table bison_pl_issue262_log;

drop trigger if exists bison_pl_issue263_trg;
drop table if exists bison_pl_issue263_log;
drop table if exists bison_pl_issue263_basic;
create table bison_pl_issue263_basic(id number, name varchar2(50));
create table bison_pl_issue263_log(id number, action varchar2(50));
create or replace trigger bison_pl_issue263_trg
after update on bison_pl_issue263_basic
for each row
begin
    insert into bison_pl_issue263_log values(:old.id, 'UPDATED');
    insert into bison_pl_issue263_log values(:old.id, ':new.id');
end;
/
insert into bison_pl_issue263_basic values(1, 'old');
update bison_pl_issue263_basic set name = 'new' where id = 1;
select id, action from bison_pl_issue263_log order by action;
drop trigger bison_pl_issue263_trg;
drop table bison_pl_issue263_log;
drop table bison_pl_issue263_basic;

drop trigger if exists bison_pl_issue266_trg;
drop view if exists bison_pl_issue266_view;
drop table if exists bison_pl_issue266_basic;
create table bison_pl_issue266_basic(id number, name varchar2(50));
create view bison_pl_issue266_view as select id, name from bison_pl_issue266_basic;
create or replace trigger bison_pl_issue266_trg
instead of insert on bison_pl_issue266_view
for each row
begin
    insert into bison_pl_issue266_basic values(:new.id, :new.name);
end;
/
insert into bison_pl_issue266_view values(10, 'alice');
select id, name from bison_pl_issue266_basic;
drop trigger bison_pl_issue266_trg;
drop view bison_pl_issue266_view;
drop table bison_pl_issue266_basic;

drop table if exists bison_pl_pushback_log;
drop table if exists bison_pl_pushback_src;
create table bison_pl_pushback_log(stage varchar(40), val int, info varchar(60));
create table bison_pl_pushback_src(id int, name varchar(20));
insert into bison_pl_pushback_src values(7, 'PB');

declare
    type pushback_rec_t is record(id int, name varchar2(20));
    type id_tab_t is table of int index by binary_integer;
    v_rec pushback_rec_t;
    v_ids id_tab_t;
    v_id int := 0;
    v_name varchar2(20);
    cursor c_arg(p_min int, p_name varchar2 default 'PB') is
        select id, name from bison_pl_pushback_src where id >= p_min and name = p_name;
begin
    v_ids(1) := 11;
    bison_pl_proc(v_ids(1));

    open c_arg(p_min => 7, p_name => 'PB');
    fetch c_arg into v_id, v_name;
    close c_arg;
    v_rec.id := v_id;
    v_rec.name := v_name;

    execute immediate 'select id, name from bison_pl_pushback_src where id = :1'
        into v_id, v_name using in v_rec.id;

    insert into bison_pl_pushback_log values('assoc_type_lookahead', v_ids(1), 'ok');
    insert into bison_pl_pushback_log values('cursor_named_arg', v_rec.id, v_rec.name);
    insert into bison_pl_pushback_log values('execute_using', v_id, v_name);
end;
/

select * from bison_pl_pushback_log order by stage;

drop table if exists bison_pl_pushback_log;
drop table if exists bison_pl_pushback_src;

drop procedure if exists bison_pl_null_concat_proc;
create or replace procedure bison_pl_null_concat_proc(p_out out varchar2) as
    local_value varchar2(20) := '12345678';
begin
    p_out := local_value || null;
    p_out := case when local_value is not null then local_value || null else null end;
end;
/

declare
    result_value varchar2(20);
begin
    bison_pl_null_concat_proc(result_value);
    if result_value || null is null then
        null;
    end if;
end;
/

drop procedure if exists bison_pl_null_concat_proc;

drop procedure if exists bison_pl_standard_error_probe;
drop procedure if exists bison_pl_standard_error_sink;
create or replace procedure bison_pl_standard_error_sink(p_msg varchar2) as
begin
    null;
end;
/

create or replace procedure bison_pl_standard_error_probe as
begin
    bison_pl_standard_error_sink(substrb(sql_err_msg, 1, 2000));
end;
/

call bison_pl_standard_error_probe;

drop procedure bison_pl_standard_error_probe;
drop procedure bison_pl_standard_error_sink;

drop function if exists bison_pl_array_whole;
create or replace function bison_pl_array_whole(p int[]) return int[] as
begin
    return p;
end;
/
select bison_pl_array_whole(array[13, 21, 34]) as whole_value from sys_dummy;
select bison_pl_array_whole(array[5, 8]) as repeat_value from sys_dummy;
select case when bison_pl_array_whole(null) is null then 1 else 0 end as null_value from sys_dummy;
drop function bison_pl_array_whole;

drop function if exists bison_pl_array_element;
create or replace function bison_pl_array_element(p int[]) return int as
begin
    return p[1];
end;
/
select bison_pl_array_element(array[13, 21, 34]) as element_value from sys_dummy;
drop function bison_pl_array_element;

drop function if exists bison_pl_array_slice;
create or replace function bison_pl_array_slice(p int[]) return int[] as
begin
    return p[1:2];
end;
/
select bison_pl_array_slice(array[13, 21, 34]) as slice_value from sys_dummy;
drop function bison_pl_array_slice;

drop function if exists bison_pl_array_expression;
create or replace function bison_pl_array_expression(p int[]) return int as
begin
    return p[1] + p[2];
end;
/
select bison_pl_array_expression(array[13, 21, 34]) as expression_value from sys_dummy;
drop function bison_pl_array_expression;

drop function if exists bison_pl_array_invalid;
create or replace function bison_pl_array_invalid(p int[]) return int as --error
begin
    return p[0];
end;
/
drop function if exists bison_pl_array_invalid;

drop function if exists bison_pl_array_invalid_slice;
create or replace function bison_pl_array_invalid_slice(p int[]) return int[] as --error
begin
    return p[1:0];
end;
/
drop function if exists bison_pl_array_invalid_slice;

drop function if exists bison_pl_array_method;
create or replace function bison_pl_array_method(p int[]) return int as --error
begin
    return p.count();
end;
/
drop function if exists bison_pl_array_method;

drop function if exists bison_pl_array_builtin;
create or replace function bison_pl_array_builtin(DBE_STATS int[]) return number as
begin
    return DBE_STATS.AUTO_SAMPLE_SIZE;
end;
/
select bison_pl_array_builtin(array[13, 21, 34]) as builtin_value from sys_dummy;
drop function if exists bison_pl_array_builtin;

drop function if exists bison_local_array_minimal;
create or replace function bison_local_array_minimal(p int[]) return int[] as
    v int[];
begin
    return p;
end;
/
select bison_local_array_minimal(array[13, 21, 34]) as array_value from sys_dummy;
drop function if exists bison_local_array_minimal;

drop function if exists bison_local_array_whole;
create or replace function bison_local_array_whole(p int[]) return int[] as
    v int[];
begin
    v := p;
    return v;
end;
/
select bison_local_array_whole(array[13, 21, 34]) as whole_value from sys_dummy;
drop function if exists bison_local_array_whole;

drop function if exists bison_local_array_element;
create or replace function bison_local_array_element(p int[]) return int as
    v int[];
begin
    v := p;
    return v[2];
end;
/
select bison_local_array_element(array[13, 21, 34]) as element_value from sys_dummy;
drop function if exists bison_local_array_element;

drop function if exists bison_local_array_slice;
create or replace function bison_local_array_slice(p int[]) return int[] as
    v int[];
begin
    v := p;
    return v[1:2];
end;
/
select bison_local_array_slice(array[13, 21, 34]) as slice_value from sys_dummy;
drop function if exists bison_local_array_slice;

drop function if exists bison_local_array_numeric;
create or replace function bison_local_array_numeric return number[] as
    v number(8, 2)[] default array[1.25, 2.75];
begin
    return v;
end;
/
select bison_local_array_numeric() as numeric_value from sys_dummy;
drop function if exists bison_local_array_numeric;

drop function if exists bison_local_array_default;
create or replace function bison_local_array_default return int[] as
    v int[] default array[5, 8, 13];
begin
    return v;
end;
/
select bison_local_array_default() as default_value from sys_dummy;
drop function if exists bison_local_array_default;

drop function if exists bison_local_array_init;
create or replace function bison_local_array_init return int[] as
    v int[] := array[5, 8, 13];
begin
    return v;
end;
/
select bison_local_array_init() as init_value from sys_dummy;
drop function if exists bison_local_array_init;

drop function if exists bison_local_array_multiple;
create or replace function bison_local_array_multiple(p int[]) return int[] as
    first_value int[];
    second_value int[];
begin
    first_value := p;
    second_value := first_value;
    return second_value;
end;
/
select bison_local_array_multiple(array[13, 21, 34]) as multiple_value from sys_dummy;
drop function if exists bison_local_array_multiple;

drop function if exists bison_local_scalar_control;
create or replace function bison_local_scalar_control return number as
    v int default 9;
    amount number(8, 2) := 2.50;
begin
    return v + amount;
end;
/
select bison_local_scalar_control() as scalar_value from sys_dummy;
drop function if exists bison_local_scalar_control;

drop function if exists bison_local_array_sizes;
create or replace function bison_local_array_sizes(p int[]) return int[] as
    zero_value int[0];
    fixed_value int[2];
    max_value int[4294967295];
    signed_value int[+2];
begin
    return p;
end;
/
select bison_local_array_sizes(array[13, 21, 34]) as sized_value from sys_dummy;
drop function if exists bison_local_array_sizes;

drop function if exists bison_local_array_overflow;
create or replace function bison_local_array_overflow(p int[]) return int[] as --error
    v int[4294967296];
begin
    return p;
end;
/
drop function if exists bison_local_array_overflow;

drop function if exists bison_local_array_negative;
create or replace function bison_local_array_negative(p int[]) return int[] as --error
    v int[-1];
begin
    return p;
end;
/
drop function if exists bison_local_array_negative;

drop function if exists bison_local_array_decimal;
create or replace function bison_local_array_decimal(p int[]) return int[] as --error
    v int[1.0];
begin
    return p;
end;
/
drop function if exists bison_local_array_decimal;

drop function if exists bison_local_array_exponent;
create or replace function bison_local_array_exponent(p int[]) return int[] as --error
    v int[1e0];
begin
    return p;
end;
/
drop function if exists bison_local_array_exponent;

drop function if exists bison_pl_for_nested_range;
create or replace function bison_pl_for_nested_range(st int, et int) return number as
    total number := 0;
begin
    for i in st..et loop
        for j in (3*(i-1)+1)..(3*i) loop
            total := total + j;
        end loop;
    end loop;
    return total;
end;
/
select bison_pl_for_nested_range(1, 2) as nested_result from sys_dummy;
drop function if exists bison_pl_for_nested_range;

drop function if exists bison_pl_for_literal_lower;
create or replace function bison_pl_for_literal_lower return number as
    total number := 0;
begin
    for j in (50)..51 loop
        total := total + j;
    end loop;
    return total;
end;
/
select bison_pl_for_literal_lower() as lower_result from sys_dummy;
drop function if exists bison_pl_for_literal_lower;

drop function if exists bison_pl_for_expression_lower;
create or replace function bison_pl_for_expression_lower return number as
    total number := 0;
begin
    for j in (50+1)..52 loop
        total := total + j;
    end loop;
    return total;
end;
/
select bison_pl_for_expression_lower() as expression_result from sys_dummy;
drop function if exists bison_pl_for_expression_lower;

drop function if exists bison_pl_for_parenthesized_upper;
create or replace function bison_pl_for_parenthesized_upper return number as
    total number := 0;
begin
    for j in 50..(51) loop
        total := total + j;
    end loop;
    return total;
end;
/
select bison_pl_for_parenthesized_upper() as upper_result from sys_dummy;
drop function if exists bison_pl_for_parenthesized_upper;

drop function if exists bison_pl_for_cursor_control;
create or replace function bison_pl_for_cursor_control return number as
    result_value number := 0;
begin
    for j in (select 1 as id from sys_dummy) loop
        result_value := j.id;
    end loop;
    return result_value;
end;
/
select bison_pl_for_cursor_control() as cursor_result from sys_dummy;
drop function if exists bison_pl_for_cursor_control;

drop function if exists bison_pl_for_range_control;
create or replace function bison_pl_for_range_control return number as
    result_value number := 0;
begin
    for j in 1..2 loop
        result_value := result_value + j;
    end loop;
    return result_value;
end;
/
select bison_pl_for_range_control() as range_result from sys_dummy;
drop function if exists bison_pl_for_range_control;

drop function if exists bison_pl_for_invalid_literal;
create or replace function bison_pl_for_invalid_literal return number as --error
begin
    for j in (50) loop
        null;
    end loop;
    return 1;
end;
/
drop function if exists bison_pl_for_invalid_literal;

drop function if exists bison_pl_for_reverse_lower;
create or replace function bison_pl_for_reverse_lower return number as
    total number := 0;
begin
    for j in reverse (50)..51 loop
        total := total + j;
    end loop;
    return total;
end;
/
select bison_pl_for_reverse_lower() as reverse_result from sys_dummy;
drop function if exists bison_pl_for_reverse_lower;

drop function if exists bison_pl_for_nested_parentheses;
create or replace function bison_pl_for_nested_parentheses return number as
    total number := 0;
begin
    for j in ((50+1))..((52)) loop
        total := total + j;
    end loop;
    return total;
end;
/
select bison_pl_for_nested_parentheses() as parentheses_result from sys_dummy;
drop function if exists bison_pl_for_nested_parentheses;

drop function if exists bison_pl_for_variable_lower;
create or replace function bison_pl_for_variable_lower return number as
    lower_bound number := 50;
    total number := 0;
begin
    for j in (lower_bound)..51 loop
        total := total + j;
    end loop;
    return total;
end;
/
select bison_pl_for_variable_lower() as variable_result from sys_dummy;
drop function if exists bison_pl_for_variable_lower;

call bison_pl_proc(if(2 > 1, 931, 932));
call bison_pl_proc(if(2 < 1, 933, 934));
call bison_pl_proc(if(lnnvl(2 > 1),935,936));
call bison_pl_proc(if(lnnvl(2 < 1),937,938));
call bison_pl_proc(if(lnnvl(cast(null as int) = 1),939,940));
select id from bison_pl_t where id between 931 and 940 order by id;

drop function if exists bison_pl_for_missing_loop;
create or replace function bison_pl_for_missing_loop return number as --error
begin
    for j in (select 1 as id from sys_dummy) 50
        null;
    end loop;
    return 1;
end;
/
drop function if exists bison_pl_for_missing_loop;

drop function if exists bison_pl_clob_piece;
create or replace function bison_pl_clob_piece return clob as
begin
    return rpad('x', 8000, 'x') || rpad('x', 8000, 'x') || rpad('x', 4000, 'x');
end;
/
select case when data_type = 'CLOB' then 1 else 0 end as clob_type_ok
from db_arguments where owner = user and object_name = 'BISON_PL_CLOB_PIECE' and position = 0;
select case when length(payload) = 40004 and substr(payload, 40001, 4) = 'tail' then 1 else 0 end as clob_data_ok
from (select bison_pl_clob_piece() || bison_pl_clob_piece() || 'tail' as payload from sys_dummy);
drop function if exists bison_pl_clob_piece;

set serveroutput on;
drop table if exists bison_pl_lob_args purge;
create table bison_pl_lob_args (c clob, b blob);
create or replace procedure bison_pl_save_lobs(p_text clob, p_bytes blob) as
begin
    insert into bison_pl_lob_args values (p_text, p_bytes);
end;
/
declare
    piece varchar(8000) := rpad('A', 8000, 'A');
begin
    execute immediate 'call bison_pl_save_lobs(''' || piece || 'Z'',''' || piece || piece || ''')';
    execute immediate 'begin dbe_output.print_line(length(''' || piece || 'Z'')); end;';
end;
/
select length(c) as clob_len, length(b) as blob_len from bison_pl_lob_args;
declare
    n int;
begin
    execute immediate 'select length(''' || rpad('A', 8000, 'A') || 'Z'') from sys_dummy' into n;
    dbe_output.print_line(n);
end;
/
drop procedure bison_pl_save_lobs;
drop table bison_pl_lob_args purge;
declare
    s varchar2(12) := 'xAx';
begin
    s := trim(leading 'x' from s) || '|' || trim('x' from s) || '|' || trim(trailing 'x' from s);
    dbe_output.print_line(s);
end;
/
begin
    execute immediate 'declare a int; begin
        select :x into a from sys_dummy;
        a := :x + 1;
    end;' using 17;
    execute immediate 'declare a int; begin
        select :x into a from sys_dummy;
        dbe_output.print_line(a);
        select :x into a from sys_dummy where :x = 17;
        dbe_output.print_line(a);
        a := :x + :y;
        dbe_output.print_line(a);
        select :x + :y into a from sys_dummy where :x = 17 and :y = 23;
        dbe_output.print_line(a);
    end;' using 17, 23;
end;
/
declare
    v int := 6;
begin
    execute immediate 'begin :n := 20 - :n; dbe_output.print_line(:n); end;' using in out v;
    execute immediate 'begin :n := 1; end;' using out v, out v;
exception
    when program_error then
        dbe_output.print_line(sql_err_code);
end;
/
set serveroutput off;

-- OPEN FOR static SQL referencing procedure parameters (issue #397).
drop table if exists bison_pl_openfor_t;
drop table if exists bison_pl_openfor_log;
create table bison_pl_openfor_t(id int, sal int);
create table bison_pl_openfor_log(id int, sal int, scaled int);
insert into bison_pl_openfor_t values(1, 100);
insert into bison_pl_openfor_t values(2, 200);
commit;

drop procedure if exists bison_pl_openfor_param;
create or replace procedure bison_pl_openfor_param(f1 in int) as
    v_refcur2 sys_refcursor;
    v_id int;
    v_sal int;
    v_scaled int;
begin
    open v_refcur2 for select id, sal, f1 * sal as scaled from bison_pl_openfor_t where sal > f1;
    loop
        fetch v_refcur2 into v_id, v_sal, v_scaled;
        exit when v_refcur2%notfound;
        insert into bison_pl_openfor_log values(v_id, v_sal, v_scaled);
    end loop;
    close v_refcur2;
end;
/
call bison_pl_openfor_param(150);
select * from bison_pl_openfor_log order by id;
drop procedure if exists bison_pl_openfor_param;

-- procedure parameter in plain static DML (SELECT INTO / UPDATE WHERE).
drop procedure if exists bison_pl_static_param;
create or replace procedure bison_pl_static_param(p_id in int) as
    v_sal int;
begin
    select sal into v_sal from bison_pl_openfor_t where id = p_id;
    update bison_pl_openfor_t set sal = v_sal where id = p_id;
end;
/
call bison_pl_static_param(1);
select sal from bison_pl_openfor_t where id = 1;

-- procedure parameter in OPEN FOR cursor consumed via dbe_sql.return_cursor (issue #397).
drop procedure if exists bison_pl_retcur_param;
create or replace procedure bison_pl_retcur_param(f1 in int) as
    v_refcur sys_refcursor;
begin
    open v_refcur for select id, sal, f1 * sal as scaled
        from bison_pl_openfor_t where sal > f1 order by id;
    dbe_sql.return_cursor(v_refcur);
end;
/
call bison_pl_retcur_param(150);
drop procedure if exists bison_pl_retcur_param;

-- procedure parameter only in WHERE clause of a cursor returned via dbe_sql.return_cursor (issue #397).
drop procedure if exists bison_pl_retcur_where;
create or replace procedure bison_pl_retcur_where(f1 in int) as
    v_refcur sys_refcursor;
begin
    open v_refcur for select sal from bison_pl_openfor_t where sal > f1 order by id;
    dbe_sql.return_cursor(v_refcur);
end;
/
call bison_pl_retcur_where(150);
drop procedure if exists bison_pl_retcur_where;

drop table if exists bison_pl_openfor_log;
drop table if exists bison_pl_openfor_t;

drop trigger if exists bison_pl_stmt_trg;
drop trigger if exists bison_pl_trg;
drop package body if exists bison_pl_pkg;
drop package if exists bison_pl_pkg;
drop function if exists bison_pl_func;
drop function if exists bison_pl_refcur;
drop procedure if exists bison_pl_inout_proc;
drop procedure if exists bison_pl_out_proc;
drop procedure if exists bison_pl_noarg_proc;
drop procedure if exists bison_pl_proc;
drop table if exists bison_pl_src;
drop table if exists bison_pl_type_t;
drop table if exists bison_pl_t;

-- Bison diagnostics: preserve the original failure and clear it for the next statement.

-- Missing right operand in an SQL expression.

SELECT 1 + FROM sys_dummy;

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Missing SQL WHERE condition.

SELECT 1 FROM sys_dummy WHERE ;

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Propagate the error from a declaration default expression.

DECLARE
    v INTEGER := 1 + ;
BEGIN
    NULL;
END;
/

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Propagate the error from a parenthesized FOR query.

BEGIN
    FOR j IN (50) LOOP
        NULL;
    END LOOP;
END;
/

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Preserve the nested SQL error in an IF condition.

BEGIN
    IF 1 + THEN
        NULL;
    END IF;
END;
/

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Report an invalid array subscript once through assignment parsing.

DECLARE
    a INT[];
    x INT;
BEGIN
    x := a[0];
END;
/

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Keep a new grammar diagnostic when THEN is missing.

BEGIN
    IF 1 = 1
        NULL;
    END IF;
END;
/

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Preserve the nested SQL error in a call argument.

BEGIN
    dbe_output.print_line(1 + );
END;
/

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Preserve a SQL lexer diagnostic for an empty quoted identifier.

SELECT "" FROM sys_dummy;

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- Preserve a lexer diagnostic through a declaration default expression.

DECLARE
    x INT := "";
BEGIN
    NULL;
END;
/

SELECT 1 FROM sys_dummy;

BEGIN
    NULL;
END;
/

-- A failed expression probe must not poison a successful condition assignment.

DECLARE
    b BOOLEAN;
BEGIN
    b := 1 = 1;
    IF b THEN
        NULL;
    END IF;
END;
/

CREATE OR REPLACE PROCEDURE BISON_DIAG_LEAF AS n INT;
BEGIN
    SELECT COUNT(*) INTO n FROM qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq;
END;
/
CREATE OR REPLACE PROCEDURE BISON_DIAG_CALLER AS
BEGIN
    BISON_DIAG_LEAF();
END;
/
CALL BISON_DIAG_CALLER();
DROP PROCEDURE BISON_DIAG_CALLER;
DROP PROCEDURE BISON_DIAG_LEAF;

CREATE OR REPLACE PACKAGE BISON_DIAG_PKG AS
    PROCEDURE p;
END;
/
CREATE OR REPLACE PACKAGE BODY BISON_DIAG_PKG AS
    PROCEDURE p AS n INT;
    BEGIN
        SELECT COUNT(*) INTO n FROM BISON_DIAG_PKG_T;
    END;
END;
/
CALL BISON_DIAG_PKG.p();
CREATE TABLE BISON_DIAG_PKG_T(n INT);
CALL BISON_DIAG_PKG.p();
DROP PACKAGE BODY BISON_DIAG_PKG;
DROP PACKAGE BISON_DIAG_PKG;
DROP TABLE BISON_DIAG_PKG_T;

-- Exercise Bison source locations and parameter mappings with isolated objects.
drop trigger if exists BISON_LOC_P2_TRG_EXPR;
drop trigger if exists BISON_LOC_P2_TRG_SQL;
drop procedure if exists BISON_LOC_P2_PROC;
drop table if exists BISON_LOC_P2_T;
create table BISON_LOC_P2_T(id int);
set serveroutput on;

-- Map a single-line DEFAULT fragment back to its original semicolon.

DECLARE v INT := 1 + ; BEGIN NULL; END;
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Map multiline expressions inside nested blocks to the original source.

BEGIN
    DECLARE
        v INTEGER :=
            1 +
            ;
    BEGIN NULL; END;
END;
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Keep stored procedure locations when SELECT INTO is rewritten.

CREATE PROCEDURE BISON_LOC_P2_PROC AS
    v INT;
BEGIN
    SELECT 1 + INTO v FROM sys_dummy;
END;
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Map an expression after rewriting a trigger :new reference.

CREATE TRIGGER BISON_LOC_P2_TRG_EXPR
BEFORE INSERT ON BISON_LOC_P2_T
FOR EACH ROW
BEGIN
    :new.id := :new.id + ;
END;
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Map static SQL after rewriting a trigger :new reference.

CREATE TRIGGER BISON_LOC_P2_TRG_SQL
BEFORE INSERT ON BISON_LOC_P2_T
FOR EACH ROW
BEGIN
    INSERT INTO BISON_LOC_P2_T VALUES (:new.id + );
END;
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Keep CRLF line boundaries and UTF-8 byte columns in error locations.

DECLARE
    x INT;
BEGIN
    x := LENGTH('中文') + ;
END;
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Preserve the original token location through a top-level CALL wrapper.

CALL dbe_output.print_line(1 + );

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Locate multiline SQL EOF after the client submits the slash-delimited buffer.

SELECT
1 +
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Preserve binding names across static SQL, expressions, conditions and calls.

BEGIN
    EXECUTE IMMEDIATE 'declare a int; begin
        select :x - :y into a from sys_dummy;
        dbe_output.print_line(a);
        a := :y - :x;
        dbe_output.print_line(a);
        if :x > :y then
            dbe_output.print_line(:x - :y);
        end if;
    end;' USING 47, 13;
END;
/

-- Preserve binding names when expressions precede static SQL.

BEGIN
    EXECUTE IMMEDIATE 'declare a int; begin
        a := :x - :y;
        dbe_output.print_line(a);
        select :y - :x into a from sys_dummy;
        dbe_output.print_line(a);
    end;' USING 47, 13;
END;
/

-- Keep an independent dynamic block in its own parameter namespace.

BEGIN
    EXECUTE IMMEDIATE 'declare a int; begin
        a := :x - :y;
        execute immediate ''begin dbe_output.print_line(:x - :y); end;'' using :y, :x;
        dbe_output.print_line(:x - :y);
    end;' USING 47, 13;
END;
/

-- Keep the EXECUTE location and the inner SQL location for an unterminated string.

BEGIN
    EXECUTE IMMEDIATE 'SELECT ''broken';
END;
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Keep the EXECUTE location and the inner SQL location for an unterminated comment.

BEGIN
    EXECUTE IMMEDIATE 'SELECT 1 /* broken';
END;
/

-- Verify SQL recovery in the same session.

SELECT 1 FROM sys_dummy;

-- Verify PL recovery in the same session.

BEGIN
    NULL;
END;
/

-- Verify custom expected-token diagnostics and same-session recovery.
SELECT 1 FROM sys_dummy FOR UPDATE WAIT;
SELECT 1 + NULLS FIRST FROM sys_dummy;
SELECT 1 + ERROR ON EMPTY FROM sys_dummy;
BEGIN
    NULL
END;
/
DECLARE v INT := 0; BEGIN v := v + 1; dbe_output.print_line(v); END;
/
SELECT 1 FROM sys_dummy;

-- LAC must accept a quoted declaration at a stored-body boundary.
CREATE PROCEDURE BISON_LAC_QUOTED_PROC AS
    "v" NUMBER := 7;
BEGIN
    dbe_output.print_line("v");
END;
/
CALL BISON_LAC_QUOTED_PROC();
DROP PROCEDURE BISON_LAC_QUOTED_PROC;

begin
	DBE_STD.THROW_EXCEPTION (0, '特殊值0'); --error
end;
/

DECLARE
    z INT := 0;
BEGIN
    BEGIN
        NULL;
    END;
    z := 1 / z;
END;
/

DECLARE
    z INT := 0;
    v INT := 1 / z;
BEGIN
    NULL;
END;
/

DECLARE
    z INT := 0;
BEGIN
    CASE
        WHEN 1 / z > 0 THEN NULL;
        ELSE NULL;
    END CASE;
END;
/

DECLARE
    CURSOR c IS SELECT 1 FROM sys_dummy;
BEGIN
    CLOSE c;
END;
/

BEGIN
    GOTO pl_loc_missing;
END;
/

DROP TABLE IF EXISTS BISON_LINE_LOC_T PURGE;
CREATE TABLE BISON_LINE_LOC_T (n INT);
DECLARE
    z INT := 0;
BEGIN
    FORALL i IN 1 .. 1
        INSERT INTO BISON_LINE_LOC_T VALUES (1 / z);
END;
/
DROP TABLE BISON_LINE_LOC_T PURGE;

DECLARE
    z INT := 0;
BEGIN
    CASE
        WHEN FALSE THEN NULL;
        WHEN 1 / z > 0 THEN NULL;
        ELSE NULL;
    END CASE;
END;
/

BEGIN
    CASE 2
        WHEN 1 THEN NULL;
        WHEN 2 THEN
            CASE
                WHEN TRUE THEN DBE_OUTPUT.PRINT_LINE(17);
                ELSE DBE_OUTPUT.PRINT_LINE(99);
            END CASE;
        ELSE DBE_OUTPUT.PRINT_LINE(98);
    END CASE;
END;
/

CREATE OR REPLACE PROCEDURE BISON_LINE_LOC_EXCEPT AS
BEGIN
    RAISE NO_DATA_FOUND;
EXCEPTION
    WHEN NO_DATA_FOUND THEN
        BEGIN
            NULL;
        END;
END;
/
CALL BISON_LINE_LOC_EXCEPT();
SELECT LINE_TYPE, LOC_LINE
FROM TABLE(DBA_PROC_DECODE('SYS', 'BISON_LINE_LOC_EXCEPT', 'PROCEDURE'))
WHERE LINE_TYPE IN ('LINE_END_WHEN', 'LINE_END_EXCEPTION')
ORDER BY LINE_NUM;
DROP PROCEDURE BISON_LINE_LOC_EXCEPT;

drop trigger if exists BISON_LOC_P2_TRG_EXPR;
drop trigger if exists BISON_LOC_P2_TRG_SQL;
drop procedure if exists BISON_LOC_P2_PROC;
drop table if exists BISON_LOC_P2_T;
-- OPEN FOR (SELECT ...) is static SQL. One parenthesis pair is not part of the query.
set serveroutput on;
declare
    c sys_refcursor;
    n int;
    sql_text varchar2(200);
begin
    open c for (select /*+partition_parallel(partition,4,16)*/ 41 as n from sys_dummy);
    fetch c into n;
    close c;
    dbe_output.print_line(n);
    open c for (select abs(7) + count(*) from (select 1 as n from sys_dummy) s);
    fetch c into n;
    close c;
    dbe_output.print_line(n);
    open c for select 42 as n from sys_dummy;
    fetch c into n;
    close c;
    dbe_output.print_line(n);
    sql_text := 'select 43 as n from sys_dummy';
    open c for sql_text;
    fetch c into n;
    close c;
    dbe_output.print_line(n);
    open c for (sql_text);
    fetch c into n;
    close c;
    dbe_output.print_line(n);
    open c for 'select :1 as n from sys_dummy' using 45;
    fetch c into n;
    close c;
    dbe_output.print_line(n);
    sql_text := 'select :1 as n from sys_dummy';
    open c for (sql_text) using 46;
    fetch c into n;
    close c;
    dbe_output.print_line(n);
end;
/

create or replace view bison_pl_scope_v as
    select r.price + fee as total from (select 8 price, 2 fee from sys_dummy) r;
declare
    fee int := 3;
begin
    for r in (select total + fee as amount from bison_pl_scope_v) loop
        dbe_output.print_line(r.amount);
    end loop;
end;
/
drop view bison_pl_scope_v;
set serveroutput off;

-- Local temporary tables are resolved after EXECUTE IMMEDIATE creates them.
alter system set local_temporary_table_enabled = true scope = memory;
set serveroutput on;
declare
    v_value int;
begin
    for i in 1..3 loop
        execute immediate 'drop table if exists #bison_pl_ltt';
        execute immediate 'create temporary table #bison_pl_ltt(a int)';
        insert into #bison_pl_ltt values(i);
        update #bison_pl_ltt set a = a + i returning a into v_value;
        dbe_output.print_line(v_value);
        select a into v_value from #bison_pl_ltt;
        dbe_output.print_line(v_value);
    end loop;
end;
/
drop table if exists #bison_pl_ltt;
-- Keep Bison token spelling and bind repeated variables in source order.
declare
    type id_tab_t is table of int index by binary_integer;
    v_ids id_tab_t;
    a int := 7;
    v_value int;
    v_note varchar(80);
begin
    execute immediate 'create temporary table #bison_pl_ltt(a int)';
    insert into #bison_pl_ltt(a) values(a::integer + a);
    update #bison_pl_ltt t set a = t.a + a
        returning t.a, 'into from # literal' into v_value, v_note;
    dbe_output.print_line(v_value || ':' || v_note);
    select t.a + a, 'quote'' into from' into v_value, v_note
        from U&"\0023BISON_PL_LTT" t;
    dbe_output.print_line(v_value || ':' || v_note);
    v_ids(1) := 1;
    v_ids(2) := 2;
    forall i in 1..2
        insert into #bison_pl_ltt values(v_ids(i));
    select sum(t.a) into v_value from #bison_pl_ltt t;
    dbe_output.print_line(v_value);
end;
/
-- Preserve the cursor position and the filter in deferred SQL.
declare
    cursor c is select a from #bison_pl_ltt where a <= 2 for update;
begin
    for r in c loop
        delete from #bison_pl_ltt where current of c and a >= 2;
    end loop;
end;
/
select a from #bison_pl_ltt order by a;
drop table if exists #bison_pl_ltt;
-- A CTE temp table is created by earlier dynamic SQL, so CREATE PROCEDURE must not resolve it yet.
create or replace procedure bison_pl_with_ltt_proc as
    v int;
begin
    execute immediate 'drop table if exists #bison_pl_with_t';
    execute immediate 'create temporary table #bison_pl_with_t(a int)';
    execute immediate 'insert into #bison_pl_with_t values(9)';
    with q as (select a from #bison_pl_with_t) select a into v from q;
    dbe_output.print_line(v);
end;
/
call bison_pl_with_ltt_proc;
drop procedure bison_pl_with_ltt_proc;
drop table if exists #bison_pl_with_t;

create or replace function bison_pl_fetch_field_f(num int) return clob
is
    v_lang clob := '';
begin
    for i in 1 .. num loop
        v_lang := v_lang || 'e';
    end loop;
    return v_lang;
end;
/

declare
    type type_name is record(id int, c_clob clob not null default bison_pl_fetch_field_f(20));
    rd type_name;
    c2 sys_refcursor;
    cursor c is select 7 from sys_dummy;
begin
    open c2 for select 10 from sys_dummy;
    fetch c2 into rd.id;
    close c2;
    dbe_output.print_line('result is ' || rd.id);
    dbe_output.print_line('result is ' || rd.c_clob);
    open c;
    fetch c into rd.id;
    close c;
    dbe_output.print_line('cursor is ' || rd.id);
end;
/

drop function bison_pl_fetch_field_f;
declare
    v_date date := to_date('2018-7-27 20:02:59', 'YYYY-MM-DD HH:MI:SS');
begin
    null;
end;
/
select to_timestamp(
    '2018-7-27 20:02:59', 'YYYY-MM-DD HH12:MI:SS') from sys_dummy;
-- Report the start of the default or update expression, even when it is parenthesized.
create table bison_errloc_ds (d interval day(1) to second default
(interval '12' day));
create table bison_errloc_ds (d interval day(1) to second default (interval '2' day) on update
(interval '12' day));
create table bison_errloc_ds (d interval day(2) to second default (interval '12' day));
drop table bison_errloc_ds purge;
-- Report the invalid argument in SQL and in the innermost PL error.
select add_months(c, 1) from (select 'dbcd' c from sys_dummy);
select unix_timestamp('05-MAY-07') from sys_dummy;
declare
    n number := 10000000;
    v interval day to second;
begin
    v := numtodsinterval(n, 'DAY');
end;
/
set serveroutput off;
alter system set local_temporary_table_enabled = false scope = memory;

alter system set use_bison_parser = false;

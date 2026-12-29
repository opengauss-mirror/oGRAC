alter system set use_bison_parser = true scope=memory;

create table bison_upd_t (id int, v varchar2(10), n int);
insert into bison_upd_t values (1, 'a', 10), (2, 'b', 20);

declare
    v int;
begin
    update bison_upd_t set v = 'X' where id = 1;
end;
/
select * from bison_upd_t order by id;

declare
    v int;
begin
    update bison_upd_t set (id, v) = (select 3, 'M' from sys_dummy) where id = 1;
end;
/
select * from bison_upd_t order by id;

create or replace procedure bison_upd_p(k int) is
    v varchar2(10) := 'P';
    n int := 8;
begin
    update bison_upd_t set v = v, n = n + 1 where id = k;
end;
/
call bison_upd_p(3);
select * from bison_upd_t order by id;

declare
    v varchar2(10) := 'Y';
begin
    update bison_upd_t t set (v, n) = (select v, 11 from sys_dummy) where t.id = 2;
    update bison_upd_t t set t.v = 'T' where t.id = 3;
end;
/
select * from bison_upd_t order by id;

declare
    missing_col int;
begin
    update bison_upd_t set missing_col = 1;
end;
/
drop procedure bison_upd_p;
drop table bison_upd_t purge;

alter system set use_bison_parser = false scope=memory;

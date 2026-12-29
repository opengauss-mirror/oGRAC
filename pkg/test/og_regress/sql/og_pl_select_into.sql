alter system set use_bison_parser = true scope=memory;
set serveroutput on;

-- All branches read the value from the start of the current statement.
declare
    v clob := 'abc';
begin
    select * into v from (select v||'1234' from sys_dummy union select v||'1234' from sys_dummy);
    dbe_output.print_line(v);
    select * into v from (select v||'1234' from sys_dummy union select v||'1234' from sys_dummy);
    dbe_output.print_line(v);
    select * into v from
        ((select v||'1234' from sys_dummy union select v||'1234' from sys_dummy)
         union
         (select v||'1234' from sys_dummy union select v||'1234' from sys_dummy));
    dbe_output.print_line(v);
end;
/

-- A real second row must not disappear after the first assignment.
declare
    v int := 1;
begin
    select * into v from (select v from sys_dummy union select v+1 from sys_dummy);
end;
/

declare
    v int := 1;
begin
    select * into v from (select v+1 from sys_dummy union all select v+1 from sys_dummy);
end;
/

-- Later columns and dynamic bind arguments must also see the original values.
declare
    a int := 1;
    b int := 2;
begin
    select b,a into a,b from sys_dummy;
    dbe_output.print_line(a||','||b);
    execute immediate 'select * from (select :x+1 from sys_dummy union select :y+1 from sys_dummy)'
        into a using a,a;
    dbe_output.print_line(a);
end;
/

-- A record is assigned only once. An empty result must still raise NO_DATA_FOUND.
declare
    type rec is record (x int, y varchar2(30));
    r rec;
begin
    r.x := 1;
    r.y := 'xyz';
    select * into r from
        (select r.x+1,r.y||'!' from sys_dummy union select r.x+1,r.y||'!' from sys_dummy);
    dbe_output.print_line(r.x||','||r.y);
    select r.x+1 into r.x from sys_dummy where 1=0;
end;
/

alter system set use_bison_parser = false scope=memory;

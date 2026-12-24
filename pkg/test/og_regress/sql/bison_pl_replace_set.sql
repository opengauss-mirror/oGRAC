alter system set use_bison_parser = true scope=memory;

create table bison_repl_t (id int primary key, score int);
insert into bison_repl_t values (1, 80);
create or replace procedure bison_repl_p(p_score int) as
begin
    replace into bison_repl_t set id = 1, score = p_score;
    replace into bison_repl_t set bison_repl_t.id = 2, score = 90;
    replace into bison_repl_t r set r.id = 3, r.score = 85;
end;
/
call bison_repl_p(95);

begin
    replace into bison_repl_t set wrong_t.id = 4;
end;
/
begin
    replace into bison_repl_t set wrong_owner.bison_repl_t.id = 5;
end;
/
select id, score from bison_repl_t order by id;
drop procedure bison_repl_p;
drop table bison_repl_t purge;

alter system set use_bison_parser = false scope=memory;

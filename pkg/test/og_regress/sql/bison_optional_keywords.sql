alter system set use_bison_parser = true scope=memory;
create table bison_repl_opt (id int primary key, v int);
replace bison_repl_opt (id, v) values (1, 10);
select id, v from bison_repl_opt;
replace into bison_repl_opt values (1, 11);
replace bison_repl_opt values (2, 20);
replace bison_repl_opt (v, id) select 20, 3 from sys_dummy;
replace /*+ THROW_DUPLICATE */ bison_repl_opt select 4, 40 from sys_dummy;
replace bison_repl_opt r set r.id = 4, r.v = 11;
select id, v from bison_repl_opt order by id;
select group_concat(all dummy) from sys_dummy;
select group_concat(all v order by v separator '|') as with_all,
       group_concat(v order by v separator '|') as by_default,
       group_concat(distinct v order by v separator '|') as dedup
from bison_repl_opt;
select group_concat(distinct all dummy) from sys_dummy; --error
drop table bison_repl_opt purge;
alter system set use_bison_parser = false scope=memory;

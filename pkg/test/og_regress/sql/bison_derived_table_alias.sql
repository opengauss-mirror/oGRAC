alter system set use_bison_parser = true scope = memory;

drop table if exists bison_derived_alias_t purge;
create table bison_derived_alias_t(id int, v int);
insert into bison_derived_alias_t values(1, 10);
insert into bison_derived_alias_t values(2, 20);
commit;

select t.* from (select id, v from bison_derived_alias_t) t(c1, c2) where c1 = 1;

drop table if exists bison_derived_alias_t purge;
alter system set use_bison_parser = false scope = memory;

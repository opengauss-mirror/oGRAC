alter system set use_bison_parser = true scope = memory;

drop table if exists bison_derived_alias_t purge;
create table bison_derived_alias_t(id int, v int);
insert into bison_derived_alias_t values(1, 10);
insert into bison_derived_alias_t values(2, 20);
commit;

select t.* from (select id, v from bison_derived_alias_t) t(c1, c2) where c1 = 1;
select t.x, t.y from (select * from bison_derived_alias_t) t(x, y) where t.x = 1;
select * from (select * from bison_derived_alias_t) t(x); --error
with q as (select id from bison_derived_alias_t) select t.x from q t(x) where t.x = 2;
with q as (select id from bison_derived_alias_t)
select u.id, t.x from q u, (q) t(x) where u.id = t.x order by u.id;
select * from (select id as original_id, v from bison_derived_alias_t) t(c1, c2); --error

drop table if exists bison_derived_alias_t purge;
alter system set use_bison_parser = false scope = memory;

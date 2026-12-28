alter system set use_bison_parser = true scope=memory;
create table bison_values_width (a int, b int);
insert into bison_values_width (a, b) values (1, 10), (2); --error
insert into bison_values_width values (3, 30), (4, 40, 41); --error
insert into bison_values_width values (5, 50), (6, 60), (7); --error
insert into bison_values_width values (10, 11),
    (12); --error
insert into bison_values_width values (13, 14),
    (15, 16, 17); --error
select count(*) as row_count from bison_values_width;
insert into bison_values_width (a, b) values (8, 80), (9, 90);
select a, b from bison_values_width order by a;
drop table bison_values_width purge;
alter system set use_bison_parser = false scope=memory;

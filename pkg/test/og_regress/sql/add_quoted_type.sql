alter system set use_bison_parser = false scope = memory;
create table add_quoted_type (id int);
alter table add_quoted_type add column u /* type */ "INT" unsigned;
alter table add_quoted_type add (s "Short" signed default -1, n "INT");
insert into add_quoted_type (id, u, n) values (1, 4294967295, -2);
insert into add_quoted_type (id, u) values (2, -1); --error
select id, u, s, n from add_quoted_type;

alter system set use_bison_parser = true scope = memory;
alter table add_quoted_type add (b "BINARY_INTEGER" unsigned, v "VARCHAR2"(8));
insert into add_quoted_type (id, b, v) values (3, 4294967295, 'ok');
select id, s, b, v from add_quoted_type where id = 3;
alter table add_quoted_type add z "no_such_type"; --error
alter table add_quoted_type add z; --error
drop table add_quoted_type purge;
alter system set use_bison_parser = false scope = memory;

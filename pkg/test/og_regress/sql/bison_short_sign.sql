alter system set use_bison_parser = true scope = memory;

create table bison_short_sign (s short signed, u short unsigned);
insert into bison_short_sign values (-1, 4294967295);
insert into bison_short_sign values (1, -1); --error
savepoint short;
insert into bison_short_sign values (2, 3);
rollback to short;
select s short, u from bison_short_sign;
with q as (select s from bison_short_sign) select short.v from q short(v);
drop table bison_short_sign purge;
create table bison_short_sign (s ushort signed); --error

alter system set use_bison_parser = false scope = memory;

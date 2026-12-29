alter system set use_bison_parser = true scope = memory;

create table bison_quoted_int (
    i "INT" unsigned, j "InTeGeR" signed, k "tinyint" unsigned,
    l "SMALLINT" signed, m "short" unsigned, n "BINARY_INTEGER" unsigned,
    p "BIGINT" signed, q "BINARY_BIGINT" signed
);
insert into bison_quoted_int values (4294967295, -1, 1, -2, 2, 3, -4294967296, 4294967296);
insert into bison_quoted_int (i) values (-1); --error
select i, j, k, l, m, n, p, q from bison_quoted_int;
select cast(i as integer unsigned) as u, j::int signed as s from bison_quoted_int;
drop table bison_quoted_int purge;

create table bison_quoted_int (i "BIGINT" unsigned); --error
create table bison_quoted_int (i "BINARY_BIGINT" unsigned); --error
create table bison_quoted_int (i "UINT" signed); --error

alter system set use_bison_parser = false scope = memory;

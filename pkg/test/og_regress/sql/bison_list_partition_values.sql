alter system set use_bison_parser = true scope = memory;

-- Combine flat and explicit partitions; the default catches unmatched combinations.
create table bison_list_pair (a int, b int) partition by list(a,b) (
    partition p0 values (1,2,3,4),
    partition p1 values ((1,3),(3,2)),
    partition pd values (default));
insert into bison_list_pair values (1,2);
insert into bison_list_pair values (3,4);
insert into bison_list_pair values (1,3);
insert into bison_list_pair values (3,2);
insert into bison_list_pair values (1,4);
select 'P0' part,a,b from bison_list_pair partition(p0)
union all select 'P1',a,b from bison_list_pair partition(p1)
union all select 'PD',a,b from bison_list_pair partition(pd) order by 1,2,3;
drop table bison_list_pair purge;

-- A single-column parent and three-column LIST subpartition use different key widths.
create table bison_list_sub (k int, a int, b int, c int) partition by list(k) subpartition by list(a,b,c) (
    partition p0 values (7,8) (subpartition s0 values (1,2,3,4,5,6), subpartition sd values (default)));
insert into bison_list_sub values (7,1,2,3);
insert into bison_list_sub values (8,4,5,6);
insert into bison_list_sub values (7,1,5,6);
select 'S0' part,k,a,b,c from bison_list_sub subpartition(s0)
union all select 'SD',k,a,b,c from bison_list_sub subpartition(sd) order by 1,2,3,4,5;
drop table bison_list_sub purge;

-- Reject incomplete keys, wrong tuple widths and both orders of mixed notation.
create table bison_list_bad (a int,b int) partition by list(a,b) (partition p0 values (1,2,3));
create table bison_list_bad (a int,b int) partition by list(a,b) (partition p0 values ((1,2,3,4)));
create table bison_list_bad (a int,b int,c int) partition by list(a,b,c) (partition p0 values ((1,2,3),(4,5)));
create table bison_list_bad (a int,b int) partition by list(a,b) (partition p0 values ((1,2),3,4));
create table bison_list_bad (a int,b int) partition by list(a,b) (partition p0 values (1,(2,3)));

-- Check every completed key, including duplicates across partitions and a bad value in the second group.
create table bison_list_bad (a int,b int) partition by list(a,b) (partition p0 values (1,2,1,2));
create table bison_list_bad (a int,b int) partition by list(a,b)
    (partition p0 values (1,2,3,4), partition p1 values ((3,4)));
create table bison_list_bad (a int,b int) partition by list(a,b) (partition p0 values (1,2,3,'x'));
select count(*) as failed_table_count from my_tables where table_name = 'BISON_LIST_BAD';

alter system set use_bison_parser = false scope = memory;

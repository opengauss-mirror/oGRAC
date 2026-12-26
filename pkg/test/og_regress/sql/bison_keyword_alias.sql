alter system set use_bison_parser = true scope = memory;

-- Unquoted select-list aliases without AS.
select 1 TyPe, 2 format, 3 path, 4 key, 5 position from sys_dummy;
select 6 precision, 7 timestamp, 8 interval, 9 boolean, 10 text from sys_dummy;
select 11 leading, 12 trailing, 13 both, 14 escape from sys_dummy;
select 15 over, 16 partition, 17 range, 18 preceding, 19 following from sys_dummy;

-- END can follow a complete CASE as an alias, but cannot terminate it twice inside an expression.
select case 1 when case 1 when 1 then 1 end then 100 else 200 end end from sys_dummy;
select (1 + case when 1=1 then 7 end end) from sys_dummy; --error
select t.name from (select count(b.name) name from (select 1 as name from sys_dummy) b) t;

-- INT can be a datatype, a bare alias, and an ORDER BY reference.
select cast(20 as int) int from sys_dummy order by int;
select distinct dbe_util.edit_distance_similarity(520,521) id, dbe_util.edit_distance(null,1122) int from sys_dummy order by 1;
select distinct dbe_util.edit_distance(520,521) id, dbe_util.edit_distance(1122,1100) int from sys_dummy order by 1;

-- Resolve the aliases in ORDER BY and in the outer query.
select n leading, n trailing, n both
from (select 1 n from sys_dummy union all select 2 n from sys_dummy) t
order by leading desc, trailing, both;
select t.leading, trailing, t.both from (select 1 leading, 2 trailing, 3 both from sys_dummy) t;
select count(*) over from sys_dummy order by over;
select percent from (select 12 percent from sys_dummy) where percent > 10;

-- TRIM direction keywords also work as ordinary column names.
create table bison_kw_columns (leading int, trailing int, both int);
insert into bison_kw_columns (leading, trailing, both) values (1, 10, 100), (2, 20, 200);
update bison_kw_columns set both = leading + trailing where leading = 1;
select leading, t.trailing, both from bison_kw_columns t where leading > 0 order by both desc;
drop table bison_kw_columns purge;

-- A direction followed by FROM or a signed expression must still select the TRIM option.
select trim(leading from leading) || '!' as l, trim(trailing from trailing) || '!' as r, trim(both from both) as b
from (select ' ab ' leading, ' cd ' trailing, ' ef ' both from sys_dummy) t;
select trim(leading +1 from '11abc1') as l, trim(trailing -1 from '-1abc-1') as r, trim(both +1 from '11abc1') as b from sys_dummy;
select trim(leading) as l, trim(trailing) as r, trim(both) as b
from (select ' ab ' leading, ' cd ' trailing, ' ef ' both from sys_dummy) t;

-- The same words must still introduce TRIM options, window clauses and LIKE escapes.
select trim(leading 'x' from 'xabcx') leading, trim(trailing 'x' from 'xabcx') trailing,
       trim(both 'x' from 'xabcx') both from sys_dummy;
select sum(n) over (partition by k order by n rows between 1 preceding and 1 following) over
from (select 7 n, 1 k from sys_dummy) t;
select 1 escape from sys_dummy where 'a_b' like 'a!_b' escape '!';
select cast(1 as double precision) precision from sys_dummy;

-- Oracle reserved words still require quotes as bare aliases.
select 1 row from sys_dummy; --error
select 1 size from sys_dummy; --error
select 1 comment from sys_dummy; --error
select 1 integer from sys_dummy; --error
select 1 "ROW", 2 "SIZE", 3 "COMMENT" from sys_dummy;

alter system set use_bison_parser = false scope = memory;

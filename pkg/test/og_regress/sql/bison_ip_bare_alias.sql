alter system set use_bison_parser = true scope = memory;

-- IP is a non-reserved keyword and can be used as a bare SELECT alias.
select 1 ip;
select case when 1 = 1 then 7 end iP;

-- Keep the scalar subquery inside CASE and resolve the alias in ORDER BY.
select case when t.id = 1 then (select 7 from sys.sys_dummy) end ip
from (select 1 as id from sys.sys_dummy) t order by ip;

select case when 1 = 1 then 7 end as ip;
select case when 1 = 1 then 7 end "IP";
select 8 year, 9 time;

alter system set use_bison_parser = false scope = memory;

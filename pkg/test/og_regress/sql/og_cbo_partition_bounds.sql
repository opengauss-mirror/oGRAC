-- Keep statistics absent and scan 65 composite LIST partitions to cover the CBO sampling bound.
declare
    ddl_sql varchar2(32767) := 'create table cbo_part_bound_t (id integer, sub_id integer) partition by list(id) subpartition by list(sub_id) (';
begin
    for i in 0..64 loop
        if i > 0 then
            ddl_sql := ddl_sql || ',';
        end if;
        ddl_sql := ddl_sql || 'partition p' || i || ' values (' || i || ') (subpartition sp' || i || ' values (' || i || '))';
    end loop;
    execute immediate ddl_sql || ')';
end;
/

declare
begin
    for i in 0..64 loop
        insert into cbo_part_bound_t values(i, i);
    end loop;
    commit;
end;
/

select id, rank(4) within group (order by id) as "rank"
from cbo_part_bound_t
group by id
order by id;

-- Resolve a nonconstant key at execution, including partitions after the first.
analyze table cbo_part_bound_t compute statistics;
explain select id from cbo_part_bound_t partition for ((select max(id) from cbo_part_bound_t));
select id from cbo_part_bound_t partition for ((select max(id) from cbo_part_bound_t));
select id from cbo_part_bound_t partition for ((select min(id) from cbo_part_bound_t))
where rowid = (select p.rowid from cbo_part_bound_t p where p.id = 64 limit 1);
select id from cbo_part_bound_t partition for ((select max(id) from cbo_part_bound_t))
where rowid = (select p.rowid from cbo_part_bound_t p where p.id = 64 limit 1);

-- A physical row address cannot override a named partition or subpartition.
select id from cbo_part_bound_t partition (p1)
where rowid = (select p.rowid from cbo_part_bound_t p where p.id = 64 limit 1);
select id from cbo_part_bound_t subpartition (sp64)
where rowid = (select p.rowid from cbo_part_bound_t p where p.id = 1 limit 1);

drop table cbo_part_bound_t;

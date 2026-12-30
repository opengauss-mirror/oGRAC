alter system set use_bison_parser = true;
-- Reject overlong bind names in the scanner.
select :pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp from sys_dummy; --error
select $0000000000000000000000000000000000000000000000000000000000000001 from sys_dummy; --error
drop table if exists bison_comment_escape_t;
create table bison_comment_escape_t(id int);
insert into bison_comment_escape_t select /* This is \/* a nested \*\/ comment */ 1;
insert into bison_comment_escape_t select /* This is \*/ a nested \*\/ comment */ 2;
insert into bison_comment_escape_t select /* outer \\/* nested */ still outer */ 3;
drop table bison_comment_escape_t;
-- Reject standalone parameter lists without a PL compilation context.
(x int); --error
(x in int); --error
((x int)); --error
( /* gap */ x int); --error
(select 1 as probe_result from sys_dummy);

drop table if exists bison_t1;
create table bison_t1 (a int, b char(10));
insert into bison_t1 values (1,'abc');
insert into bison_t1 values (1,'abc'), (2, 'abc');
insert into sys.bison_t1 values (1,'abc'), (2, 'abc');
insert sys.bison_t1 values (1,'abc'), (2, 'abc');
insert into bison_t1(a,b) values (1,'abc'), (2, 'abc');
insert into bison_t1(sys.bison_t1.a, bison_t1.b) values (1,'abc'), (2, 'abc');
insert into bison_t1 tbison_t1(sys.bison_t1.a, tbison_t1.b) values (1,'abc'), (2, 'abc');
insert into bison_t1 as values(sys.bison_t1.a, bison_t1.b) values (1,'abc'), (2, 'abc');
insert into bison_t1 values(sys.bison_t1.a, bison_t1.b) values (1,'abc'), (2, 'abc'); --error
insert into bison_t1(sys.bison_t1.a, bison_t2.b) values (1,'abc'), (2, 'abc'); --error

drop table bison_t2;
create table bison_t2 (a int primary key, b int);
insert into bison_t2 values (1,1);
insert ignore into bison_t2 values (1,1);
insert into bison_t2 values (1,1); --error

insert /*+parallel(10)*/ into bison_t2 values (1,1);
insert /*+parallel(10)*/ into bison_t2(a, b) values (1,1);
insert /*+opt_param(abc=true)*/ into bison_t2 values (1,1);
insert /*+db_version(=abc)*/ into bison_t2 values (1,1);
insert /*+db_version(==abc)*/ into bison_t2 values (1,1);

drop table bison_t1;
drop table bison_t2;
create table bison_t1 (a int);
create table bison_t2 (a int);
insert into bison_t2 values (1), (2);
insert all into bison_t1(a) values ((select max(a) from bison_t2)) select 1 from sys_dummy;
select a from bison_t1;
insert all into bison_t1 values (1) into bison_t1 values (2) select a from bison_t2;
insert all into bison_t1 values (1) into bison_t1 values (2) select 1;
insert all into bison_t1 (a) values (1) into bison_t1 (a) values (2) select 1;
insert all into bison_t1 (a) values (1) into bison_t1 values (2) select 1; --error

insert into bison_t1 select a from bison_t2;
insert into bison_t1(a) select a from bison_t2;

drop table bison_t1;
create table bison_t1 (a int primary key, b int);
insert into bison_t1 values (1,1);
insert into bison_t1 values (1,2) on duplicate key update b = 2;

-- values() is the incoming column in ON DUPLICATE KEY UPDATE.
-- Reuse bison_t1's primary key; a new key would shift later _PK_SYS_ names.
drop table if exists bison_values_fn_src2;
drop table if exists bison_values_fn_src;
create table bison_values_fn_src(id int, c_num int);
create table bison_values_fn_src2(id int, c_num int);
insert into bison_values_fn_src values (1, 30);
insert into bison_values_fn_src2 values (1, 99);
insert /*+partition_parallel(partition,4,2)*/ into bison_t1(a, b)
select t1.id, t1.c_num from (select * from bison_values_fn_src where id = 1) t1
join bison_values_fn_src2 t2 on t1.id = t2.id
on duplicate key update b = values(b);
select a, b from bison_t1;
update bison_t1 set b = 2 where a = 1;
insert into bison_t1(a, b)
select t1.id, t1.c_num from (select * from bison_values_fn_src where id = 1) t1
join bison_values_fn_src2 t2 on t1.id = t2.id
on duplicate key update b = b;
select a, b from bison_t1;
insert into bison_t1 values (2, 8);
select a, b from bison_t1 order by a;
insert into bison_t1(a, b) select 1, 1 from sys_dummy on duplicate key update b = values(1); --error
drop table bison_values_fn_src2;
drop table bison_values_fn_src;

drop table bison_t1;
create table bison_t1 (a int primary key, b int, c int);
insert into bison_t1 values (1,1,1);
insert into bison_t1 values (1,2,3) on duplicate key update (a, b) = (select 1,2), c = 4;
insert into bison_t1 values (1,2,3) on duplicate key update (a, b) = (1,2), c = 4; --error

insert into bison_t1 values (1, 1, 1) returning a; --error
insert into bison_t1 values (1, 1) returning a; --error

declare
	tmp int;
begin
	insert into bison_t1 values (1,2,3) on duplicate key update (a, b) = (select 1,2), c = 4 returning c into tmp;
	dbe_output.print_line(tmp);
end;
/

drop table bison_t1;
create table bison_t1 (a int, b int);
insert into bison_t1 values (1, 1);
insert into bison_t1 values (2, 2);
delete bison_t1;
delete from bison_t1;

insert into bison_t1 values (1, 1);
insert into bison_t1 values (2, 2);
delete from bison_t1 where a;
delete from bison_t1 where (a);
delete from bison_t1 where (a = 2);

delete from bison_t1 where not a;
delete from bison_t1 where not (a = 2);

delete from bison_t1 where a = 1 and b = 2;

insert into bison_t1 values (0, 0), (1, 2);
delete from bison_t1 where a = 0 or b = 2;

insert into bison_t1 values (1,1), (2,2), (3,3);
delete from bison_t1 where a = 2;
delete from bison_t1 where a > 1;
delete from bison_t1 where a < 2;

delete from bison_t1 where a = (select 1);

insert into bison_t1 values (1,1), (2,2), (3,3);
delete from bison_t1 where a >= 2;
delete from bison_t1 where a <= 2;
delete from bison_t1 where a <> 2;

insert into bison_t1 values (1,1), (2,2), (3,3);
delete from bison_t1 where a = any (2,3);
delete from bison_t1 where a = any (select 1);
delete from bison_t1 where a = any ((select 1), (select 3));
delete from bison_t1 where a = any (select 1,2); --error

delete from bison_t1 where a > any (2, 5);
delete from bison_t1 where a > all (2, 5);
delete from bison_t1 where a < any ((select 1), (select 3));
delete from bison_t1 where a <= any ((select 1), (select 3));

delete from bison_t1 where a in (2, 3);
delete from bison_t1 where a in (select 1);
delete from bison_t1 where a in ((select 1), (select 2));

delete from bison_t1 where a not in (2, 3);
delete from bison_t1 where a not in ((select 1), (select 2));

-- Subqueries in a comparison expression list are scalar expressions, while a single nested
-- subquery keeps list semantics even when it is wrapped in additional parentheses.
delete from bison_t1 where a = all ((select 2) - 1, (select 1, 1)); --error
delete from bison_t1 where a > any ((select 2) - 1, (select 1, 1)); --error
delete from bison_t1 where a < some ((select 2) - 1, (select 1, 1)); --error
delete from bison_t1 where a >= all ((select 2) - 1, (select 1, 1)); --error
delete from bison_t1 where a in ((select 2) - 1, (select 1, 1)); --error
delete from bison_t1 where a not in ((select 2) - 1, (select 1, 1)); --error
delete from bison_t1 where a = all ((select 1, 1)); --error
delete from bison_t1 where a = all (((select 1, 1))); --error
delete from bison_t1 where a in ((select 1, 1)); --error
delete from bison_t1 where a = all ((select 1));
delete from bison_t1 where a in ((select 1));

delete from bison_t1 where (a, b) not in (select 1,1);

delete from bison_t1 where (a, b) in (select 1,1);
delete from bison_t1 where (a,b) in (((select 2), 2));
delete from bison_t1 where (a,b) in (((select 2), 2),(3, (select 3)));
delete from bison_t1 where (a, b) in ((2,3));
delete from bison_t1 where (a,b) in (((select 2), (select 3)), (1,1));
delete from bison_t1 where (a,b) in ((1, (select 2, 2))); --error
delete from bison_t1 where (a,b) not in ((1, (select 2, 2))); --error

-- Tuple IN row lists must retain every row and verify scalar subqueries in every row.
select count(*) as bison_in_middle_row from sys_dummy where (2, 2) in ((1, 1), (2, 2), (3, 3));
select count(*) as bison_not_in_middle_row from sys_dummy where (2, 2) not in ((1, 1), (2, 2), (3, 3));
-- Quantified comparisons with a parenthesized left operand.
select count(*) as gt_all from (select 9 id from sys_dummy) t where (id)>all(select 8 from sys_dummy);
select count(*) as eq_some from sys_dummy where (6 + 2) = some (6,8);
select count(*) as lt_any from sys_dummy where (8) < any (6,8);
select count(*) as ge_all from sys_dummy where ((8)) >= all (6,8);
select count(*) as le_some from sys_dummy where (8) <= some (select 6 from sys_dummy);
select count(*) as ne_all from sys_dummy where (6) <> all (6,8);
select count(*) as ne_any from sys_dummy where (8) != any (6,8);
select count(*) as empty_all from sys_dummy where (8) > all (select 8 from sys_dummy where 1=0);
select count(*) as null_some from sys_dummy where (8) = some (6,null);
-- A parenthesized arithmetic expression accepts an IN value list as well as a subquery.
select count(*) as paren_not_in_list from sys_dummy where (4.14 + 1 * ceil(1)) not in (25 / 10010.222 * sign(3), floor(10) / floor(14) + 100);
select count(*) as paren_not_in_match from sys_dummy where (1 + 2) not in (3, 4);
select count(*) as paren_in_match from sys_dummy where (1 + 2) in (3, 9);
select count(*) as paren_in_miss from sys_dummy where (1 + 2) in (4, 9);
select count(*) as paren_not_in_subquery from sys_dummy where (1) not in (select 2 from sys_dummy);
select count(*) as paren_in_subquery from sys_dummy where (1) in (select 1 from sys_dummy);
select count(*) as bison_in_middle_subquery from sys_dummy where (2, 2) in ((1, 1), (2, (select 2, 2)), (3, 3)); --error
select count(*) as bison_not_in_middle_subquery from sys_dummy where (2, 2) not in ((1, 1), (2, (select 2, 2)), (3, 3)); --error
-- A single reduced SELECT retains direct subquery list semantics.
select count(*) as bison_unary_equal_all from sys_dummy where 1 = all (+(select 1, 1)); --error
select count(*) as bison_unary_great_any from sys_dummy where 1 > any (+(select 1, 1)); --error
select count(*) as bison_unary_less_some from sys_dummy where 1 < some (+(select 1, 1)); --error
select count(*) as bison_unary_ge_all from sys_dummy where 1 >= all (+(select 1, 1)); --error
select count(*) as bison_unary_in from sys_dummy where 1 in (+(select 1, 1)); --error
select count(*) as bison_unary_not_in from sys_dummy where 1 not in (+(select 1, 1)); --error
select count(*) as bison_tuple_unary_in from sys_dummy where (1, 2) in ((+(select 1, 2)));
select count(*) as bison_tuple_unary_not_in from sys_dummy where (9, 9) not in ((+(select 1, 2)));
select count(*) as bison_connect_root_all from sys_dummy where 1 = all (connect_by_root (select 1, 1)) connect by 1 = 0; --error
select count(*) as bison_connect_root_tuple from sys_dummy where (1, 2) in ((connect_by_root (select 1, 2))) connect by 1 = 0;
-- Direct subqueries retain list semantics, while subqueries inside expression lists stay scalar.
select count(*) as bison_direct_all from sys_dummy where 1 = all ((select 1, 1)); --error
select count(*) as bison_direct_in from sys_dummy where 1 in ((select 1, 1)); --error
select count(*) as bison_tuple_direct_in from sys_dummy where (1, 2) in ((select 1, 2));
select count(*) as bison_scalar_expr_list from sys_dummy where 1 = all ((select 2) - 1, (select 1, 1)); --error
delete from bison_t1 where (a, b) in ((2), (3)); --error
delete from bison_t1 where (a, b) in (2,3); --error
delete from bison_t1 where (a, b) in (select 2); --error
delete from bison_t1 where (a,b) in (((select 1), 2), ((select 2))); --error

insert into bison_t1 values (null, 2);
delete from bison_t1 where a is null;
delete from bison_t1 where (select 1) is null;
delete from bison_t1 where a is not null;

delete from bison_t1 where a is not json;
delete from bison_t1 where a is json;

drop table bison_t1;
create table bison_t1 (a varchar(10));
insert into bison_t1 values ('abcdef');
insert into bison_t1 values ('abcdef%');
delete from bison_t1 where a like 'abc%';
delete from bison_t1 where a not like 'abc%';

delete from bison_t1 where (select 'abc') like 'abc%';

delete from bison_t1 where a like '%\%' escape '\';
delete from bison_t1 where a not like '%\%' escape '\';

delete from bison_t1 where a regexp 'abc';
delete from bison_t1 where a not regexp 'abc';

delete from bison_t1 where a between 'ab' and 'ac';
delete from bison_t1 where a not between 'ab' and 'ac';
select count(*) as matched from sys_dummy where (4-1)/2-2 between -1 and 0 and (1) not between 2 and 3;

alter system set _OPTIM_SUBQUERY_REWRITE=false;
delete from bison_t1 where exists (select 'ab');
delete from bison_t1 where not exists (select 'ab');

delete from bison_t1 where regexp_like (a, 'ab');
delete from bison_t1 where regexp_like (a);  --error
delete from bison_t1 where regexp_like (a, 'ab', 'ab', 'ab');  --error

drop table bison_t1;
create table bison_t1 (a int, b int);
insert into bison_t1 values (1, 1);
insert into bison_t1 values (2, 2);

drop table bison_t2;
create table bison_t2 (c int, d int);
insert into bison_t2 values (1, 1);
insert into bison_t2 values (2, 2);

delete from bison_t1 where a = 1;
delete from bison_t1 using bison_t1, bison_t2 where a = 1;	
delete from bison_t1, bison_t2 using bison_t1, bison_t2 where a = 2;

drop table if exists bison_delete_alias_t;
create table bison_delete_alias_t(id int, name varchar(20));
insert into bison_delete_alias_t values(1, 'a');
insert into bison_delete_alias_t values(2, 'b');
delete from bison_delete_alias_t only where id = 2;
delete from bison_delete_alias_t t where t.name = 'a';
select count(*) as alias_delete_count from bison_delete_alias_t;
drop table bison_delete_alias_t;

delete from bison_t1 using bison_t1, bison_t2;

delete from bison_t1 using bison_t2 partition(p1), bison_t1 where a = 1;

delete from bison_t1, bison_t2 using bison_t1 join bison_t2 where a = c;

delete from bison_t1, bison_t2 using bison_t1 inner join bison_t2 where a = c;

delete from bison_t1, bison_t2 using bison_t1 join bison_t2 on a = c;

delete from bison_t1, bison_t2; -- error

delete bison_t1 from bison_t1, bison_t2 where a = 1;
delete bison_t1, bison_t2 from bison_t1, bison_t2 where a = 2;

delete bison_t1, bison_t2; -- error

select 1 from table(abc(1,2));  --does not exist
select 1 from table(cast(1 as int)); -- verify error

select name from json_table('{"name":"Messi", "age": 10}' format json, '$' default '1' on error COLUMNS(name (RETURNING varchar2) PATH '$.name', age varchar2 PATH '$.age')); --error

select name from json_table('{"name":"Messi", "age": 10}' format json, '$' default '1' on error COLUMNS(name for ordinality, age varchar2 PATH '$.age'));

select name from json_table('{"name":"Messi", "age": 10}' format json, '$' default '1' on error COLUMNS(name for ordinality, age varchar2('10abc') PATH '$.age')); --error

select name from json_table('{"name":"Messi", "age": 10}' format json, '$' default '1' on error COLUMNS(name varchar2 exists PATH '$.name' TRUE ON ERROR, age varchar2 exists PATH '$.age' TRUE ON ERROR));

select name from json_table('{"name":"Messi", "age": 10}' format json, '$' default '1' on error COLUMNS(name varchar2 PATH '$.name' TRUE ON ERROR, age varchar2 PATH '$.age' TRUE ON ERROR));  -- error

select name from json_table('{"name":"Messi", "age": 10}' format json, '$' default '1' on error COLUMNS(name for ordinality, age varchar2(10) PATH '$.age')) jian;

select name from json_table('{"name":"Messi"}' format json, '$' default '1' on error COLUMNS(name for ordinality));

select name from json_table('{"name":"Messi"}' format json, '$' default '1' on error COLUMNS(name varchar2(10) PATH '$.age'));

select name from json_table('{"name":"Messi", "age": 10}' format json, '$' default '1' on error COLUMNS(name varchar2 exists PATH '$.name' TRUE ON ERROR, age varchar2 exists PATH '$.age' TRUE ON ERROR));



create table clob_bison_t1 (a clob);
insert into clob_bison_t1 values ('{"name":"Messi", "age": 10}');
select * from clob_bison_t1, json_table (clob_bison_t1.a, '$' default '1' on error COLUMNS(name varchar2 PATH '$.name', age varchar2 PATH '$.age'));

-- JSON_TABLE FORMAT JSON accepts omitted wrappers and preserves explicit wrappers.
drop table if exists bison_jt_format_src purge;
create table bison_jt_format_src (document_text clob, document_bin jsonb);
insert into bison_jt_format_src values (
    '{"object":{"n":1},"number":7}',
    '{"object":{"n":1},"number":7}'
);
commit;

select j.* from bison_jt_format_src s,
    json_table(s.document_text, '$' columns(
        implicit_doc format json path '$.object',
        clob_doc clob format json path '$.object',
        varchar_doc varchar2 format json path '$.object',
        sized_doc varchar2(40) format json path '$.object'
    )) j;

select j.* from bison_jt_format_src s,
    jsonb_table(s.document_bin, '$' columns(
        object_value varchar2(40) format json path '$.object'
    )) j;

select j.* from bison_jt_format_src s,
    json_table(s.document_text, '$' null on error columns(
        number_value varchar2(10) path '$.number',
        object_value varchar2(40) format json path '$.object',
        exists_value varchar2(5) exists path '$.number',
        row_position for ordinality
    )) j;

select j.* from bison_jt_format_src s,
    json_table(s.document_text, '$' columns(
        object_without varchar2(40) format json without wrapper path '$.object',
        object_with varchar2(40) format json with array wrapper path '$.object',
        object_conditional varchar2(40) format json with conditional array wrapper path '$.object',
        scalar_without varchar2(40) format json without wrapper path '$.number',
        scalar_with varchar2(40) format json with array wrapper path '$.number',
        scalar_conditional varchar2(40) format json with conditional array wrapper path '$.number'
    )) j;

-- JSON_TABLE wrapper clauses require FORMAT JSON.
select * from json_table('{}', '$' columns(doc varchar2(20) with wrapper path '$')); --error
select * from json_table('{}', '$' columns(doc varchar2(20) without wrapper path '$')); --error
select * from json_table('{}', '$' columns(doc varchar2(20) without array wrapper path '$')); --error

-- Keep native diagnostic text and locations for malformed column clauses.
SELECT * FROM JSON_TABLE('{"o":{"n":1}}', '$' COLUMNS(v VARCHAR2(40) FORMAT JSON PATH ''));
SELECT * FROM JSON_TABLE('{"o":{"n":1}}', '$' COLUMNS(v VARCHAR2(40) FORMAT JSON PATH 1));
SELECT * FROM JSON_TABLE('{"o":{"n":1}}', '$' COLUMNS(v VARCHAR2(40) FORMAT PATH '$.o'));
SELECT * FROM JSON_TABLE('{"o":{"n":1}}', '$' COLUMNS(v VARCHAR2(40) FORMAT JSON WITH WRAPPER '$.o'));
SELECT * FROM JSON_TABLE('{"o":{}}', '$' COLUMNS(
    "Quoted Name" VARCHAR2(40) FORMAT JSON
    WITH CONDITIONAL ARRAY WRAPPER
    '$.o'));

drop table bison_jt_format_src purge;

drop table bison_t1;
create table bison_t1 (a int, b int);
insert into bison_t1 values (1,1), (2,2);
delete from bison_t1 limit 1 offset 1;

delete from bison_t1 order by a desc limit 1 offset 1;
delete from bison_t1 order by a desc limit 1 offset 1 returning a;

delete from bison_t1 order by a desc offset 1 limit 1;

delete from bison_t1 order siblings by a desc limit 1 offset 1; --error
delete from bison_t1, bison_t2 using bison_t1, bison_t2 limit 1 offset 1;  --error
delete from bison_t1, bison_t2 using bison_t1, bison_t2 order by a;  --error

drop table bison_t1;
create table bison_t1 (a int, b int);
insert into bison_t1 values (1,1), (2,2);
update bison_t1 set a = 1 where b = 2;
update bison_t1 set a = 3, b = 3 where a = 1;

drop table if exists bison_default_expr_t;
create table bison_default_expr_t(id int, c int default 1);
insert into bison_default_expr_t values (1, 9), (2, 9);
update bison_default_expr_t set c = default+1 where id = 1;
update bison_default_expr_t set c = default where id = 2;
select id, c from bison_default_expr_t order by id;
drop table bison_default_expr_t;

drop table bison_t2;
create table bison_t2 (c int, d int);
insert into bison_t2 values (1,1), (2,2);
update bison_t1, bison_t2 set a = 3, b = 3 where a = 1;

select a from bison_t1;
select abs
(a) from bison_t1;
select 1;

select a as "abc" from bison_t1;
select a as abc from bison_t1;
select a "abc" from bison_t1;
select a abc from bison_t1;

select "A" from bison_t1;
select "a" from bison_t1;
select a from bison_t1;

select a "abc", b def from bison_t1;

select * from bison_t1, bison_t2;

-- 创建销售数据表
CREATE TABLE sales_data (
    product_id VARCHAR2(10),
    month VARCHAR2(20),
    sales_amount NUMBER(10,2),
    region VARCHAR2(20)
);

-- 插入示例数据
INSERT INTO sales_data VALUES ('P001', 'January', 1000, 'North');
INSERT INTO sales_data VALUES ('P001', 'February', 1500, 'North');
INSERT INTO sales_data VALUES ('P001', 'March', 1200, 'North');
INSERT INTO sales_data VALUES ('P001', 'January', 800, 'South');
INSERT INTO sales_data VALUES ('P001', 'February', 900, 'South');
INSERT INTO sales_data VALUES ('P001', 'March', 1100, 'South');
INSERT INTO sales_data VALUES ('P002', 'January', 2000, 'North');
INSERT INTO sales_data VALUES ('P002', 'February', 1800, 'North');
INSERT INTO sales_data VALUES ('P002', 'March', 2200, 'North');
INSERT INTO sales_data VALUES ('P002', 'January', 1200, 'South');
INSERT INTO sales_data VALUES ('P002', 'February', 1400, 'South');
INSERT INTO sales_data VALUES ('P002', 'March', 1600, 'South');

COMMIT;

-- 简单的按月汇总
SELECT *
FROM (
    SELECT product_id, month, sales_amount
    FROM sales_data
)
PIVOT (
    SUM(sales_amount)
    FOR month IN ('January' AS Jan, 'February' AS Feb, 'March' AS Mar)
)
ORDER BY product_id;


SELECT *
FROM (
    SELECT product_id, month, sales_amount
    FROM sales_data
)
PIVOT (
    SUM(sales_amount)
    FOR month IN ('January' AS Jan, 'February' AS Feb, 'March' AS Mar)
)
PIVOT (
    SUM(jan)
    FOR product_id IN ('P001' AS p1, 'P002' AS p2)
);

SELECT *
FROM (
    SELECT product_id, month, sales_amount
    FROM sales_data
)
PIVOT (
    sales_amount
    FOR month IN ('January' AS Jan, 'February' AS Feb, 'March' AS Mar)
)
ORDER BY product_id; -- verify error

SELECT *
FROM (
    SELECT product_id, month, sales_amount
    FROM sales_data
)
PIVOT (
    SUM(sales_amount)
    FOR month IN ('January', 'February', 'March')
)
ORDER BY product_id;

SELECT *
FROM (
    SELECT product_id, month, sales_amount
    FROM sales_data
)
PIVOT (
    SUM(sales_amount)
    FOR (product_id, month) IN (('P001', 'January'), ('P001', 'February'), ('P001', 'March'), ('P002', 'January'), ('P002', 'February'), ('P002', 'March'))
);

drop table sales_data;
CREATE TABLE sales_data (
    region VARCHAR2(20),
    quarter VARCHAR2(10),
    product_a NUMBER,
    product_b NUMBER,
    product_c NUMBER
);

INSERT INTO sales_data VALUES ('North', 'Q1', 1000, 1500, 1200);
INSERT INTO sales_data VALUES ('North', 'Q2', 1100, 1600, 1300);
INSERT INTO sales_data VALUES ('South', 'Q1', 900, 1400, 1100);
INSERT INTO sales_data VALUES ('South', 'Q2', 950, 1450, 1150);
COMMIT;

SELECT region, quarter, product_type, sales_amount
FROM sales_data
UNPIVOT (
    sales_amount          -- 新列：存放原来多列的值
    FOR product_type      -- 新列：存放原来列名的描述
    IN (                  -- 指定要转换的列
        product_a AS 'A', -- 可以给原列名起别名
        product_b AS 'B',
        product_c AS 'C'
    )
);

-- 包含NULL值的数据
INSERT INTO sales_data VALUES ('West', 'Q1', NULL, 1800, 1400);

-- 使用INCLUDE NULLS（默认是EXCLUDE NULLS）
SELECT region, quarter, product_type, sales_amount
FROM sales_data
UNPIVOT INCLUDE NULLS (
    sales_amount
    FOR product_type
    IN (
        product_a AS 'A',
        product_b AS 'B',
        product_c AS 'C'
    )
);

SELECT region, quarter, product_type, sales_amount
FROM sales_data
UNPIVOT EXCLUDE NULLS (
    sales_amount
    FOR product_type
    IN (
        product_a AS 'A',
        product_b AS 'B',
        product_c AS 'C'
    )
);

CREATE TABLE employee_metrics (
    emp_id NUMBER,
    emp_name VARCHAR2(50),
    q1_sales NUMBER,
    q1_target NUMBER,
    q2_sales NUMBER,
    q2_target NUMBER
);

INSERT INTO employee_metrics VALUES (1, '张三', 50000, 45000, 55000, 50000);
INSERT INTO employee_metrics VALUES (2, '李四', 48000, 50000, 52000, 48000);
COMMIT;

SELECT emp_id, emp_name, quarter, sales, target
FROM employee_metrics
UNPIVOT (
    (sales, target)           -- 同时处理多列值对
    FOR quarter
    IN (
        (q1_sales, q1_target) AS 'Q1',
        (q2_sales, q2_target) AS 'Q2'
    )
);

-- 创建员工表
CREATE TABLE employees (
    employee_id NUMBER,
    employee_name VARCHAR2(50),
    manager_id NUMBER
);

-- 插入测试数据
INSERT INTO employees VALUES (1, 'CEO', NULL);
INSERT INTO employees VALUES (2, '技术副总裁', 1);
INSERT INTO employees VALUES (3, '销售副总裁', 1);
INSERT INTO employees VALUES (4, '开发经理', 2);
INSERT INTO employees VALUES (5, '测试经理', 2);
INSERT INTO employees VALUES (6, '销售经理', 3);
INSERT INTO employees VALUES (7, '高级开发工程师', 4);
INSERT INTO employees VALUES (8, '初级开发工程师', 4);
INSERT INTO employees VALUES (9, '测试工程师', 5);
INSERT INTO employees VALUES (10, '销售代表', 6);
COMMIT;

SELECT 
    employee_id,
    employee_name,
    manager_id
FROM employees
START WITH manager_id IS NULL
CONNECT BY PRIOR employee_id = manager_id;

SELECT 
    employee_id,
    employee_name,
    manager_id
FROM employees
START WITH manager_id IS NULL
CONNECT BY PRIOR employee_id = manager_id order siblings by employee_id;

-- 原生会报错,order by前加个括号就可以执行；raw_parser加不加都可以执行，结果一致
SELECT 
    employee_id,
    employee_name,
    manager_id
FROM employees
START WITH manager_id IS NULL
CONNECT BY PRIOR employee_id = manager_id order siblings by employee_id order by manager_id;

-- error
(SELECT 
    employee_id,
    employee_name,
    manager_id
FROM employees
START WITH manager_id IS NULL
CONNECT BY PRIOR employee_id = manager_id) order siblings by employee_id;

select * from bison_t1 order siblings by a; -- error
select * from (select a from bison_t1 order siblings by a
) t; -- error

SELECT 
    employee_id,
    employee_name,
    manager_id
FROM employees
CONNECT BY PRIOR employee_id = manager_id
START WITH manager_id IS NULL;

SELECT 
    employee_id,
    employee_name,
    manager_id
FROM employees
CONNECT BY PRIOR employee_id = manager_id order by employee_id, manager_id;

-- 目前会报错，level需要映射为EXPR_NODE_RESERVED
SELECT 
    employee_id,
    employee_name,
    manager_id,
    level as hierarchy_level
FROM employees
START WITH manager_id IS NULL
CONNECT BY PRIOR employee_id = manager_id;

-- PRIOR accepts function expressions in a hierarchical query with nested derived tables.
drop table if exists bison_subquery_startwith_003;
create table bison_subquery_startwith_003 (
    id integer,
    c_int integer,
    c_real real,
    c_vchar varchar(64),
    c_number number
);

select count(*)
from (bison_subquery_startwith_003 as t1)
left join
(
    select distinct
        ef5.c0 as c0, ef5.c1 as c1, ef5.c2 as c2,
        ef5.c3 as c3, ef5.c4 as c4
    from
    (
        select
            t5.id as c0, t5.c_int as c1, t5.c_real as c2,
            t5.c_vchar as c3, t5.c_number as c4
        from (bison_subquery_startwith_003 as t5)
        left join (select * from bison_subquery_startwith_003) on (true)
    ) as ef5
    inner join
    (
        select *
        from bison_subquery_startwith_003
        left join
        (
            select *
            from bison_subquery_startwith_003
            left join (select * from bison_subquery_startwith_003) on (true)
        ) on (true)
    ) as ef6 on (true)
) as t2 on t1.id > t2.c0
start with 1 = 1
and t2.c2 < 116.123
and t2.c3 is not null
connect by prior to_char(t2.c4 + 1) > to_char(t1.c_number)
and prior t2.c3 between prior t1.c_vchar and prior t2.c3 || t1.c_int;

drop table if exists bison_subquery_startwith_003;

-- 创建示例表
drop table sales_data;
CREATE TABLE sales_data (
    sale_id NUMBER,
    region VARCHAR2(20),
    product_category VARCHAR2(20),
    salesperson VARCHAR2(30),
    sale_amount NUMBER(10,2),
    sale_date DATE
);

-- 插入示例数据
INSERT INTO sales_data VALUES (1, 'North', 'Electronics', 'John', 1500, DATE '2024-01-15');
INSERT INTO sales_data VALUES (2, 'North', 'Furniture', 'John', 2500, DATE '2024-01-20');
INSERT INTO sales_data VALUES (3, 'South', 'Electronics', 'Sarah', 1800, DATE '2024-01-10');
INSERT INTO sales_data VALUES (4, 'South', 'Furniture', 'Sarah', 2200, DATE '2024-01-25');
INSERT INTO sales_data VALUES (5, 'North', 'Electronics', 'Mike', 1200, DATE '2024-02-05');
INSERT INTO sales_data VALUES (6, 'South', 'Furniture', 'Mike', 1900, DATE '2024-02-10');
INSERT INTO sales_data VALUES (7, 'North', 'Electronics', 'John', 1700, DATE '2024-02-15');
INSERT INTO sales_data VALUES (8, 'South', 'Electronics', 'Sarah', 2100, DATE '2024-02-20');

COMMIT;

select region, count(*) from sales_data group by (region), region order by region;

SELECT 
    region,
    product_category,
    SUM(sale_amount) AS total_sales
FROM sales_data
GROUP BY GROUPING SETS ( 
    (region, product_category));

SELECT 
    region,
    product_category,
    SUM(sale_amount) AS total_sales
FROM sales_data
GROUP BY ( 
    region, product_category);

SELECT 
    region,
    product_category,
    SUM(sale_amount) AS total_sales
FROM sales_data
GROUP BY GROUPING SETS ( grouping sets
    (region, product_category));


SELECT 
    region,
    product_category,
    salesperson,
    SUM(sale_amount) AS total_sales,
    COUNT(*) AS transaction_count
FROM sales_data
GROUP BY GROUPING SETS (
    (region, product_category, salesperson),
    (region, product_category),             
    (region, salesperson),                  
    (product_category, salesperson),        
    (region),                               
    (product_category),                     
    (salesperson),                           
    ()
);

SELECT 
    region,
    product_category,
    salesperson,
    SUM(sale_amount) AS total_sales,
    GROUPING_ID(region, product_category, salesperson) AS grp_id
FROM sales_data
GROUP BY GROUPING SETS (
    ROLLUP(region, product_category, salesperson)
);

SELECT 
    region,
    product_category,
    salesperson,
    SUM(sale_amount) AS total_sales,
    GROUPING_ID(region, product_category, salesperson) AS grp_id
FROM sales_data
GROUP BY CUBE (region, product_category, salesperson);

SELECT salesperson, SUM(sale_amount) AS total_sales
FROM sales_data
GROUP BY salesperson
HAVING SUM(sale_amount) > 5000;

SELECT region, 
       SUM(sale_amount) AS total_sales,
       AVG(sale_amount) AS avg_sale
FROM sales_data
GROUP BY region
HAVING SUM(sale_amount) > 3000 
   AND AVG(sale_amount) < 2000;

SELECT region, product_category, COUNT(*) AS order_count
FROM sales_data
WHERE sale_date >= '2024-01-01'
GROUP BY region, product_category
HAVING COUNT(*) >= 2;

SELECT salesperson, COUNT(DISTINCT product_category) AS category_count
FROM sales_data
GROUP BY salesperson
HAVING COUNT(DISTINCT product_category) >= 2;

SELECT region, product_category, SUM(sale_amount) AS total
FROM sales_data
GROUP BY GROUPING SETS ((region), (product_category), ())
HAVING SUM(sale_amount) > 4000;

drop table if exists bison_t1;
create table bison_t1 (a int);
insert into bison_t1 values (2), (1), (3), (5);
insert into bison_t1 values (null);
commit;

select * from bison_t1 order by a;
select * from bison_t1 order by a asc;
select * from bison_t1 order by a desc;
select * from bison_t1 order by a nulls first;
select * from bison_t1 order by a nulls last;
select t.id, (select t.id + 10 from sys_dummy) as c from (select 1 id from sys_dummy union all select 2 id from sys_dummy) t order by (select t.id from sys_dummy) desc;

select * from bison_t1 order by a desc limit 2 offset 1;
select * from bison_t1 order by a desc offset 2 limit 1;

select a from bison_t1 union select c from bison_t2;
select a from bison_t1 union all select c from bison_t2;
select a from bison_t1 intersect select c from bison_t2;
select a from bison_t1 intersect all select c from bison_t2;
select a from bison_t1 intersect distinct select c from bison_t2;
select a from bison_t1 except select c from bison_t2;
select a from bison_t1 except all select c from bison_t2;
select a from bison_t1 except distinct select c from bison_t2;
select a from bison_t1 minus select c from bison_t2;

select a from bison_t1 order by a union select c from bison_t2; -- error
(select a from bison_t1 order by a) union select c from bison_t2;
(select a from bison_t1 order by a) union (select c from bison_t2 order by c);
select a from bison_t1 union select c from bison_t2 order by a;

select a from bison_t1 limit 1 union select c from bison_t2; -- error
(select a from bison_t1 limit 1) union select c from bison_t2;

select a from bison_t1 where a = 1 for update of a wait 4294967295;
select a from bison_t1 where a = 1 for update wait 0;
select a from bison_t1 where a = 1 for update wait 4294967296;
select a from bison_t1 where a = 1 for update wait + 1;
select * from bison_t1 for update;
select * from bison_t1 for update of a;
select * from bison_t1 for update of a nowait;
select * from bison_t1 for update of a wait +10;
select * from bison_t1 for update of a skip locked;
select a from (select a from bison_t1 for update of a) s for update;
select a from bison_t1 where a in (select c from bison_t2 for update);
insert into bison_t2(c) select a from bison_t1 where a = 1 for update nowait;
with locked_rows as (select a from bison_t1 for update) select a from locked_rows;
(select a from bison_t1 for update);
select a from bison_t1 union select c from bison_t2 order by a for update;
select a from bison_t1 for update union select c from bison_t2 order by a;


select SQL_CALC_FOUND_ROWS * from bison_t1 limit 2;
select found_rows();

select SQL_CALC_FOUND_ROWS c from bison_t2 union select a from bison_t1;
(select SQL_CALC_FOUND_ROWS c from bison_t2) union (select a from bison_t1);

select a from bison_t1 union select SQL_CALC_FOUND_ROWS c from bison_t2 limit 1;
(select a from bison_t1) union (select SQL_CALC_FOUND_ROWS c from bison_t2);

with tmp as (select c from bison_t2) select * from tmp;
(select a from bison_t1) union (with tmp as (select c from bison_t2) select * from tmp);

with tmp as (select a from bison_t1) select * from (with tmp as (select c from bison_t2) select * from tmp);

-- 子查询
select * from (select a from bison_t1);
select * from bison_t1 where a in (select c from bison_t2);

select * from (with tmp as (select c from bison_t2) select * from tmp), tmp;

with tmp as (with tmp1 as (select * from bison_t1) select * from tmp1) select * from tmp;

with tmp as (with tmp1 as (select * from bison_t1) select * from tmp1) select * from tmp order by a;

with tmp as (with tmp1 as (select * from bison_t1) select * from tmp1) select * from tmp limit 2;

-- 目标表：现有员工信息
drop table if exists employees;
CREATE TABLE employees (
    emp_id NUMBER PRIMARY KEY,
    name VARCHAR2(20),
    salary NUMBER,
    last_update DATE
);
INSERT INTO employees VALUES (1, '张三', 5000, SYSDATE-30);
INSERT INTO employees VALUES (2, '李四', 6000, SYSDATE-30);

-- 来源表：本次要同步的更新数据
drop table if exists salary_updates;
CREATE TABLE salary_updates (
    emp_id NUMBER PRIMARY KEY,
    new_salary NUMBER,
    update_date DATE
);
INSERT INTO salary_updates VALUES (1, 5500, SYSDATE); -- 张三加薪
INSERT INTO salary_updates VALUES (3, 7000, SYSDATE); -- 新员工王五
COMMIT;

-- MERGE accepts block comments after branch keywords with and without an INSERT column list.
MERGE INTO employees e USING salary_updates s ON (e.emp_id = s.emp_id)
WHEN MATCHED THEN UPDATE SET e.salary = s.new_salary
WHEN NOT MATCHED THEN INSERT/*+parallel(16)*/ (salary, emp_id) VALUES (s.new_salary, s.emp_id);
SELECT emp_id, salary FROM employees ORDER BY emp_id;
ROLLBACK;

MERGE INTO employees e USING salary_updates s ON (e.emp_id = s.emp_id)
WHEN MATCHED THEN UPDATE /*+parallel(2)*/ SET e.salary = s.new_salary
WHEN NOT MATCHED THEN INSERT /* new employee */ VALUES (s.emp_id, 'new', s.new_salary, s.update_date);
SELECT emp_id, salary FROM employees ORDER BY emp_id;
ROLLBACK;

MERGE INTO employees e
USING salary_updates s
ON (e.emp_id = s.emp_id)
WHEN MATCHED THEN
    UPDATE SET 
        e.salary = s.new_salary,
        e.last_update = s.update_date
    WHERE s.new_salary > e.salary
WHEN NOT MATCHED THEN INSERT (e.emp_id, e.name, e.salary, e.last_update)
    VALUES (s.emp_id, '新员工', s.new_salary, s.update_date);

MERGE INTO employees e
USING salary_updates s
ON (e.emp_id = s.emp_id)
WHEN NOT MATCHED THEN INSERT (e.emp_id, e.name, e.salary, e.last_update)
    VALUES (s.emp_id, '新员工', s.new_salary, s.update_date);

MERGE INTO employees e
USING salary_updates s
ON (e.emp_id = s.emp_id)
WHEN MATCHED THEN
    UPDATE SET 
        e.salary = s.new_salary,
        e.last_update = s.update_date
    WHERE s.new_salary > e.salary;

MERGE INTO employees e
USING salary_updates s
ON (e.emp_id = s.emp_id)
WHEN NOT MATCHED THEN INSERT (e.emp_id, e.name, e.salary, e.last_update)
    VALUES (s.emp_id, '新员工', s.new_salary, s.update_date)
WHEN MATCHED THEN
    UPDATE SET 
        e.salary = s.new_salary,
        e.last_update = s.update_date
    WHERE s.new_salary > e.salary;

drop table if exists bison_merge_issue243_t1;
drop table if exists bison_merge_issue243_t2;
create table bison_merge_issue243_t1(product_id int, product_name varchar2(60), category_id varchar2(60));
create table bison_merge_issue243_t2(product_id int, product_name varchar2(60), category_id varchar2(60));
insert into bison_merge_issue243_t1 values(1, 'old', 'oldcat');
insert into bison_merge_issue243_t2 values(2, 'new', 'newcat');
merge into bison_merge_issue243_t1 t1 using bison_merge_issue243_t2 t2
on (t1.product_name = t2.product_name)
when not matched then
    insert (product_name, category_id) values (t2.product_name, t2.category_id)
when matched then
    update set t1.product_id = t2.product_id;
select product_name, category_id from bison_merge_issue243_t1 order by product_name;
drop table bison_merge_issue243_t2;
drop table bison_merge_issue243_t1;

drop table bison_t1;
create table bison_t1 (a int, b int);
replace into bison_t1 (a, b) values (1,1), (2,2);
replace into bison_t1 (a, b) select 1,2;
replace into bison_t1 values (1,1), (2,2);
replace into bison_t1 select 1,2;
replace into bison_t1 set a = 5, b = 5;

drop table bison_t1;
drop table if exists bison_t1;

create temporary table #temp_bison_t1 (a int);
drop table #temp_bison_t1;
drop temporary table #temp_bison_t1;

drop table if exists bison_t1;
create table bison_t1 (a int);
drop view if exists v1;
create view v1 as select * from bison_t1;
drop table bison_t1;
drop table bison_t1 cascade;
drop table bison_t1 cascade constraints;

drop table if exists bison_t1;
create table bison_t1 (a int);
drop table bison_t1 purge;

drop table if exists bison_t1;
create table bison_t1 (a int);
drop table sys.bison_t1;

drop table if exists bison_t1;
create table bison_t1 (a int, b int);
create index bison_t1_idx on bison_t1 (a);
drop index sys.bison_t1_idx on bison_t1;
drop index if exists sys.bison_t1_idx on bison_t1;
create index bison_t1_idx on bison_t1 (a);
drop index sys.bison_t1_idx;
drop index if exists sys.bison_t1_idx;

create sequence bison_t1;
drop sequence if exists bison_t1;

drop tablespace bison_t1;
drop tablespace bison_t1 including contents cascade;
drop tablespace bison_t1 including contents and datafiles cascade;
drop tablespace bison_t1 including contents keep datafiles;

drop user if exists xbin;
drop user if exists xbin cascade;

drop public synonym public.syn1;
drop public synonym sys.syn1 force;
drop synonym public.syn1;
drop public synonym "PUBLIC".syn1;
drop synonym sys.syn1 force;

drop role xbin;

drop profile default cascade;
drop profile xxx cascade;

drop directory xxx;

drop function fun1;
drop function if exists fun1;
drop function if exists sys.fun1;
drop function if exists fun1(int); --error

drop procedure if exists pro1;
drop procedure if exists sys.pro1;

drop trigger if exists tri1;

drop package if exists pkg1;
drop package body if exists pkg1;

drop type if exists typ1 force;
drop type body if exists typ1 force;

drop library lib1;


create table bison_t1 (a int, b int);
insert into bison_t1 values (1,1);
truncate table bison_t1;
truncate table bison_t1 purge;
truncate table bison_t1 purge drop storage;
truncate table bison_t1 purge drop storage drop storage;
truncate table bison_t1 purge reuse storage;
truncate table bison_t1 purge reuse storage drop storage;

flashback table bison_t1 to scn '10';
flashback table bison_t1 to scn 10;
flashback table bison_t1 to TIMESTAMP to_timestamp('2025-12-15 10:00:00');

flashback table bison_t1 to before drop rename to tbison_t2;
flashback table bison_t1 to before drop;
flashback table bison_t1 to before truncate force;
flashback table bison_t1 to before truncate;

flashback table bison_t1 partition p1 to before truncate;

flashback table bison_t1 partition p1 to scn '10'; --error
flashback table bison_t1 partition p1 to before drop rename to tbison_t2; --error

comment on table bison_t1 is 'test comment table';
comment on column bison_t1.a is 'test comment column';
comment on table bison_t1 is 'xx''a';

comment on column bison_t1.a is '';
comment on column bison_t1.a is NULL; --error

drop table bison_t1;
create table bison_t1 (a int, b int);
create index bison_t1_idx on bison_t1(a);

analyze table bison_t1 compute statistics;
analyze table bison_t1 compute statistics for report;
analyze table bison_t1 compute statistics for report sample 60;

analyze index bison_t1_idx compute statistics;
analyze index bison_t1_idx estimate statistics 10;
analyze index bison_t1_idx compute statistics for report; --error

create database clustered db1 user SYS IDENTIFIED by 'Huawei@123' instance node 0 nologging undo tablespace tempfile 'a' size 10M undo tablespace datafile 'b' size 10M temporary TABLESPACE TEMPFILE 'c' size 10M logfile ('logfile1' size 10M blocksize 512, 'logfile2' size 10M blocksize 512, 'logfile3' size 10M blocksize 512) controlfile ('d', 'e') character set uft8 archivelog;

create database clustered db1 user SYS IDENTIFIED by 'Huawei@123' instance node 0 nologging undo tablespace tempfile 'a' size 10M undo tablespace datafile 'b' size 10M, 'bb' size 10M reuse autoextend off temporary TABLESPACE TEMPFILE 'c' size 10M logfile ('logfile1' size 10M blocksize 512, 'logfile2' size 10M blocksize 512, 'logfile3' size 10M blocksize 512) controlfile ('d', 'e') character set uft8 archivelog;

create database clustered db1 user SYS IDENTIFIED by 'Huawei@123' instance node 0 nologging undo tablespace tempfile 'a' size 10M undo tablespace datafile 'b' size 10M, 'bb' size 10M reuse autoextend on next 5M maxsize 100M temporary TABLESPACE TEMPFILE 'c' size 10M logfile ('logfile1' size 10M blocksize 512, 'logfile2' size 10M blocksize 512, 'logfile3' size 10M blocksize 512) controlfile ('d', 'e') character set uft8 archivelog;

create database clustered db1 user SYS IDENTIFIED by 'Huawei@123' nologging undo tablespace tempfile 'a' size 10M system tablespace datafile 'st' size 128.6M sysaux tablespace datafile 'ast' size 128M default tablespace datafile 'ast' size 1M instance node 0 nologging undo tablespace tempfile 'a' size 10M undo tablespace datafile 'b' size 10M temporary TABLESPACE TEMPFILE 'c' size 10M logfile ('logfile1' size 10M blocksize 512, 'logfile2' size 10M blocksize 512, 'logfile3' size 10M blocksize 512) controlfile ('d', 'e') character set uft8 archivelog MAXINSTANCES 5;

create database clustered db1 user SYS IDENTIFIED by 'Huawei@123' instance node 0 nologging undo tablespace tempfile 'a' size 10M undo tablespace datafile 'b' size 10M temporary TABLESPACE TEMPFILE 'c' size 10M logfile ('logfile1' size 10M blocksize 512, 'logfile2' size 10M blocksize 512, 'logfile3' size 10M blocksize 512) node 0 nologging undo tablespace tempfile 'aa' size 10M undo tablespace datafile 'bb' size 10M temporary TABLESPACE TEMPFILE 'cc' size 10M logfile ('logfile11' size 10M blocksize 512, 'logfile21' size 10M blocksize 512, 'logfile31' size 10M blocksize 512) controlfile ('d', 'e') character set uft8 noarchivelog;

create database db1 user xbin IDENTIFIED by 'Huawei@123'; --error

------------------------------------
--function/expression test
--will create two table, one for use_bison_parser is on while anotner is off
--test the result by join two table
--func_res_test_bison: use_bison_parser is on
--func_res_test_bison_off: use_bison_parser is off
------------------------------------
CREATE TABLE json_col_test(id serial primary key, json_col CLOB);
INSERT INTO json_col_test(json_col) VALUES ('{"name":"张三", "age":25, "address":{"city":"北京"}}'); -- 合法 JSON
INSERT INTO json_col_test(json_col) VALUES ('{"name":"李四", "age":30}'); -- 合法 JSON（无 address 路径）
INSERT INTO json_col_test(json_col) VALUES ('{name:"王五", age:35}'); -- 非法 JSON（键未加双引号）
INSERT INTO json_col_test(json_col) VALUES ('不是 JSON 数据'); -- 完全非法的非 JSON 字符串
INSERT INTO json_col_test(json_col) VALUES (NULL); -- 空值
commit;

create table jb_merpatch_tbl_bison(id serial primary key, a jsonb);
insert into jb_merpatch_tbl_bison(a) values('{"addres":"CHN", "id":"55185651515", "name":"zzzzzzzzzzzzzzzzzzzzzzzzzzzz", "age":4444444444444444444444444, "hobby":[1,2,34,5]}');
insert into jb_merpatch_tbl_bison(a) values('[1,2,3,4,5,6]');
insert into jb_merpatch_tbl_bison(a) values('{"AAA":{"BBB":{"CCC":"XXXXX"}}}');
insert into jb_merpatch_tbl_bison(a) values('[1, 2, {"AAA":{"BBB":{"CCC":"XXXXX"}}}]');
commit;

create table func_res_test_bison(id serial primary key, result varchar(1000));
insert into func_res_test_bison(result) values (JSON_QUERY('[0,1,2,3,4]', '$[3]' WITH WRAPPER));
insert into func_res_test_bison(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[*]' WITH CONDITIONAL WRAPPER));
insert into func_res_test_bison(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]'));
insert into func_res_test_bison(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty on error));
insert into func_res_test_bison(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty on empty));
insert into func_res_test_bison(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty ARRAY on empty));
insert into func_res_test_bison(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty ARRAY on error));
insert into func_res_test_bison(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty OBJECT on empty));
insert into func_res_test_bison(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty OBJECT on error));
insert into func_res_test_bison(result) values (JSON_MERGEPATCH('{"id":1,"first_name":"Iron","last_name":"Man"}', '{"last_name":"banana"}'));
insert into func_res_test_bison(result) values (JSON_MERGEPATCH('{"id":1,"first_name":"Iron","last_name":"Man"}', '{}' RETURNING VARCHAR2(10) error on error));
insert into func_res_test_bison(result) values (JSON_MERGEPATCH('{"id":1,"first_name":"Iron","last_name":"Man"}', '{}' RETURNING VARCHAR2(10) null on error));
insert into func_res_test_bison(result) values (JSON_VALUE('{"x":1, "y":2}', '$.y'));
insert into func_res_test_bison(result) values (JSON_VALUE('[1,2]', '$[2]' NULL ON ERROR));
insert into func_res_test_bison(result) values (JSON_VALUE('[1,2]', '$[2]' NULL ON empty));
insert into func_res_test_bison(result) values (JSON_VALUE('[1,2]', '$[2]' error ON empty));
insert into func_res_test_bison(result) values (JSON_VALUE('[1,2]', '$[2]' error ON ERROR));

insert into func_res_test_bison(result) select JSON_EXISTS(json_col, '$.address.city') from json_col_test order by id;
insert into func_res_test_bison(result) select JSON_EXISTS(json_col, '$.address.city' true on error) from json_col_test order by id;
insert into func_res_test_bison(result) select JSON_EXISTS(json_col, '$.address.city' false on error) from json_col_test order by id;
insert into func_res_test_bison(result) select JSON_EXISTS(json_col, '$.address.city' error on error) from json_col_test order by id;

insert into func_res_test_bison(result) values (json_set('{"name":"andy", "age":18, "addr":"China", "ho":[1,2,3,4]}', '$.name'));
insert into func_res_test_bison(result) values (json_set('{"name":"andy", "age":18, "addr":"China", "ho":[1,2,3,4]}', '$'));
insert into func_res_test_bison(result) values (json_set('{"name":"andy", "age":18, "addr":"China", "ho":[1,2,3,4]}', '$.name', '{"bbb":66, "aaa":54}'));
insert into func_res_test_bison(result) values (json_set('[[1,2,3,4]]', '$[0][6]', '{"aaa":54}', true returning clob error on error));
insert into func_res_test_bison(result) values (json_set('[[1,2,3,4]]', '$[0][6]', '{"aaa":54}', true returning clob));

insert into func_res_test_bison(result) select jsonb_mergepatch(a, '{"name":"andy", "age":12}') from jb_merpatch_tbl_bison where id = 1;
insert into func_res_test_bison(result) select JSONB_QUERY(a, '$[*]' WITH CONDITIONAL WRAPPER) from jb_merpatch_tbl_bison order by id;
insert into func_res_test_bison(result) select JSONB_VALUE(a, '$.addres') from jb_merpatch_tbl_bison order by id;
insert into func_res_test_bison(result) select JSONB_EXISTS(a, '$.id') from jb_merpatch_tbl_bison order by id;
insert into func_res_test_bison(result) select JSONB_SET(a, '$.id') from jb_merpatch_tbl_bison order by id;

insert into func_res_test_bison(result) SELECT JSON_OBJECT('name' is 'Tim', 'age' is 20);
insert into func_res_test_bison(result) SELECT JSON_OBJECT(KEY 'name' is 'Tim', KEY 'age' is 20);
insert into func_res_test_bison(result) SELECT JSON_OBJECT(KEY 'name' : 'Tim', KEY 'age' : 20); -- error
insert into func_res_test_bison(result) SELECT JSON_ARRAY(1,2,3,4);
insert into func_res_test_bison(result) SELECT JSON_ARRAY('[1,2,3]' FORMAT JSON, '{"x":1}' FORMAT JSON);
insert into func_res_test_bison(result) SELECT JSON_ARRAY('[1,2,3]' , '{"x":1}' FORMAT JSON);
insert into func_res_test_bison(result) SELECT JSON_ARRAY('[1,2,3]' FORMAT JSON, '{"x":1}');

insert into func_res_test_bison(result)  select interval '22' year;
insert into func_res_test_bison(result)  select interval '2022' year; --error
insert into func_res_test_bison(result)  select interval '2022' year(4);
insert into func_res_test_bison(result)  select interval '22' year to year;
insert into func_res_test_bison(result)  select interval '2022' year to year; --error
insert into func_res_test_bison(result)  select interval '2022' year(4) to year;
insert into func_res_test_bison(result)  select interval '22' year to MONTH; --error
insert into func_res_test_bison(result)  select interval '2022-11' year to MONTH; --error
insert into func_res_test_bison(result)  select interval '2022-11' year(4) to MONTH;
insert into func_res_test_bison(result)  select interval '0 0:0:1' day to second;
insert into func_res_test_bison(result)  select interval '0 0:0:1' day(5) to second(2);
insert into func_res_test_bison(result)  select interval '11 22:05' day to minute;
insert into func_res_test_bison(result)  select interval '100 10' day to hour; --error
insert into func_res_test_bison(result)  select interval '100 10' day(3) to hour;
insert into func_res_test_bison(result)  select interval '1' second(5,1);
insert into func_res_test_bison(result)  select interval '8' month;
insert into func_res_test_bison(result)  select interval '8' day;
insert into func_res_test_bison(result)  select interval '8' hour;
insert into func_res_test_bison(result)  select interval '8' minute;
insert into func_res_test_bison(result)  select interval '09:30' hour to day; --error
insert into func_res_test_bison(result)  select interval '09:30' minute to hour; --error
insert into func_res_test_bison(result)  select interval '09:30' hour to minute;
insert into func_res_test_bison(result)  select interval '09:30:1.11' hour to second;
insert into func_res_test_bison(result)  select interval '09:30' minute to second;

insert into func_res_test_bison(result) select 0x573456;
insert into func_res_test_bison(result) select X'573456';
insert into func_res_test_bison(result) select X'5734567'; --error
insert into func_res_test_bison(result) select x'573456'; --error

insert into func_res_test_bison(result) select 1::int;
insert into func_res_test_bison(result) select -(-4);
insert into func_res_test_bison(result) select -4;
insert into func_res_test_bison(result) select +5;
insert into func_res_test_bison(result) select 5423237233838653440 << 20;
insert into func_res_test_bison(result) select -5423237233838653440 >> 32;
insert into func_res_test_bison(result) select 542323723383865345324532452343440 >> 32;
insert into func_res_test_bison(result) select 5423237233838653440 >> 32;
insert into func_res_test_bison(result) select -542323723334534534534535838653440 >> 32;
insert into func_res_test_bison(result) select -5423237233838653440 >> 30;
insert into func_res_test_bison(result) select 838653440 >> 32234444444444444444444444444444444;
insert into func_res_test_bison(result) select 2147483648 + 1;
insert into func_res_test_bison(result) select 120::decimal(3, -1);
insert into func_res_test_bison(result) select 120::date;
insert into func_res_test_bison(result) select case when 1 = 0 then 1 - 1 else 2.123 end from sys_dummy;
insert into func_res_test_bison(result) select convert((case(cast(1 as int) & 2) when 0 then 1 else 2 end) / 2, int);
insert into func_res_test_bison(result) select convert((case(cast(1 as int) & 1) when (cast(1 as int) & 1) then (case (1) when (1) then (1) else (0) end) else (cast (3 as int) & 3) end) / 2, int);

insert into func_res_test_bison(result) select 1^2|3;
insert into func_res_test_bison(result) select 1&2<<3;
insert into func_res_test_bison(result) select 1&2>>3;
insert into func_res_test_bison(result) select 1<<3||4;
insert into func_res_test_bison(result) select 1>>3||4;
insert into func_res_test_bison(result) select 4||5+6;
insert into func_res_test_bison(result) select 4||6-1;
insert into func_res_test_bison(result) select 4+5*6;
insert into func_res_test_bison(result) select 4+5/6;
insert into func_res_test_bison(result) select 4+5%6;

insert into func_res_test_bison(result) SELECT SUBSTR('Quadratically',5,6);
insert into func_res_test_bison(result) SELECT SUBSTR('Quadratically' FROM 5 FOR 6);
insert into func_res_test_bison(result) SELECT SUBSTRING('Quadratically',5,6);
insert into func_res_test_bison(result) SELECT SUBSTRING('Quadratically' FROM 5 FOR 6);
insert into func_res_test_bison(result) SELECT EXTRACT (MONTH from '2018-10-04');
insert into func_res_test_bison(result) SELECT CONVERT('2018-06-28 13:14:15', timestamp);
insert into func_res_test_bison(result) SELECT TRIM(LEADING '1' FROM '123sfd111');
insert into func_res_test_bison(result) SELECT TRIM( '123sfd111','1');

select insert('abc', 2, 1, 'X') as r1, insert /*+ RULE */ ('abc', 2, 1, 'X') as r2 from sys_dummy;

select * from func_res_test_bison order by id;

------------------------------------
--same test case for func_res_test_bison_off

create table func_res_test_bison_off(id serial primary key, result varchar(1000));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[0,1,2,3,4]', '$[3]' WITH WRAPPER));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[*]' WITH CONDITIONAL WRAPPER));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]'));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty on error));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty on empty));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty ARRAY on empty));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty ARRAY on error));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty OBJECT on empty));
insert into func_res_test_bison_off(result) values (JSON_QUERY('[{"a":100},{"b":200},{"c":300}]', '$[3]' empty OBJECT on error));
insert into func_res_test_bison_off(result) values (JSON_MERGEPATCH('{"id":1,"first_name":"Iron","last_name":"Man"}', '{"last_name":"banana"}'));
insert into func_res_test_bison_off(result) values (JSON_MERGEPATCH('{"id":1,"first_name":"Iron","last_name":"Man"}', '{}' RETURNING VARCHAR2(10) error on error));
insert into func_res_test_bison_off(result) values (JSON_MERGEPATCH('{"id":1,"first_name":"Iron","last_name":"Man"}', '{}' RETURNING VARCHAR2(10) null on error));
insert into func_res_test_bison_off(result) values (JSON_VALUE('{"x":1, "y":2}', '$.y'));
insert into func_res_test_bison_off(result) values (JSON_VALUE('[1,2]', '$[2]' NULL ON ERROR));
insert into func_res_test_bison_off(result) values (JSON_VALUE('[1,2]', '$[2]' NULL ON empty));
insert into func_res_test_bison_off(result) values (JSON_VALUE('[1,2]', '$[2]' error ON empty));
insert into func_res_test_bison_off(result) values (JSON_VALUE('[1,2]', '$[2]' error ON ERROR));

insert into func_res_test_bison_off(result) select JSON_EXISTS(json_col, '$.address.city') from json_col_test order by id;
insert into func_res_test_bison_off(result) select JSON_EXISTS(json_col, '$.address.city' true on error) from json_col_test order by id;
insert into func_res_test_bison_off(result) select JSON_EXISTS(json_col, '$.address.city' false on error) from json_col_test order by id;
insert into func_res_test_bison_off(result) select JSON_EXISTS(json_col, '$.address.city' error on error) from json_col_test order by id;

insert into func_res_test_bison_off(result) values (json_set('{"name":"andy", "age":18, "addr":"China", "ho":[1,2,3,4]}', '$.name'));
insert into func_res_test_bison_off(result) values (json_set('{"name":"andy", "age":18, "addr":"China", "ho":[1,2,3,4]}', '$'));
insert into func_res_test_bison_off(result) values (json_set('{"name":"andy", "age":18, "addr":"China", "ho":[1,2,3,4]}', '$.name', '{"bbb":66, "aaa":54}'));
insert into func_res_test_bison_off(result) values (json_set('[[1,2,3,4]]', '$[0][6]', '{"aaa":54}', true returning clob error on error));
insert into func_res_test_bison_off(result) values (json_set('[[1,2,3,4]]', '$[0][6]', '{"aaa":54}', true returning clob));

insert into func_res_test_bison_off(result) select jsonb_mergepatch(a, '{"name":"andy", "age":12}') from jb_merpatch_tbl_bison where id = 1;
insert into func_res_test_bison_off(result) select JSONB_QUERY(a, '$[*]' WITH CONDITIONAL WRAPPER) from jb_merpatch_tbl_bison order by id;
insert into func_res_test_bison_off(result) select JSONB_VALUE(a, '$.addres') from jb_merpatch_tbl_bison order by id;
insert into func_res_test_bison_off(result) select JSONB_EXISTS(a, '$.id') from jb_merpatch_tbl_bison order by id;
insert into func_res_test_bison_off(result) select JSONB_SET(a, '$.id') from jb_merpatch_tbl_bison order by id;

insert into func_res_test_bison_off(result) SELECT JSON_OBJECT('name' is 'Tim', 'age' is 20);
insert into func_res_test_bison_off(result) SELECT JSON_OBJECT(KEY 'name' is 'Tim', KEY 'age' is 20);
insert into func_res_test_bison_off(result) SELECT JSON_OBJECT(KEY 'name' : 'Tim', KEY 'age' : 20); -- error
insert into func_res_test_bison_off(result) SELECT JSON_ARRAY(1,2,3,4);
insert into func_res_test_bison_off(result) SELECT JSON_ARRAY('[1,2,3]' FORMAT JSON, '{"x":1}' FORMAT JSON);
insert into func_res_test_bison_off(result) SELECT JSON_ARRAY('[1,2,3]' , '{"x":1}' FORMAT JSON);
insert into func_res_test_bison_off(result) SELECT JSON_ARRAY('[1,2,3]' FORMAT JSON, '{"x":1}');

insert into func_res_test_bison_off(result)  select interval '22' year;
insert into func_res_test_bison_off(result)  select interval '2022' year; --error
insert into func_res_test_bison_off(result)  select interval '2022' year(4);
insert into func_res_test_bison_off(result)  select interval '22' year to year;
insert into func_res_test_bison_off(result)  select interval '2022' year to year; --error
insert into func_res_test_bison_off(result)  select interval '2022' year(4) to year;
insert into func_res_test_bison_off(result)  select interval '22' year to MONTH; --error
insert into func_res_test_bison_off(result)  select interval '2022-11' year to MONTH; --error
insert into func_res_test_bison_off(result)  select interval '2022-11' year(4) to MONTH;
insert into func_res_test_bison_off(result)  select interval '0 0:0:1' day to second;
insert into func_res_test_bison_off(result)  select interval '0 0:0:1' day(5) to second(2);
insert into func_res_test_bison_off(result)  select interval '11 22:05' day to minute;
insert into func_res_test_bison_off(result)  select interval '100 10' day to hour; --error
insert into func_res_test_bison_off(result)  select interval '100 10' day(3) to hour;
insert into func_res_test_bison_off(result)  select interval '1' second(5,1);
insert into func_res_test_bison_off(result)  select interval '8' month;
insert into func_res_test_bison_off(result)  select interval '8' day;
insert into func_res_test_bison_off(result)  select interval '8' hour;
insert into func_res_test_bison_off(result)  select interval '8' minute;
insert into func_res_test_bison_off(result)  select interval '09:30' hour to day; --error
insert into func_res_test_bison_off(result)  select interval '09:30' minute to hour; --error
insert into func_res_test_bison_off(result)  select interval '09:30' hour to minute;
insert into func_res_test_bison_off(result)  select interval '09:30:1.11' hour to second;
insert into func_res_test_bison_off(result)  select interval '09:30' minute to second;

insert into func_res_test_bison_off(result) select 0x573456;
insert into func_res_test_bison_off(result) select X'573456';
insert into func_res_test_bison_off(result) select X'5734567'; --error
insert into func_res_test_bison_off(result) select x'573456'; --error

insert into func_res_test_bison_off(result) select 1::int;
insert into func_res_test_bison_off(result) select -(-4);
insert into func_res_test_bison_off(result) select -4;
insert into func_res_test_bison_off(result) select +5;
insert into func_res_test_bison_off(result) select 5423237233838653440 << 20;
insert into func_res_test_bison_off(result) select -5423237233838653440 >> 32;
insert into func_res_test_bison_off(result) select 542323723383865345324532452343440 >> 32;
insert into func_res_test_bison_off(result) select 5423237233838653440 >> 32;
insert into func_res_test_bison_off(result) select -542323723334534534534535838653440 >> 32;
insert into func_res_test_bison_off(result) select -5423237233838653440 >> 30;
insert into func_res_test_bison_off(result) select 838653440 >> 32234444444444444444444444444444444;
insert into func_res_test_bison_off(result) select 2147483648 + 1;
insert into func_res_test_bison_off(result) select 120::decimal(3, -1);
insert into func_res_test_bison_off(result) select 120::date;
insert into func_res_test_bison_off(result) select case when 1 = 0 then 1 - 1 else 2.123 end from sys_dummy;
insert into func_res_test_bison_off(result) select convert((case(cast(1 as int) & 2) when 0 then 1 else 2 end) / 2, int);
insert into func_res_test_bison_off(result) select convert((case(cast(1 as int) & 1) when (cast(1 as int) & 1) then (case (1) when (1) then (1) else (0) end) else (cast (3 as int) & 3) end) / 2, int);

insert into func_res_test_bison_off(result) select 1^2|3;
insert into func_res_test_bison_off(result) select 1&2<<3;
insert into func_res_test_bison_off(result) select 1&2>>3;
insert into func_res_test_bison_off(result) select 1<<3||4;
insert into func_res_test_bison_off(result) select 1>>3||4;
insert into func_res_test_bison_off(result) select 4||5+6;
insert into func_res_test_bison_off(result) select 4||6-1;
insert into func_res_test_bison_off(result) select 4+5*6;
insert into func_res_test_bison_off(result) select 4+5/6;
insert into func_res_test_bison_off(result) select 4+5%6;

insert into func_res_test_bison_off(result) SELECT SUBSTR('Quadratically',5,6);
insert into func_res_test_bison_off(result) SELECT SUBSTR('Quadratically' FROM 5 FOR 6);
insert into func_res_test_bison_off(result) SELECT SUBSTRING('Quadratically',5,6);
insert into func_res_test_bison_off(result) SELECT SUBSTRING('Quadratically' FROM 5 FOR 6);
insert into func_res_test_bison_off(result) SELECT EXTRACT (MONTH from '2018-10-04');
insert into func_res_test_bison_off(result) SELECT CONVERT('2018-06-28 13:14:15', timestamp);
insert into func_res_test_bison_off(result) SELECT TRIM(LEADING '1' FROM '123sfd111');
insert into func_res_test_bison_off(result) SELECT TRIM( '123sfd111','1');

-- should be 0, no not matched
select * from func_res_test_bison left join func_res_test_bison_off
on func_res_test_bison.id = func_res_test_bison_off.id
where func_res_test_bison.result != func_res_test_bison_off.result ;

alter system set use_bison_parser = true;

drop table jb_merpatch_tbl_bison;
drop table json_col_test;
drop table func_res_test_bison;
drop table func_res_test_bison_off;
------------------------------------
--function/expression test end
------------------------------------

--if/lnnvl/group_concat/listagg/count over
CREATE TABLE  test_func_2
(
  staff_ID       NUMBER(6) not null,
  NAME           VARCHAR2(20),
  EMAIL          VARCHAR2(25),
  PHONE_NUMBER   VARCHAR2(20),
  HIRE_DATE      DATE,
  employment_ID  VARCHAR2(10),
  SALARY         NUMBER(8,2),
  MANAGER_ID     NUMBER(6),
  section_ID     NUMBER(4)
);
INSERT INTO test_func_2
values (111, '张三', 'zhangsan@126.com', '13312345678', to_date('11-11-1999', 'dd-mm-yyyy'), 'SH_CLERK',  NULL, 124, 50);
INSERT INTO  test_func_2
values (222, '李四', 'lisi@126.com', '13312345679', to_date('13-05-2000', 'dd-mm-yyyy'), 'SH_CLERK', 2600.00, 124, 50);
INSERT INTO  test_func_2 
values (333, '王五', 'wangwu@126.com', '13312345680', to_date('01-11-1987', 'dd-mm-yyyy'), 'AD_ASST', 4400.00, 101, 10);
INSERT INTO  test_func_2 
values (444, '赵二', 'zhaoer@126.com', '13312345681', to_date('13-12-1988', 'dd-mm-yyyy'), 'AD_ASST', 3900.00, 101, 10);
SELECT staff_ID, IF(SALARY < 4000, SALARY, 'secret') "SALARY" FROM test_func_2 WHERE staff_ID IS NOT NULL ORDER BY staff_ID;
SELECT staff_ID,NAME,SALARY FROM test_func_2 WHERE LNNVL(SALARY<10000.00);
SELECT staff_ID,GROUP_CONCAT(SALARY) FROM test_func_2 GROUP BY staff_ID;
select listagg(staff_ID) within group(order by staff_ID) over(partition by section_ID) from test_func_2;
select count(staff_ID) over(partition by section_ID order by staff_ID) from test_func_2;
drop table test_func_2; 

--select (subquery)
select (select id from sys_tables);  -- error
select (select id from sys_tables limit 1);
--array
select array[1,2];
select array[];
--join
create table t_first(a int, b int);
insert into t_first values(1,11),(2,22),(3,33);
create table t_second(c int, d int);
insert into t_second values(3,33);
select * from t_first,t_second where a(+)=c order by a;
select * from t_first,t_second where t_first.a(+)=c order by a;
select * from t_first,t_second where c=a(+) order by a;
select * from t_first,t_second where c=t_first.a(+) order by a;
select * from t_first,t_second where c(+)=a order by a;
select * from t_first,t_second where t_second.c(+)=a order by a;
select * from t_first,t_second where a=c(+) order by a;
select * from t_first,t_second where a=t_second.c(+) order by a;
-- Whitespace inside outer join markers and an ordinary unary plus.
select count(*) as n, count(z.c) as matched from t_first x, t_second y, t_second z where x.a=y.c( +) and y.c=z.c(+ );
select count(*) as n, count(c) as matched from t_first, t_second where ( + a )=c( + );
select count(*) as n, count(c) as matched from t_first, t_second where a=c( +
);
select * from t_first,t_second where a(+)=c(+); --error
select * from t_first,t_second where t_second.*(+)=a; --error
-- Parenthesized comma table groups reuse the existing join inputs.
select count(*) as n from (t_first x, t_second y) join t_first z on y.c=z.a;
select count(*) as n from t_first z join (t_first x, t_second y) on y.c=z.a;
select count(*) as n from (t_first x, t_second y, t_first z);
select count(*) as n from ((t_first x, t_second y), t_first z);
select count(*) as n from (((t_first x, t_second y)));
select count(*) as n from (t_first x join t_second y on x.a=y.c, t_first z);
select count(*) as n from (t_first x, t_second y join t_first z on y.c=z.a);
-- Correlated EXISTS keeps outer references visible through the grouped join.
select count(*) as n from t_first t1, t_first t2, t_first t3 where exists(select * from (t_first t11, t_second t12) join t_first t13 on t12.c=t13.a where t11.a between t1.a and t2.a+t3.a);
select count(*) as n from t_first t1, t_first t2, t_first t3 where exists(select * from (t_first t11 cross join t_second t12) join t_first t13 on t12.c=t13.a where t11.a between t1.a and t2.a+t3.a);
-- ON can reference both group members; preserve outer-join grouping.
select count(*) as n, count(z.c) as matched from (t_first x, t_first y) left join t_second z on x.a+y.a=z.c;
select count(*) as n, count(z.c) as matched from (t_first x cross join t_first y) left join t_second z on x.a+y.a=z.c;
select count(*) as n, count(x.a) as matched from (t_first x, t_first y) right join t_first z on x.a+y.a=z.a;
-- Reject malformed groups and whole-group aliases.
select count(*) from (); --error
select count(*) from (t_first x,); --error
select count(*) from (t_first x, t_second y) group_alias; --error
drop table t_first;
drop table t_second;
--quote
select 1 as `1`; 
create table `t_lowercase`(`a_lowercase` int);
select count(*) from sys_tables where NAME='t_lowercase';
select sys_columns.name from sys_tables join sys_columns on sys_tables.id=sys_columns.TABLE# where sys_tables.NAME='t_lowercase';
drop table t_lowercase; --error
drop table `t_lowercase`;

--- error, reservered keyword, can't be object name
create table t_reserverd_test(rownum int);
create table t_reserverd_test(rowid int);
create table t_reserverd_test(rowscn int);
create table t_reserverd_test(sysdate int);
create table t_reserverd_test(null int);
create table t_reserverd_test(true int);
create table t_reserverd_test(false int);
create table t_reserverd_test(user int);

--- quoted keyword can be column name, but "ROWID" is an exception
drop table if exists t_reserverd_test;
create table t_reserverd_test("rowid" int);
drop table if exists t_reserverd_test;
create table test4("ROWID" int);

--test special no arg func
create table t_special_no_arg_func(a varchar(100));
insert into t_special_no_arg_func select curdate;
insert into t_special_no_arg_func select current_date;
insert into t_special_no_arg_func select current_timestamp;
insert into t_special_no_arg_func select now;
insert into t_special_no_arg_func select systimestamp;
insert into t_special_no_arg_func select localtimestamp;
insert into t_special_no_arg_func select utc_timestamp;
insert into t_special_no_arg_func select sysdate;

-- all value have year value, so it muse be start with 20XX, use left to get first two char
select left(a, 2) from t_special_no_arg_func;
select left ($$'''E'''e''$$,3) AS RESULT;
drop table if exists bison_ident_quote_t;
create table bison_ident_quote_t ("a''b" int);
insert into bison_ident_quote_t ("a''b") values (7);
select t."a''b" as ident_result from bison_ident_quote_t t;
drop table if exists bison_ident_quote_t;
delete from t_special_no_arg_func;
insert into t_special_no_arg_func select rowid;
-- rowid, length is 18
select length(a) from t_special_no_arg_func;
drop table t_special_no_arg_func;

select dbtimezone;
select sessiontimezone;
select rownum;
select rowscn;
select null;
select true;
select false;
select user;

--success, keyword can be object name
create table curdate(curdate int);
create table current_date(current_date int);
create table current_timestamp(current_timestamp int);
create table dbtimezone(dbtimezone int);
create table now(now int);
create table systimestamp(systimestamp int);
create table localtimestamp(localtimestamp int);
create table utc_timestamp(utc_timestamp int);
create table sessiontimezone(sessiontimezone int);

insert into curdate values(1);
insert into current_date values(1);
insert into current_timestamp values(1);
insert into dbtimezone values(1);
insert into now values(1);
insert into systimestamp values(1);
insert into localtimestamp values(1);
insert into utc_timestamp values(1);
insert into sessiontimezone values(1);

-- will be column name, not function
select curdate from curdate;
select current_date from current_date;
select current_timestamp from current_timestamp;
select dbtimezone from dbtimezone;
select now from now;
select systimestamp from systimestamp;
select localtimestamp from localtimestamp;
select utc_timestamp from utc_timestamp;
select sessiontimezone from sessiontimezone;

drop table curdate;
drop table current_date;
drop table current_timestamp;
drop table dbtimezone;
drop table now;
drop table systimestamp;
drop table localtimestamp;
drop table utc_timestamp;
drop table sessiontimezone;



alter system set use_bison_parser = true;
CREATE TABLE bison_test (
    id INT NOT NULL,
    name CHAR(50),
    job VARCHAR(30),
    salary NUMBER
);
--success
INSERT INTO bison_test VALUES (1, 'jack', 'teacher', 2000);
CREATE INDEX idx ON bison_test(id);
SELECT INDEX_NAME, PARTITIONED, STATUS, INI_TRANS FROM MY_INDEXES WHERE TABLE_NAME = 'BISON_TEST';
ALTER INDEX idx REBUILD;
ALTER INDEX idx UNUSABLE;
ALTER INDEX idx REBUILD;
ALTER INDEX idx UNUSABLE ONLINE;
ALTER INDEX idx REBUILD;
ALTER INDEX idx UNUSABLE DEFERRED INVALIDATION;
ALTER INDEX idx REBUILD;
ALTER INDEX idx UNUSABLE IMMEDIATE INVALIDATION;
ALTER INDEX idx RENAME TO idx_id;
ALTER INDEX idx_id RENAME TO idx;
ALTER INDEX idx INITRANS 5;
SELECT INDEX_NAME, PARTITIONED, STATUS, INI_TRANS FROM MY_INDEXES WHERE TABLE_NAME = 'BISON_TEST';

drop table bison_test;
CREATE TABLE sales (
    id INT,
    sale_date DATE,
    amount NUMBER
)
PARTITION BY RANGE (sale_date) (
    PARTITION p1 VALUES LESS THAN ('2024-01-01'),
    PARTITION p2 VALUES LESS THAN ('2025-01-01'),
    PARTITION p3 VALUES LESS THAN ('2026-  2 01-01')
);

INSERT INTO sales VALUES (1, '2023-06-15', 1000);
INSERT INTO sales VALUES (2, '2024-06-15', 2000);
INSERT INTO sales VALUES (3, '2025-06-15', 3000);

CREATE INDEX global_idx ON sales(id);
CREATE INDEX local_idx ON sales(sale_date) LOCAL;
SELECT INDEX_NAME, PARTITIONED, STATUS, INI_TRANS FROM MY_INDEXES WHERE TABLE_NAME = 'SALES' order by INDEX_NAME;
SELECT PARTITION_NAME, STATUS, INI_TRANS FROM MY_IND_PARTITIONS WHERE INDEX_NAME='LOCAL_IDX' order by PARTITION_NAME;
ALTER INDEX global_idx REBUILD;
ALTER INDEX global_idx UNUSABLE;
ALTER INDEX global_idx RENAME TO global_idx_new;
ALTER INDEX global_idx_new RENAME TO global_idx;
ALTER INDEX global_idx INITRANS 5;
ALTER INDEX local_idx REBUILD PARTITION p1;
ALTER INDEX local_idx REBUILD PARTITION p2;
ALTER INDEX local_idx MODIFY PARTITION p1 UNUSABLE;
ALTER INDEX local_idx MODIFY PARTITION p2 UNUSABLE;
ALTER INDEX local_idx MODIFY PARTITION p1 COALESCE;
ALTER INDEX local_idx MODIFY PARTITION p2 INITRANS 3;
ALTER INDEX local_idx MODIFY PARTITION p3 INITRANS 0;
SELECT PARTITION_NAME, STATUS, INI_TRANS FROM MY_IND_PARTITIONS WHERE INDEX_NAME='LOCAL_IDX' order by PARTITION_NAME;
ALTER INDEX global_idx UNUSABLE;
ALTER INDEX global_idx REBUILD;

drop table sales;
drop table if exists bison_ts_lit;
create table bison_ts_lit(
    id int,
    ts timestamp(6),
    ts_ltz timestamp with local time zone
);
insert into bison_ts_lit(id, ts, ts_ltz) values
    (1, TIMESTAMP '2023-04-29 10:45:30.123456', TIMESTAMP '2023-04-29 12:34:56');
insert into bison_ts_lit(id, ts_ltz) values (2, systimestamp);
select count(*) as between_cnt from bison_ts_lit
where ts between TIMESTAMP '2023-04-29 10:00:00' and TIMESTAMP '2023-04-29 11:00:00';
select count(*) as ltz_cnt from bison_ts_lit where ts_ltz is not null;
drop table bison_ts_lit;

create table test_array1(id int, idd int[]);
create table test_array2(id int, idd int[5]);
create table test_array3(c1 clob[]); --error
create table test_array4(c1 clob[5]); --error
drop table test_array1;
drop table test_array2;
drop table if exists bison_corr_depts;
drop table if exists bison_corr_emps;
create table bison_corr_depts(dept_id int, dept_name varchar2(50));
create table bison_corr_emps(emp_id int, dept_id int);
insert into bison_corr_depts values (1, 'IT'), (2, 'HR'), (3, 'FINANCE');
insert into bison_corr_emps values (1, 1), (2, 2), (3, 3);
create table bison_corr_result as
select dept_id, dept_name
from bison_corr_depts d
where exists (
    select 1
    from bison_corr_emps e
    where e.dept_id = d.dept_id
);
drop table bison_corr_result;
drop table bison_corr_emps;
drop table bison_corr_depts;
alter system set use_bison_parser = true;
select regexp_count('123123123123', '123', 3, 'i') count;
select 1 clob;
select 1 jsonb;
-- IP is a non-reserved keyword and can be used as a bare SELECT alias.
select 1 ip;
select case when 1 = 1 then 7 end iP;

-- Keep the scalar subquery inside CASE and resolve the alias in ORDER BY.
select case when t.id = 1 then (select 7 from sys.sys_dummy) end ip
from (select 1 as id from sys.sys_dummy) t order by ip;

select case when 1 = 1 then 7 end as ip;
select case when 1 = 1 then 7 end "IP";
-- JOIN can name a result column, including before a closing parenthesis.
select 1 as join from sys_dummy;
select 1 join from sys_dummy;
select t.join from (select 7 join) t;
select 1 as "join" from sys_dummy;
select x.n join from (select 2 n from sys_dummy union all select 1 n from sys_dummy) x order by join;
select count(*) as join from sys_dummy join sys_dummy b on 1 = 0;
-- RESULT is also a non-reserved keyword that can name a bare SELECT alias.
select 1 result;
select abs(-7) ReSuLt from sys_dummy order by result desc;
select case when t.id = 1 then (select 4 from sys.sys_dummy) else -1 end RESULT
from (select 1 as id from sys.sys_dummy union all select 2 from sys.sys_dummy) t order by result desc;
select 1 as result from sys_dummy;
select 1 "RESULT" from sys_dummy;
create table bison_result_alias(result int, id int);
insert into bison_result_alias values (2, 10), (1, 20);
select result from bison_result_alias order by result;
-- An output alias takes precedence over the source column in ORDER BY.
select t.id result, t.result original_result from bison_result_alias t order by result desc;
drop table bison_result_alias;
select 8 year, 9 time;
select extract(month from date '2001-02-03') month, 3 day, 4 hour, 5 minute, 6 second, abs(-7) value;
create table bison_alias_print_media(ad_composite blob);
select to_blob(ad_composite) blob from bison_alias_print_media;
drop table bison_alias_print_media;
create table bison_alias_emp(empno number(4) not null, ename varchar2(10), job varchar2(9), mgr number(4), hiredate date, sal number(7, 2), comm number(7, 2), deptno number(2));
select deptno, ename, sal, dense_rank() over (partition by deptno order by sal) dense_rank from bison_alias_emp where deptno = 30 order by dense_rank, ename;
drop table bison_alias_emp;

with lead_ids as (
    select 1 as id from sys_dummy union all
    select 2 from sys_dummy union all
    select 3 from sys_dummy
)
select id, lead(id, 1, -1) over (order by id asc) as lead_asc,
       lead(id, 1, -1) over (order by id desc) as lead_desc,
       lag(id, 1, -1) over (order by id asc) as lag_asc
from lead_ids order by id;

create table bison_lead_order_keys (id int, key_val int);
insert into bison_lead_order_keys values (1, 10), (2, null), (3, 20), (4, 10);
select id, lead(id, 1, -1) over (order by key_val asc nulls first, id desc) as lead_nf,
       lead(id, 1, -1) over (order by key_val desc nulls last, id asc) as lead_nl
from bison_lead_order_keys order by id;
drop table bison_lead_order_keys purge;

select sum(1) over (range between 1 preceding and 1 following) from sys_dummy order by 1; --error
select sum(1) over (partition by 1 rows 1 preceding) from sys_dummy; --error
select n, sum(n) over () as win_total, sum(n) over (partition by n) as grp_total,
       sum(n) over (order by n range 1 preceding) as sum_range,
       sum(n) over (order by n rows 1 preceding) as sum_rows
from (select 1 n from sys_dummy union all select 3 from sys_dummy) t order by n;

-- The DELETE target alias must not be registered as a source table before FROM/JOIN is parsed.
drop table if exists bison_delete_alias_t1;
drop table if exists bison_delete_alias_t2;
create table bison_delete_alias_t1(id int);
create table bison_delete_alias_t2(id int);
insert into bison_delete_alias_t1 values (1);
insert into bison_delete_alias_t2 values (1);
commit;
delete d
from bison_delete_alias_t2 d
join bison_delete_alias_t1 j on d.id = j.id
where d.id < 100
  and d.id < 200
  and j.id < 3000;
select count(*) from bison_delete_alias_t2;
rollback;
drop table bison_delete_alias_t2;
drop table bison_delete_alias_t1;

-- Validate time fields before date encoding.
alter session set NLS_DATE_FORMAT = 'YYYY-MM-DD HH24:MI:SS';
alter session set NLS_TIMESTAMP_FORMAT = 'YYYY-MM-DD HH24:MI:SS.FF6';
alter session set NLS_TIMESTAMP_TZ_FORMAT = 'YYYY-MM-DD HH24:MI:SS.FF6 TZH:TZM';

select next_day('9999-12-31 24:59:59', 1) from sys_dummy; --error
select next_day('2024-02-29 24:00:00', 1) from sys_dummy; --error
select next_day('2024-02-29 99:00:00', 1) from sys_dummy; --error
select next_day('2024-02-29 838:00:00', 1) from sys_dummy; --error
select next_day('2024-02-29 23:60:00', 1) from sys_dummy; --error
select next_day('2024-02-29 23:59:60', 1) from sys_dummy; --error
select cast('9999-12-31 24:59:59.000000' as timestamp) from sys_dummy; --error
select cast('9999-12-31 24:59:59.000000 +08:00' as timestamp with time zone) from sys_dummy; --error
select extract(year from '99991231245959') from sys_dummy; --error
select next_day('9999-12-31 23:59:59', 1) from sys_dummy; --error

select next_day('2024-02-29 23:59:59', 1) from sys_dummy;
select next_day('2024-02-29', 1) from sys_dummy;
select cast('0001-01-01 00:00:00' as date) from sys_dummy;
select cast('9999-12-31 23:59:59' as date) from sys_dummy;
select cast('9999-12-31 23:59:59.999999' as timestamp) from sys_dummy;
select cast('2024-02-29 23:59:59.999999 +08:00' as timestamp with time zone) from sys_dummy;
select extract(year from '99991231235959') from sys_dummy;
select 1 as database_alive from sys_dummy;

-- Accept integral decimal numeric modifiers.
SELECT CAST(12 AS NUMBER2(10,0.00)), CAST(12.34 AS NUMBER2(10,1.00)) FROM SYS_DUMMY;

ALTER SYSTEM SET use_bison_parser = TRUE;
DROP TABLE IF EXISTS repro_unpivot PURGE;
CREATE TABLE repro_unpivot(a INT, b INT);
INSERT INTO repro_unpivot VALUES (1, 2);
SELECT u.* FROM repro_unpivot UNPIVOT(v FOR k IN (a, b)) u ORDER BY k;
SELECT u.* FROM (SELECT a, b FROM repro_unpivot) UNPIVOT(v FOR k IN (a, b)) u ORDER BY k;
SELECT u.* FROM (repro_unpivot) UNPIVOT(v FOR k IN (a, b)) u ORDER BY k;
DROP TABLE repro_unpivot PURGE;
DROP TABLE IF EXISTS repro_unpivot_part PURGE;
CREATE TABLE repro_unpivot_part(a INT, b INT) PARTITION BY RANGE(a) (PARTITION p1 VALUES LESS THAN(2), PARTITION p2 VALUES LESS THAN(MAXVALUE));
INSERT INTO repro_unpivot_part VALUES (1, 2), (3, 4);
SELECT u.* FROM repro_unpivot_part PARTITION(p1) UNPIVOT(v FOR k IN (a, b)) u ORDER BY k;
SELECT u.* FROM (repro_unpivot_part PARTITION(p1) UNPIVOT(v FOR k IN (a, b)) u) ORDER BY k;
SELECT p.* FROM repro_unpivot_part PARTITION(p1) PIVOT(SUM(b) FOR a IN (1 AS a1, 3 AS a3)) p;
DROP TABLE repro_unpivot_part PURGE;
-- PARTITION ... VALUES stays a values clause.
drop table if exists bison_values_fn_part;
create table bison_values_fn_part(id int, c int) partition by list(c) (partition p1 values (1), partition p2 values (2));
insert into bison_values_fn_part values (1, 1);
select id, c from bison_values_fn_part;
drop table bison_values_fn_part;

-- LIMIT offset, row_count is the MySQL comma form.
select n from (select level as n from sys_dummy connect by level <= 20) t order by n limit 5, 10;
select n from (select level as n from sys_dummy connect by level <= 20) t order by n limit 10 offset 5;
select n from (select level as n from sys_dummy connect by level <= 20) t order by n limit 10, 0;
select count(*) from (
    select t1.n from (select level as n from sys_dummy connect by level <= 30) t1
    join (select level as n from sys_dummy connect by level <= 30) t2 on t1.n = t2.n
    limit 5, 10);

select count(*) as matched from sys_dummy where (null-1) is null and (1-1) is not null and (4-1)/2-2 is not null;
drop table if exists bison_array_ss;
create table bison_array_ss (id int, f10 int[]);
insert into bison_array_ss values (1, array[1]);
update bison_array_ss set f10[+0767]=123456;
commit;
select f10[+0767] from bison_array_ss;
update bison_array_ss set f10[-0767]=123456;
select f10[-0767] from bison_array_ss;
drop table bison_array_ss;
alter system set use_bison_parser = false;

-- Data types in A compatibility mode: FLOAT, special values, LONG RAW and DEC.
-- Exercise both parser paths; every section is independent and cleans up after itself.

-- 1. FLOAT(p) maps to NUMERIC(floor(p*0.30103)) with floating scale.
alter system set use_bison_parser = true scope = memory;
drop table if exists od_float;
create table od_float(c_float10 float(10), c_float126 float(126));
desc od_float;
insert into od_float values(1.5, 123456.789);
select * from od_float;
create table od_float_bad(c float(127)); --error
drop table od_float purge;

alter system set use_bison_parser = false scope = memory;
drop table if exists od_float;
create table od_float(c_float10 float(10), c_float126 float(126));
desc od_float;
insert into od_float values(1.5, 123456.789);
select * from od_float;
create table od_float_bad(c float(127)); --error
drop table od_float purge;

-- 1b. FLOAT keeps floating scale but enforces significant digits; two-argument
-- FLOAT still rounds by scale. SHOW CREATE emits replayable FLOAT(p).
alter system set use_bison_parser = true scope = memory;
drop table if exists od_float_limits;
create table od_float_limits(c10 float(10), c53 float(53), c8s2 float(8,2));
desc od_float_limits;
insert into od_float_limits values(1.23456789, 123456.789, 1.239);
insert into od_float_limits values(9.999, 999999999999999.9, 1.239);
insert into od_float_limits values(0.9999, 0.9999999999999999, 1.239);
insert into od_float_limits values(-9.99, -0.9999, 1.239);
select * from od_float_limits;
drop table od_float_limits purge;

drop table if exists od_float_replay;
create table od_float_replay(c float(53), c126 float(126));
show create table od_float_replay;
drop table od_float_replay purge;
-- These are the normalized DDL types emitted by SHOW CREATE above.
create table od_float_replay(c float(53), c126 float(126));
desc od_float_replay;
insert into od_float_replay values(1.5, 2.5);
select * from od_float_replay;
drop table od_float_replay purge;

alter system set use_bison_parser = false scope = memory;
drop table if exists od_float_limits;
create table od_float_limits(c10 float(10), c53 float(53), c8s2 float(8,2));
desc od_float_limits;
insert into od_float_limits values(1.23456789, 123456.789, 1.239);
insert into od_float_limits values(9.999, 999999999999999.9, 1.239);
insert into od_float_limits values(0.9999, 0.9999999999999999, 1.239);
insert into od_float_limits values(-9.99, -0.9999, 1.239);
select * from od_float_limits;
drop table od_float_limits purge;
alter system set use_bison_parser = true scope = memory;

-- 2. Predefined constants: real columns win; unresolvable names become constants.
alter system set use_bison_parser = true scope = memory;
select binary_float_infinity as bf_inf, binary_double_nan as bd_nan;
select binary_float_infinity[1]; --error
select binary_double_infinity + binary_float_nan as mixed_nan;
select binary_double_infinity - binary_double_infinity as inf_sub_inf;
select binary_double_infinity + cast(1 as number) as inf_add_num;
select cast(1 as number) + binary_float_nan as num_add_nan;
select binary_double_infinity + cast(1 as number2) as inf_add_number2;
select cast(1 as number2) + binary_double_infinity as number2_add_inf;
select binary_double_nan + cast(1 as number2) as nan_add_number2;
select cast(1 as number2) + binary_double_nan as number2_add_nan;
select cast(1.5 as real) + cast(2 as number2) as finite_real_number2;

-- issue #480: infinity equality keeps its sign and DELETE removes only +inf.
select 1 from sys_dummy where binary_float_infinity = binary_float_infinity;
select 1 from sys_dummy where binary_float_infinity = -binary_float_infinity;
select 1 from sys_dummy where binary_double_infinity = binary_double_infinity;
select 1 from sys_dummy where binary_double_infinity = -binary_double_infinity;
select 1 from sys_dummy where binary_float_infinity = binary_double_infinity;
select 1 from sys_dummy where binary_float_infinity = -binary_double_infinity;
drop table if exists od_inf_compare;
create table od_inf_compare(id int, r real);
insert into od_inf_compare values(1, to_binary_float('Inf'));
insert into od_inf_compare values(2, to_binary_float('-Inf'));
delete from od_inf_compare where r = binary_float_infinity;
select * from od_inf_compare;
drop table od_inf_compare purge;

drop table if exists od_special;
create table od_special(binary_float_infinity number, binary_double_nan int);
insert into od_special values(42, 7);
select binary_float_infinity, binary_double_nan from od_special;
select binary_double_infinity as const_inf from od_special;
drop table od_special purge;

drop table if exists od_special_left;
drop table if exists od_special_right;
create table od_special_left(binary_double_nan int);
create table od_special_right(binary_double_nan int);
insert into od_special_left values(7);
insert into od_special_right values(8);
select binary_double_nan from od_special_left, od_special_right; --error
select l.binary_double_nan from od_special_left l, od_special_right r;
drop table od_special_left purge;
drop table od_special_right purge;

alter system set use_bison_parser = false scope = memory;
select binary_float_infinity as bf_inf_native, binary_double_nan as bd_nan_native;
select binary_float_infinity[1]; --error
select binary_double_infinity + cast(1 as number) as inf_add_num_native;
select 1 from sys_dummy where binary_float_infinity = binary_float_infinity;
select 1 from sys_dummy where binary_float_infinity = -binary_float_infinity;
select 1 from sys_dummy where binary_double_infinity = binary_double_infinity;
select 1 from sys_dummy where binary_double_infinity = -binary_double_infinity;
select 1 from sys_dummy where binary_float_infinity = binary_double_infinity;
select 1 from sys_dummy where binary_float_infinity = -binary_double_infinity;
alter system set use_bison_parser = true scope = memory;

-- 3. In A compatibility mode, only LONG RAW consumes RAW and maps to BLOB.
drop table if exists od_long;
create table od_long(c_long long, c_raw long raw);
desc od_long;
create table od_clob_raw(c clob raw); --error
create table od_text_raw(c text raw); --error
create table od_nchar_raw(c nchar raw); --error
drop table od_long purge;

-- Issue #477: LONG RAW is also a PL parameter, return and local variable type.
drop function if exists od_long_raw_fn;
create or replace function od_long_raw_fn(p in long raw) return long raw as
    v long raw;
begin
    v := p;
    return v;
end;
/
drop function od_long_raw_fn;
drop table if exists od_long_ident;
create table od_long_ident(long int);
insert into od_long_ident values(1);
select long from od_long_ident;
drop table od_long_ident purge;

-- LONG remains available as a column, a datatype and an unqualified function name.
drop function if exists long;
create or replace function long return int
is
begin
    return 7;
end;
/
select long() as long_func;
drop function long;

alter system set use_bison_parser = false scope = memory;
drop table if exists od_long;
create table od_long(c_long long, c_raw long raw);
desc od_long;
create table od_clob_raw(c clob raw); --error
drop table od_long purge;
drop function if exists od_long_raw_fn;
create or replace function od_long_raw_fn(p in long raw) return long raw as
    v long raw;
begin
    v := p;
    return v;
end;
/
drop function od_long_raw_fn;
alter system set use_bison_parser = true scope = memory;

-- 4. DEC aliases DECIMAL and remains usable as an identifier.
drop table if exists od_dec;
create table od_dec(c_dec dec(10,2), c_decimal decimal(10,2));
insert into od_dec values(12.34, 56.78);
select * from od_dec;
drop table od_dec purge;
drop table if exists od_dec_ident;
create table od_dec_ident(dec int);
insert into od_dec_ident values(1);
select dec from od_dec_ident;
drop table od_dec_ident purge;

drop table if exists od_dec;
create table od_dec(c_dec dec(10,2), c_decimal decimal(10,2));
insert into od_dec values(12.34, 56.78);
select * from od_dec;
drop table od_dec purge;

alter system set use_bison_parser = false scope = memory;
select cast(1 as dec(4)) as dec_cast, cast(1 as decimal(4)) as decimal_cast;
alter system set use_bison_parser = true scope = memory;

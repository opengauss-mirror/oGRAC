-- Oracle datatype compatibility rework: FLOAT/REAL, special values, LONG RAW and DEC.
-- Exercise both parser paths; every section is independent and cleans up after itself.

-- 1. FLOAT(p)/REAL keeps fractional values; precision caps remain enforced.
alter system set use_bison_parser = true scope = memory;
drop table if exists od_float;
create table od_float(c_float10 float(10), c_float126 float(126), c_real63 real(63));
insert into od_float values(1.5, 123456.789, 2.25);
select * from od_float;
create table od_float_bad(c float(127)); --error
create table od_real_bad(c real(64)); --error
drop table od_float purge;

alter system set use_bison_parser = false scope = memory;
drop table if exists od_float;
create table od_float(c_float10 float(10), c_float126 float(126), c_real63 real(63));
insert into od_float values(1.5, 123456.789, 2.25);
select * from od_float;
create table od_float_bad(c float(127)); --error
create table od_real_bad(c real(64)); --error
drop table od_float purge;

-- 2. Predefined constants: real columns win; unresolvable names become constants.
alter system set use_bison_parser = true scope = memory;
select binary_float_infinity as bf_inf, binary_double_nan as bd_nan;
select binary_double_infinity + binary_float_nan as mixed_nan;
select binary_double_infinity - binary_double_infinity as inf_sub_inf;
select binary_double_infinity + cast(1 as number) as inf_add_num;
select cast(1 as number) + binary_float_nan as num_add_nan;
drop table if exists od_special;
create table od_special(binary_float_infinity number, binary_double_nan int);
insert into od_special values(42, 7);
select binary_float_infinity, binary_double_nan from od_special;
select binary_double_infinity as const_inf from od_special;
drop table od_special purge;

alter system set use_bison_parser = false scope = memory;
select binary_float_infinity as bf_inf_native, binary_double_nan as bd_nan_native;
select binary_double_infinity + cast(1 as number) as inf_add_num_native;
alter system set use_bison_parser = true scope = memory;

-- 3. Only Oracle LONG RAW consumes RAW and maps to BLOB; other types still fail.
drop table if exists od_long;
create table od_long(c_long long, c_raw long raw);
desc od_long;
create table od_clob_raw(c clob raw); --error
create table od_text_raw(c text raw); --error
create table od_nchar_raw(c nchar raw); --error
drop table od_long purge;
drop table if exists od_long_ident;
create table od_long_ident(long int);
insert into od_long_ident values(1);
select long from od_long_ident;
drop table od_long_ident purge;

alter system set use_bison_parser = false scope = memory;
drop table if exists od_long;
create table od_long(c_long long, c_raw long raw);
desc od_long;
create table od_clob_raw(c clob raw); --error
drop table od_long purge;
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

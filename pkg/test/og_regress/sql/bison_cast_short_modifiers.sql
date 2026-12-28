alter system set use_bison_parser = true scope = memory;

select cast(1 as short signed) from sys_dummy;
select cast(1 as short unsigned) from sys_dummy;
select convert(1, short signed) from sys_dummy;
select convert(1, short unsigned) from sys_dummy;
select cast(1 as signed short) from sys_dummy;
select cast(1 as short) from sys_dummy;
select cast(1 as int signed) from sys_dummy;

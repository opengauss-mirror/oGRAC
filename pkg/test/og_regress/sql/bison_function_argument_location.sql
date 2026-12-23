alter system set use_bison_parser = true scope=memory;

select ln(unhex('7890')) from sys_dummy;
select log(10, unhex('7890')) from sys_dummy;
select log(arg => unhex('7890')) from sys_dummy;
select log(arg := unhex('7890')) from sys_dummy;
select cos(
    unhex('7890')) from sys_dummy;
select ln(2/0) from sys_dummy;
select try_get_lock(null) from sys_dummy;

declare
    v int;
begin
    execute immediate 'select try_get_lock(:name) from sys_dummy' into v using null;
exception
    when no_data_found then null;
end;
/
select ln(1) as valid_ln, log(10,100) as valid_log from sys_dummy;

alter system set use_bison_parser = false scope=memory;

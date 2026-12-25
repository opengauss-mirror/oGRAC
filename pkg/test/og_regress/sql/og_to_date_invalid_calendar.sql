-- Invalid calendar dates must be rejected instead of rolling into the next month.
select to_date('2026-02-30', 'yyyy-mm-dd') from sys_dummy; --error
select to_date('2026-04-31', 'yyyy-mm-dd') from sys_dummy; --error
select to_date('2026-02-29', 'yyyy-mm-dd') from sys_dummy; --error
select to_char(to_date('30-02-2026', 'dd-mm-yyyy'), 'yyyy-mm-dd') from sys_dummy; --error
select to_timestamp('2026-02-30 00:00:00', 'yyyy-mm-dd hh24:mi:ss') from sys_dummy; --error

-- Valid month boundaries and leap day remain accepted.
select to_date('2024-02-29', 'yyyy-mm-dd') from sys_dummy;
select to_date('2026-04-30', 'yyyy-mm-dd') from sys_dummy;
select to_timestamp('2024-02-29 23:59:59', 'yyyy-mm-dd hh24:mi:ss') from sys_dummy;

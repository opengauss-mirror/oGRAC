select to_date('January 15, 1989, 11:00 PM', 'Month dd, YYYY, HH:MI AM') as afternoon from sys_dummy;
select to_timestamp('January 15, 1989, 11:00 PM', 'Month dd, YYYY, HH:MI AM') as ts_pm from sys_dummy;
select to_date('January 15, 1989, 11:00 AM', 'Month dd, YYYY, HH:MI PM') as morning from sys_dummy;
select to_date('January 15, 1989, 11:59 P.M.', 'Month dd, YYYY, HH:MI A.M.') as dotted from sys_dummy;
select to_date('February 20, 1990, 12:30 PM', 'Month dd, YYYY, HH:MI AM', 'NLS_DATE_LANGUAGE = English') as noon;
select to_date('January 15, 1989, 11:00 PM', 'Month dd, YYYY, HH:MI PM') as same_pm from sys_dummy;
select to_char(to_date('January 15, 1989, 11:00 PM', 'Month dd, YYYY, HH:MI PM'), 'HH:MI AM') as formatted;
select to_date('1989-01-15 12:30 AM','YYYY-MM-DD HH:MI PM') as midnight from sys_dummy;
select to_timestamp('1989-01-15 12:00 p.m.', 'YYYY-MM-DD HH12:MI A.M.') as ts_noon from sys_dummy;
select to_timestamp('1989-01-15 a.m. 12:05', 'YYYY-MM-DD P.M. HH:MI') as ts_first from sys_dummy;
select to_date('Mar 05 2024 07:15 pm', 'Mon DD YYYY HH:MI A.M.', 'NLS_DATE_LANGUAGE=English') as english_pm;
select to_date('Mar 05 2024 07:15 A.M.', 'Mon DD YYYY HH:MI P.M.', 'NLS_DATE_LANGUAGE=''American''') as american_am;
select to_timestamp('07:15 am 2024-03-05', 'HH:MI PM YYYY-MM-DD', 'NLS_DATE_LANGUAGE=English') as ts_english;
select to_timestamp('2024-03-05 11:23:45.123456 PM','YYYY-MM-DD HH:MI:SS.FF6 AM','NLS_DATE_LANGUAGE=American') as ts_pm;
select to_date('1989-01-15 12:00', 'YYYY-MM-DD HH:MI AM') as no_marker from sys_dummy;
select to_date('19890115 12 ' || v, 'YYYYMMDD HH AM') as mix from (select 'AM' v from sys_dummy union all select 'PM' from sys_dummy) t order by 1;
select to_date('1989-01-15 00:30 PM','YYYY-MM-DD HH:MI AM'); --error
select to_date('1989-01-15 11:00 PM','YYYY-MM-DD HH:MI'); --error
select to_date('1989-01-15 03:00 XM','YYYY-MM-DD HH:MI AM'); --error
select to_timestamp('1989-01-15 03:00 P.M','YYYY-MM-DD HH:MI A.M.'); --error
select to_date('1989-01-15 03:00 P.M.','YYYY-MM-DD HH:MI AM'); --error
select to_date('1989-01-15 03:00 P.M.','YYYY-MM-DD HH:MI A.M.','NLS_DATE_LANGUAGE=English'); --error
select to_date('1989-01-15 03:00 AM','YYYY-MM-DD HH:MI AM PM'); --error
select to_date('1989-01-15 03:00 PM','YYYY-MM-DD HH24:MI AM'); --error
select to_timestamp('1989-01-15 03:00','YYYY-MM-DD HH24:MI PM'); --error

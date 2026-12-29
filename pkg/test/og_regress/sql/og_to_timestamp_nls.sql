select to_timestamp('2024-03-05 23:01:02.123456') as ts_out;
select to_timestamp('05-Mar-2024 23:01', 'DD-Mon-YYYY HH24:MI') as ts_out;
select to_timestamp('January 15, 1989, 11:00 PM', 'Month dd, YYYY, HH:MI PM', 'NLS_DATE_LANGUAGE = American') as ts_out;
select to_timestamp('20-feb-1990 12:30:45.123456', 'dd-mon-yyyy hh24:mi:ss.ff6', 'nls_date_language=english') as ts_out;
select to_timestamp('March 05 2024', 'Month DD YYYY', 'NLS_DATE_LANGUAGE=''American''') as ts_out;
select to_timestamp(txt, upper(fmt), lower(lang)) as ts_out from (select '08-Jan-2024' txt, 'dd-mon-yyyy' fmt, 'NLS_DATE_LANGUAGE=English' lang from sys_dummy) t;
select to_timestamp('1989-01-15', 'YYYY-MM-DD', null) as ts_out;
select to_timestamp('2024-03-05 11:00 P.M.', 'YYYY-MM-DD HH:MI P.M.', 'NLS_DATE_LANGUAGE=American') as ts_out;
select to_timestamp('2024-03-05 11:00 PM', 'YYYY-MM-DD HH:MI P.M.', 'NLS_DATE_LANGUAGE=English') as ts_out;
select to_timestamp('2024-03-05 11:00 P.M.', 'YYYY-MM-DD HH:MI P.M.', 'NLS_DATE_LANGUAGE=English'); --error
select to_timestamp('1989-01-15', 'YYYY-MM-DD', 'NLS_DATE_LANGUAGE=Unknown'); --error
select to_timestamp('1989-01-15', 'YYYY-MM-DD', 'NLS_TERRITORY=America'); --error
select to_timestamp('1989-01-15', 'YYYY-MM-DD', 42); --error
select to_timestamp('1989-01-15', 'YYYY-MM-DD', 'NLS_DATE_LANGUAGE=American', 'extra'); --error

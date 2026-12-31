alter system set use_bison_parser = false scope = memory;
create tablespace df_base datafile 'df_base.dbf' size 8M;
create tablespace df_comp datafile 'df_comp.dbf' size 8M compress autoextend on next 4M;
alter tablespace df_base add datafile 'df_add.dbf' size 8M compress;

alter system set use_bison_parser = true scope = memory;
create tablespace df_comp datafile 'df_comp.dbf' size 8M compress autoextend on next 4M;
alter tablespace df_base add datafile 'df_add.dbf' size 8M compress;
create tablespace df_comp
datafile 'df_comp.dbf' size 8M reuse compress autoextend off;
alter tablespace df_base add datafile 'df_add.dbf' size 8M, 'df_second.dbf' size 8M compress;
select count(*) as files_after_reject from adm_data_files where tablespace_name in ('DF_BASE','DF_COMP');

create tablespace df_comp datafile 'df_comp.dbf' size 8M autoextend on next 4M maxsize 32M;
alter tablespace df_base add datafile 'df_add.dbf' size 8M autoextend off;
select count(*) as files_after_add from adm_data_files where tablespace_name in ('DF_BASE','DF_COMP');
select count(*) as extend_ok from adm_data_files where tablespace_name='DF_COMP' and increment_by=4194304 and maxbytes=33554432;
drop tablespace df_comp including contents and datafiles;
drop tablespace df_base including contents and datafiles;
alter system set use_bison_parser = false scope = memory;

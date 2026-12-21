alter system set use_bison_parser = true scope = memory;
create directory issue574_dir as './';

drop table if exists bison_ext_no_type;
create table bison_ext_no_type (
    id int, name varchar(50)
) organization external (
    directory issue574_dir
    location 'simple.csv'
);

drop table if exists bison_ext_with_type;
create table bison_ext_with_type (
    id int, name varchar(50)
) organization external (
    type loader directory issue574_dir
    location 'simple.csv'
);

drop table if exists bison_ext_params;
create table bison_ext_params (
    id int, name varchar(50)
) organization external (
    directory issue574_dir
    access parameters (records delimited by newline fields terminated by ',')
    location 'simple.csv'
);

alter system set use_bison_parser = false scope = memory;
drop table if exists native_ext_no_type;
create table native_ext_no_type (
    id int, name varchar(50)
) organization external (
    directory issue574_dir
    location 'simple.csv'
);

drop table if exists bison_ext_no_type;
drop table if exists bison_ext_with_type;
drop table if exists bison_ext_params;
drop table if exists native_ext_no_type;
drop directory issue574_dir;
alter system set use_bison_parser = false scope = memory;

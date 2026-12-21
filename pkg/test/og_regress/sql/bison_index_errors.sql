alter system set use_bison_parser = true scope = memory;

drop table if exists bison_idxerr_fk_dup;
drop table if exists bison_idxerr_fk_src;
drop table if exists bison_idxerr_fk_col;
drop table if exists bison_idxerr_fk_default;
drop table if exists bison_idxerr_child;
drop table if exists bison_idxerr_pair;
drop table if exists bison_idxerr_pk_dup;
drop table if exists bison_idxerr_uk_dup;
drop table if exists bison_idxerr_parent;
drop table if exists bison_idxerr_part;
drop table if exists bison_idxerr_tab;

create table bison_idxerr_tab (
    id int, c_blob blob, c_clob clob, c_char char(12), c_varchar varchar(12)
);
create table bison_idxerr_part (
    id int, c_blob blob, c_clob clob, c_char char(12), c_varchar varchar(12)
) partition by range(id) (
    partition doctor values less than (10),
    partition master values less than (20),
    partition undergraduate values less than (maxvalue)
);

-- All four expressions must reject the LOB argument even on an empty table.
create index bison_idxerr_upper_blob on bison_idxerr_tab(upper(c_blob));
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_UPPER_BLOB';
create index bison_idxerr_char_blob on bison_idxerr_tab(to_char(c_blob));
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_CHAR_BLOB';
create index bison_idxerr_upper_clob on bison_idxerr_tab(upper(c_clob));
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_UPPER_CLOB';
create index bison_idxerr_char_clob on bison_idxerr_tab(to_char(c_clob));
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_CHAR_CLOB';

-- FVT_RQG_CREATE_INDEX_001: DESC and LOCAL.
create index bison_idxerr_001 on bison_idxerr_part(upper(c_blob) desc) local;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_PART' and index_name = 'BISON_IDXERR_001';

-- FVT_RQG_CREATE_INDEX_002: UNIQUE and CRMODE ROW.
create unique index bison_idxerr_002 on bison_idxerr_tab(to_char(c_clob) desc) crmode row;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_002';

-- FVT_RQG_CREATE_INDEX_004: IF NOT EXISTS, ASC and TABLESPACE.
create unique index if not exists bison_idxerr_004
on bison_idxerr_tab(to_char(c_blob) asc) tablespace users crmode row;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_004';

-- FVT_RQG_CREATE_INDEX_010: minimum INITRANS.
create index bison_idxerr_010 on bison_idxerr_tab(upper(c_blob) asc) initrans 1;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_010';

-- FVT_RQG_CREATE_INDEX_012: CRMODE PAGE.
create index if not exists bison_idxerr_012 on bison_idxerr_tab(to_char(c_clob)) crmode page;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_012';

-- FVT_RQG_CREATE_INDEX_061: INITRANS 255 and PCTFREE 8.
-- The LOB error precedes kernel checks for the repeated partition name.
create unique index if not exists bison_idxerr_061
on bison_idxerr_part(to_char(c_blob) asc)
local (partition doctor initrans 255, partition master, partition master pctfree 8) crmode row;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_PART' and index_name = 'BISON_IDXERR_061';

-- FVT_RQG_CREATE_INDEX_115: partition TABLESPACE and PCTFREE 7.
create unique index bison_idxerr_115 on bison_idxerr_part(upper(c_blob))
local (partition master tablespace users, partition doctor pctfree 7, partition undergraduate initrans 255);
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_PART' and index_name = 'BISON_IDXERR_115';

-- FVT_RQG_CREATE_INDEX_138: maximum PCTFREE.
create index if not exists bison_idxerr_138 on bison_idxerr_part(to_char(c_clob) desc)
local (partition master, partition master pctfree 80, partition undergraduate) crmode page;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_PART' and index_name = 'BISON_IDXERR_138';

-- Supplementary UPPER(C_CLOB) variant.
create unique index bison_idxerr_extra on bison_idxerr_tab(upper(c_clob) desc)
tablespace users crmode row;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_EXTRA';

-- LOB validation must finish before dispatching ONLINE to the kernel.
create index bison_idxerr_online on bison_idxerr_tab(upper(c_clob)) online crmode row;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_ONLINE';

-- A later invalid column must not leave an index on an accepted prefix.
create index bison_idxerr_later_lob on bison_idxerr_tab(id, upper(c_clob));
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_LATER_LOB';
create index bison_idxerr_dup_col on bison_idxerr_tab(id, id);
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_DUP_COL';

-- Constraints share the column-list error propagation path.
create table bison_idxerr_pk_dup(id int, primary key(id, id));
select count(*) as table_count from my_tables where table_name = 'BISON_IDXERR_PK_DUP';
create table bison_idxerr_uk_dup(id int, unique(id, id));
select count(*) as table_count from my_tables where table_name = 'BISON_IDXERR_UK_DUP';
create table bison_idxerr_parent(id int primary key);
create table bison_idxerr_fk_dup(a int, b int,
    foreign key(a, b) references bison_idxerr_parent(id, id));
select count(*) as table_count from my_tables where table_name = 'BISON_IDXERR_FK_DUP';
create table bison_idxerr_fk_src(a int,
    foreign key(a, a) references bison_idxerr_parent(id, id));
select count(*) as table_count from my_tables where table_name = 'BISON_IDXERR_FK_SRC';
create table bison_idxerr_fk_col(a int references bison_idxerr_parent(id, id));
select count(*) as table_count from my_tables where table_name = 'BISON_IDXERR_FK_COL';

-- Valid composite constraints must keep all columns in both lists.
create table bison_idxerr_pair(a int, b int, primary key(a, b));
create table bison_idxerr_child(a int, b int,
    foreign key(a, b) references bison_idxerr_pair(a, b));
insert into bison_idxerr_pair values(1, 2);
insert into bison_idxerr_pair values(1, 3);
insert into bison_idxerr_child values(1, 2);
insert into bison_idxerr_child values(1, 3);
commit;
select count(*) as child_count from bison_idxerr_child;

-- Omitted reference columns require a primary key and follow its column order.
create table bison_idxerr_fk_default(pid int references bison_idxerr_tab);
create table bison_idxerr_fk_default(pid int references bison_idxerr_pair);
create table bison_idxerr_fk_default(pid int references bison_idxerr_parent on delete cascade, x int, y int,
    foreign key(x, y) references bison_idxerr_pair);
insert into bison_idxerr_parent values(1);
insert into bison_idxerr_fk_default values(1, 1, 2);
insert into bison_idxerr_fk_default values(2, 1, 2);
insert into bison_idxerr_fk_default values(1, 1, 4);
drop table bison_idxerr_fk_default purge;

-- Self-references can precede the primary key and must follow its declared order.
create table bison_idxerr_fk_default(pid int references bison_idxerr_fk_default);
create table bison_idxerr_fk_default(pid int references bison_idxerr_fk_default, id int primary key);
drop table bison_idxerr_fk_default purge;
create table bison_idxerr_fk_default(a int, b int, x int, y int,
    foreign key(x, y) references bison_idxerr_fk_default, primary key(b, a));
insert into bison_idxerr_fk_default values(1, 2, null, null);
insert into bison_idxerr_fk_default values(3, 4, 2, 1);
insert into bison_idxerr_fk_default values(5, 6, 1, 2);
drop table bison_idxerr_fk_default purge;

-- Valid scalar expressions still build an index, including on populated tables.
insert into bison_idxerr_tab(id, c_char, c_varchar) values(1, 'a', 'a');
commit;
create unique index bison_idxerr_ok_num on bison_idxerr_tab(to_char(id)) crmode row;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_OK_NUM';
drop index bison_idxerr_ok_num on bison_idxerr_tab;
create unique index bison_idxerr_ok_char on bison_idxerr_tab(to_char(c_char) desc);
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_OK_CHAR';
drop index bison_idxerr_ok_char on bison_idxerr_tab;
create index bison_idxerr_ok_upper on bison_idxerr_tab(upper(c_varchar) asc) initrans 1 pctfree 7;
select count(*) as index_count from my_indexes
where table_name = 'BISON_IDXERR_TAB' and index_name = 'BISON_IDXERR_OK_UPPER';
drop index bison_idxerr_ok_upper on bison_idxerr_tab;

select count(*) as remaining_indexes from my_indexes
where table_name in ('BISON_IDXERR_TAB', 'BISON_IDXERR_PART');

drop table if exists bison_idxerr_fk_dup;
drop table if exists bison_idxerr_fk_src;
drop table if exists bison_idxerr_fk_col;
drop table bison_idxerr_child;
drop table bison_idxerr_pair;
drop table if exists bison_idxerr_pk_dup;
drop table if exists bison_idxerr_uk_dup;
drop table bison_idxerr_parent;
drop table bison_idxerr_part;
drop table bison_idxerr_tab;

alter system set use_bison_parser = false scope = memory;

-- Equal stored NUMBER2 keys can have different declared scales.
drop table if exists fk_n2_child purge;
drop table if exists fk_n2_parent purge;
create table fk_n2_parent (k number2(10,-1) primary key);
create table fk_n2_child (k number2(10,-2) references fk_n2_parent(k));
insert into fk_n2_parent values (97.02);
insert into fk_n2_child values (100);
insert into fk_n2_child values (null);
commit;
select count(*) as matched from fk_n2_child where k=100;
-- A missing parent must still fail on both insert and update.
insert into fk_n2_child values (200);
update fk_n2_child set k=200 where k is null;
update fk_n2_child set k=100 where k is null;
select count(*) as matched from fk_n2_child where k=100;
-- Both parent operations must detect the child rows.
update fk_n2_parent set k=200 where k=100;
delete from fk_n2_parent where k=100;
select count(*) as orphan_rows from fk_n2_child c
where c.k is not null and not exists (select 1 from fk_n2_parent p where p.k=c.k);
rollback;
drop table fk_n2_child purge;
drop table fk_n2_parent purge;

-- Exercise indexed child lookups and cascading deletes for NUMBER.
drop table if exists fk_num_child purge;
drop table if exists fk_num_parent purge;
create table fk_num_parent (k number(8,2) primary key);
create table fk_num_child (k number(10,3) references fk_num_parent(k) on delete cascade);
create index fk_num_child_ix on fk_num_child(k);
insert into fk_num_parent values (12.34);
insert into fk_num_child values (12.340);
insert into fk_num_child values (12.341);
select count(*) as before_delete from fk_num_child;
delete from fk_num_parent where k=12.34;
select count(*) as after_delete from fk_num_child;
drop table fk_num_child purge;
drop table fk_num_parent purge;

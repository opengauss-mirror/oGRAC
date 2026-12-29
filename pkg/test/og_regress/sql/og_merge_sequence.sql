drop table if exists merge_seq_dst purge;
drop table if exists merge_seq_src purge;
drop sequence if exists merge_seq;
create sequence merge_seq start with 100;
create table merge_seq_dst (id int primary key, k int, n int, v int, m int);
create table merge_seq_src (k int);
insert into merge_seq_dst values (1, 1, 0, 0, 0);
insert into merge_seq_src values (1), (2), (3);
commit;

-- One update and two inserts advance the sequence three times.
merge into merge_seq_dst t using merge_seq_src s on (t.k = s.k)
when matched then update set t.n = s.k
when not matched then insert (id, k, n, m) values (merge_seq.nextval, s.k, merge_seq.nextval, merge_seq.currval);
select k, n from merge_seq_dst where k = 1;
select count(*) as inserted from merge_seq_dst where k > 1 and id = n and n = m;
select merge_seq.currval from sys_dummy;

-- A scalar subquery must not split one row into two sequence evaluations.
merge into merge_seq_dst t using merge_seq_src s on (t.k >= s.k and t.k <= s.k)
when matched then update set t.n = merge_seq.nextval, t.v = (select 9 from sys_dummy), t.m = merge_seq.nextval
where s.k > 1;
select count(distinct n) as updated from merge_seq_dst where v = 9 and n = m;
select merge_seq.currval from sys_dummy;
rollback;

-- Filtered rows consume nothing. CURRVAL alone must not advance the sequence.
merge into merge_seq_dst t using merge_seq_src s on (t.k = s.k)
when matched then update set t.n = merge_seq.currval
when not matched then insert (id, k) values (s.k, s.k) where s.k < 0;
select n from merge_seq_dst;
select merge_seq.currval from sys_dummy;
drop table merge_seq_dst purge;
drop table merge_seq_src purge;
drop sequence merge_seq;

alter system set use_bison_parser = true;
drop table if exists bison_idx_rebuild_t;
create table bison_idx_rebuild_t(id int);
create index bison_idx_rebuild_i on bison_idx_rebuild_t(id);
alter index bison_idx_rebuild_i rebuild parallel 4;
alter index bison_idx_rebuild_i rebuild pctfree 20;
alter index bison_idx_rebuild_i rebuild parallel 4 pctfree 20;
select pct_free from my_indexes where index_name = 'BISON_IDX_REBUILD_I';
drop table bison_idx_rebuild_t;

drop table if exists bison_idx_rebuild_part_t;
create table bison_idx_rebuild_part_t(id int, part_key int)
partition by range(part_key)(
    partition p1 values less than(10),
    partition p2 values less than(maxvalue)
);
create index bison_idx_rebuild_part_i on bison_idx_rebuild_part_t(part_key) local;
alter index bison_idx_rebuild_part_i rebuild partition p1 pctfree 20;
select pct_free from my_indexes where index_name = 'BISON_IDX_REBUILD_PART_I';
select partition_name, pct_free from my_ind_partitions
where index_name = 'BISON_IDX_REBUILD_PART_I' order by partition_position;
alter index bison_idx_rebuild_part_i rebuild partition p1 parallel 2 pctfree 30;
select pct_free from my_indexes where index_name = 'BISON_IDX_REBUILD_PART_I';
select partition_name, pct_free from my_ind_partitions
where index_name = 'BISON_IDX_REBUILD_PART_I' order by partition_position;
drop table bison_idx_rebuild_part_t;

drop table if exists bison_idx_rebuild_subpart_t;
create table bison_idx_rebuild_subpart_t(id int, part_key int, sub_key int)
partition by range(part_key) subpartition by range(sub_key)(
    partition p1 values less than(10)(
        subpartition sp1 values less than(10),
        subpartition sp2 values less than(maxvalue)),
    partition p2 values less than(maxvalue)(
        subpartition sp3 values less than(maxvalue))
);
create index bison_idx_rebuild_subpart_i on bison_idx_rebuild_subpart_t(part_key) local;
alter index bison_idx_rebuild_subpart_i rebuild subpartition sp1 pctfree 20;
select pct_free from my_indexes where index_name = 'BISON_IDX_REBUILD_SUBPART_I';
select parentpart_name, partition_name, pct_free from my_ind_subpartitions
where index_name = 'BISON_IDX_REBUILD_SUBPART_I' order by parentpart_name, partition_name;
alter index bison_idx_rebuild_subpart_i rebuild subpartition sp1 parallel 2 pctfree 30;
select pct_free from my_indexes where index_name = 'BISON_IDX_REBUILD_SUBPART_I';
select partition_name, pct_free from my_ind_partitions
where index_name = 'BISON_IDX_REBUILD_SUBPART_I' order by partition_position;
select parentpart_name, partition_name, pct_free from my_ind_subpartitions
where index_name = 'BISON_IDX_REBUILD_SUBPART_I' order by parentpart_name, partition_name;
drop table bison_idx_rebuild_subpart_t;
alter system set use_bison_parser = false;

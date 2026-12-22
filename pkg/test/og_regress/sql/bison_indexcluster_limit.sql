alter system set use_bison_parser = false scope = memory;
drop table if exists t_ic_native552 purge;
create table t_ic_native552(c1 int, c2 int, c3 int, c4 int, c5 int, c6 int, c7 int, c8 int, c9 int);
create indexcluster (
    index idx_n552_1 on t_ic_native552(c1), index idx_n552_2 on t_ic_native552(c2),
    index idx_n552_3 on t_ic_native552(c3), index idx_n552_4 on t_ic_native552(c4),
    index idx_n552_5 on t_ic_native552(c5), index idx_n552_6 on t_ic_native552(c6),
    index idx_n552_7 on t_ic_native552(c7), index idx_n552_8 on t_ic_native552(c8),
    index idx_n552_9 on t_ic_native552(c9)
);
drop table t_ic_native552 purge;
alter system set use_bison_parser = true scope = memory;
drop table if exists t_ic_bison552 purge;
create table t_ic_bison552(c1 int, c2 int, c3 int, c4 int, c5 int, c6 int, c7 int, c8 int, c9 int);
create indexcluster (
    index idx_b552_1 on t_ic_bison552(c1), index idx_b552_2 on t_ic_bison552(c2),
    index idx_b552_3 on t_ic_bison552(c3), index idx_b552_4 on t_ic_bison552(c4),
    index idx_b552_5 on t_ic_bison552(c5), index idx_b552_6 on t_ic_bison552(c6),
    index idx_b552_7 on t_ic_bison552(c7), index idx_b552_8 on t_ic_bison552(c8),
    index idx_b552_9 on t_ic_bison552(c9)
);
drop table t_ic_bison552 purge;
alter system set use_bison_parser = false scope = memory;

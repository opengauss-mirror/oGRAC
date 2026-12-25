alter system set use_bison_parser = false scope = memory;
purge partition 'nonexist_rb_sw';
alter system set use_bison_parser = true scope = memory;
purge partition 'nonexist_rb_sw';
alter system set use_bison_parser = false scope = memory;

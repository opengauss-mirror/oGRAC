alter system set use_bison_parser = true scope = memory;

drop table if exists bison_operator_sign_tab purge;
create table bison_operator_sign_tab (
    id int, a uint, b binary_uint32, c integer unsigned, d int, e int
);
insert into bison_operator_sign_tab values (1, 1, 2, 3, -2, -3);
insert into bison_operator_sign_tab values (2, null, null, null, null, null);
commit;

-- Unary signs on either side of each operator, including NULL operands.
select a%-b as rhs_minus, a%+b as rhs_plus, -a%b as lhs_minus, -a%-b as both_minus
from bison_operator_sign_tab order by id;
select a&-b as rhs_minus, a&+b as rhs_plus, -a&b as lhs_minus, -a&-b as both_minus
from bison_operator_sign_tab order by id;
select a^-b as rhs_minus, a^+b as rhs_plus, -a^b as lhs_minus, -a^-b as both_minus
from bison_operator_sign_tab order by id;
select a|-b as rhs_minus, a|+b as rhs_plus, -a|b as lhs_minus, -a|-b as both_minus
from bison_operator_sign_tab order by id;

-- Retain the complete operator chains and CASE expressions from the reproducer.
select -b%-a%-c%-d%-e as chain_mod, -b^-a^-c^-d^-e as chain_xor,
       -b|-a|-c|-d|-e as chain_or, -b>>-a>>-c>>-d>>-e as chain_shift
from bison_operator_sign_tab order by id;
select case when -a&-e=3 then a else -b end as case_and,
       case when (-a^e)=2 then 1 else b end as case_xor
from bison_operator_sign_tab order by id;
select 1%-2 as mod_literal, 1&-2 as and_literal, 1^-2 as xor_literal, 1|-2 as or_literal
from bison_operator_sign_tab where id = 1;

-- Multiple unary signs already parse when separated from the binary operator.
select a%+-b as mod_signs, a&++b as and_signs, a^+-b as xor_signs, a|++b as or_signs
from bison_operator_sign_tab order by id;

-- Preserve compound operators and their following signs.
select case when a!=-b then 1 else 0 end as ne_minus,
       case when a^=+b then 1 else 0 end as ne_plus,
       case when a<>-b then 1 else 0 end as ne_angle,
       case when a>=-b then 1 else 0 end as ge_minus,
       case when a<=+b then 1 else 0 end as le_plus
from bison_operator_sign_tab order by id;
select case when a!=+-b then 1 else 0 end as ne_signs,
       case when a^=+-b then 1 else 0 end as ne_caret_signs,
       a||-b as concat_minus, a||+-b as concat_signs,
       a<<+b as shift_left, a>>-b as shift_right
from bison_operator_sign_tab order by id;

-- Comments terminate the operator token before unary signs are processed.
select a%/* rhs sign */-b as block_comment from bison_operator_sign_tab order by id;
select a%-/* rhs value */b as after_sign from bison_operator_sign_tab order by id;
select a%-- the second minus starts a comment
-b as line_comment from bison_operator_sign_tab order by id;
select a%-- comment consumes both minus signs
b as comment_minus from bison_operator_sign_tab order by id;

select abs(arg=>/* signed value */-13) as named_abs, abs(arg=>/**/+7) as empty_comment from sys_dummy;

-- PL expressions also use the common scanner rules.
set serveroutput on;
call dbe_output.print_line(message=>-2+3*4);
call dbe_output.print_line(message=>+7);
call dbe_output.print_line(message=>/* argument */-9);
set serveroutput off;

declare
    result_value integer;
    and_value integer;
begin
    result_value := 1%-2;
    select a&-b into and_value from bison_operator_sign_tab where id = 1;
    insert into bison_operator_sign_tab(id, a, b) values (3, result_value, and_value);
end;
/
select a as pl_mod, b as pl_and from bison_operator_sign_tab where id = 3;
delete from bison_operator_sign_tab where id = 3;
commit;

select 2 * 9223372036854775807 from sys_dummy;
select 'xx' % 1 from sys_dummy;

-- Unsupported operators and unsigned assignment still fail.
select a%%-b from bison_operator_sign_tab;
select a&&-b from bison_operator_sign_tab;
select a|||-b from bison_operator_sign_tab;
select a~-b from bison_operator_sign_tab;
insert into bison_operator_sign_tab(a, b, c) values (-1, -2, -3);
select count(*) as row_count from bison_operator_sign_tab;

drop table bison_operator_sign_tab purge;
alter system set use_bison_parser = false scope = memory;

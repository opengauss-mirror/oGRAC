ALTER SYSTEM SET use_bison_parser = TRUE SCOPE = MEMORY;

CREATE TABLE bison_pivot_ssa_test (emp_id INT, emp_name VARCHAR2(8));
INSERT INTO bison_pivot_ssa_test VALUES (1, 'ALICE');
INSERT INTO bison_pivot_ssa_test VALUES (2, 'ALICE');
INSERT INTO bison_pivot_ssa_test VALUES (2, 'BOB');
COMMIT;

-- A hierarchical scalar subquery belongs to the query that evaluates MAX.
-- CHR(47) keeps SQL echo consistent between Debug and Release clients.
SELECT * FROM bison_pivot_ssa_test t1
PIVOT (MAX((SELECT SYS_CONNECT_BY_PATH(emp_name, CHR(47)) c FROM SYS_DUMMY CONNECT BY 1 != 1))
       FOR emp_id IN ('1' c1, '2' c2))
ORDER BY 1, 2, 3;

-- The outer SELECT and table-level PIVOT can each have scalar subqueries.
SELECT emp_name, (SELECT 99 FROM SYS_DUMMY) AS outer_val, c1, c2
FROM bison_pivot_ssa_test
PIVOT (MAX((SELECT LENGTH(emp_name) FROM SYS_DUMMY) + (SELECT 10 FROM SYS_DUMMY))
       FOR emp_id IN (1 c1, 2 c2))
ORDER BY emp_name;

SELECT * FROM (SELECT emp_id, emp_name, 1 AS tag FROM bison_pivot_ssa_test)
PIVOT (MAX((SELECT LENGTH(emp_name) FROM SYS_DUMMY))
       FOR (emp_id, tag) IN ((1, 1) AS c1, (2, 1) AS c2))
ORDER BY emp_name;

DROP TABLE bison_pivot_ssa_test PURGE;
ALTER SYSTEM SET use_bison_parser = FALSE SCOPE = MEMORY;

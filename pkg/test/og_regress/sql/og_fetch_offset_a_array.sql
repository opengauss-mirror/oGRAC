set echo off;
set heading off;
set feedback off;
CREATE TABLE og_fetch_offset_a_array_t (id INT, a INT[]);
INSERT INTO og_fetch_offset_a_array_t VALUES (1, ARRAY[7,8]);
INSERT INTO og_fetch_offset_a_array_t VALUES (2, ARRAY[7,8]);
COMMIT;
SELECT 'ARRAY_FULL=' || CASE WHEN COUNT(*)=2 AND SUM(v)=14 AND MIN(v)=7 AND MAX(v)=7 THEN 'PASS' ELSE 'FAIL' END AS verdict FROM (SELECT d.a[1] v FROM (SELECT a FROM og_fetch_offset_a_array_t) d) r;
SELECT 'ARRAY_LEGACY=' || CASE WHEN COUNT(*)=1 AND SUM(v)=7 AND MIN(v)=7 AND MAX(v)=7 THEN 'PASS' ELSE 'FAIL' END AS verdict FROM (SELECT d.a[1] v FROM (SELECT a FROM og_fetch_offset_a_array_t LIMIT 1) d) r;
SELECT 'ARRAY_ROWS=' || CASE WHEN COUNT(*)=1 AND SUM(v)=7 AND MIN(v)=7 AND MAX(v)=7 THEN 'PASS' ELSE 'FAIL' END AS verdict FROM (SELECT d.a[1] v FROM (SELECT a FROM og_fetch_offset_a_array_t FETCH FIRST 1 ROW ONLY) d) r;
SELECT 'ARRAY_PERCENT_SPOOL=' || CASE WHEN COUNT(*)=1 AND SUM(v)=7 AND MIN(v)=7 AND MAX(v)=7 THEN 'PASS' ELSE 'FAIL' END AS verdict FROM (SELECT d.a[1] v FROM (SELECT a FROM og_fetch_offset_a_array_t FETCH FIRST 50 PERCENT ROWS ONLY) d) r;
SELECT 'ARRAY_PERCENT_SORT=' || CASE WHEN COUNT(*)=1 AND SUM(v)=7 AND MIN(v)=7 AND MAX(v)=7 THEN 'PASS' ELSE 'FAIL' END AS verdict FROM (SELECT d.a[1] v FROM (SELECT a FROM og_fetch_offset_a_array_t ORDER BY id FETCH FIRST 50 PERCENT ROWS ONLY) d) r;
SELECT 'ARRAY_PERCENT_OFFSET=' || CASE WHEN COUNT(*)=1 AND SUM(v)=7 AND MIN(v)=7 AND MAX(v)=7 THEN 'PASS' ELSE 'FAIL' END AS verdict FROM (SELECT d.a[1] v FROM (SELECT a FROM og_fetch_offset_a_array_t OFFSET 1 ROW FETCH FIRST 50 PERCENT ROWS ONLY) d) r;
SELECT 'ARRAY_GROUP_PERCENT_SPOOL=' || CASE WHEN COUNT(*)=1 AND SUM(v)=7 AND SUM(n)=1 THEN 'PASS' ELSE 'FAIL' END AS verdict FROM (SELECT d.a[1] v, COUNT(*) n FROM (SELECT a FROM og_fetch_offset_a_array_t FETCH FIRST 50 PERCENT ROWS ONLY) d GROUP BY d.a[1]) r;
DROP TABLE og_fetch_offset_a_array_t PURGE;

CREATE TABLE og_fetch_offset_a_null_array_t (id INT, a INT[]);
INSERT INTO og_fetch_offset_a_null_array_t VALUES (1, NULL);
INSERT INTO og_fetch_offset_a_null_array_t VALUES (2, ARRAY[7,8]);
COMMIT;

SELECT 'ARRAY_NULL_FIRST_PERCENT_SPOOL=' ||
    CASE WHEN COUNT(*)=2 AND SUM(id)=3 AND COUNT(v)=1 AND SUM(v)=7 THEN 'PASS' ELSE 'FAIL' END AS verdict
FROM (SELECT d.id, d.a[1] v FROM (
    SELECT id, a FROM og_fetch_offset_a_null_array_t FETCH FIRST 100 PERCENT ROWS ONLY
) d) r;

SELECT 'ARRAY_NULL_DEP_PERCENT_SPOOL=' ||
    CASE WHEN COUNT(*)=2 AND COUNT(v)=1 AND SUM(v)=7 THEN 'PASS' ELSE 'FAIL' END AS verdict
FROM (SELECT CASE WHEN id>0 AND a IS NOT NULL THEN a[1] ELSE NULL END v
    FROM og_fetch_offset_a_null_array_t FETCH FIRST 100 PERCENT ROWS ONLY) r;

SELECT 'ARRAY_ALL_NULL_PERCENT_SPOOL=' ||
    CASE WHEN COUNT(*)=1 AND COUNT(v)=0 THEN 'PASS' ELSE 'FAIL' END AS verdict
FROM (SELECT d.a[1] v FROM (
    SELECT a FROM og_fetch_offset_a_null_array_t WHERE id=1 FETCH FIRST 100 PERCENT ROWS ONLY
) d) r;

DROP TABLE og_fetch_offset_a_null_array_t PURGE;

-- Merge join sort keys must use LOB contents, including nullable inputs.
CREATE TABLE mj_lob_a (id INT, text_lob CLOB, binary_lob BLOB);
CREATE TABLE mj_lob_b (id INT, text_lob CLOB, binary_lob BLOB);
INSERT INTO mj_lob_a VALUES (1,'a','0101'), (2,'b','0202'), (3,NULL,NULL), (4,'c','0101');
INSERT INTO mj_lob_b VALUES (10,'a','0101'), (20,'b','0202'), (30,NULL,NULL), (40,'d','0404');
COMMIT;

SELECT /*+ ORDERED USE_MERGE(a,b) */ a.id AS left_id, b.id AS right_id
FROM mj_lob_a a JOIN mj_lob_b b ON a.text_lob > b.text_lob
ORDER BY a.id, b.id;

-- Disable hash join so the BLOB equality exercises merge join.
ALTER SYSTEM SET ENABLE_HASH_JOIN = FALSE SCOPE = MEMORY;
SELECT /*+ ORDERED USE_MERGE(a,b) */ a.id AS left_id, b.id AS right_id
FROM mj_lob_a a JOIN mj_lob_b b ON a.binary_lob = b.binary_lob
ORDER BY a.id, b.id;
ALTER SYSTEM SET ENABLE_HASH_JOIN = TRUE SCOPE = MEMORY;
DROP TABLE mj_lob_b PURGE;
DROP TABLE mj_lob_a PURGE;

DROP TABLE IF EXISTS t_add_ck PURGE;
CREATE TABLE t_add_ck (id INT, n INT);
INSERT INTO t_add_ck VALUES (1, 10);
COMMIT;
-- A failed backfill must leave the original row and its columns intact.
ALTER TABLE t_add_ck ADD COLUMN v INT DEFAULT -1 CHECK (v > 0);
SELECT * FROM t_add_ck;
UPDATE t_add_ck SET n = 20 WHERE id = 1;
ALTER TABLE t_add_ck ADD (v INT DEFAULT 1 CHECK (v > 0));
SELECT * FROM t_add_ck;
UPDATE t_add_ck SET v = -1 WHERE id = 1;
DROP TABLE t_add_ck PURGE;

CREATE TABLE t_add_ck (id INT);
INSERT INTO t_add_ck VALUES (1);
COMMIT;
-- The second new column has an update slot beyond the old row's column count.
ALTER TABLE t_add_ck ADD (a INT DEFAULT 1 CHECK (a > 0), b INT DEFAULT -1 CHECK (b > 0));
SELECT * FROM t_add_ck;
-- An implicit NULL fails IS NOT NULL but satisfies a CHECK that evaluates to UNKNOWN.
ALTER TABLE t_add_ck ADD v INT CHECK (v IS NOT NULL);
ALTER TABLE t_add_ck ADD v INT CHECK (v > 0);
SELECT id, v FROM t_add_ck;
UPDATE t_add_ck SET v = -1;
DROP TABLE t_add_ck PURGE;

-- No existing row to validate. The default is checked on subsequent inserts.
CREATE TABLE t_add_ck (id INT);
ALTER TABLE t_add_ck ADD v INT DEFAULT -1 CHECK (v > 0);
INSERT INTO t_add_ck (id) VALUES (1);
INSERT INTO t_add_ck VALUES (1, 2);
SELECT * FROM t_add_ck;
DROP TABLE t_add_ck PURGE;

-- Only the third generated value fails. Earlier rows must roll back as well.
CREATE TABLE t_add_ck (id INT);
INSERT INTO t_add_ck VALUES (1), (2), (3);
COMMIT;
ALTER TABLE t_add_ck ADD (v INT UNIQUE AUTO_INCREMENT CHECK (v < 3));
SELECT * FROM t_add_ck ORDER BY id;
SELECT COUNT(*) AS cnt FROM MY_CONSTRAINTS WHERE TABLE_NAME = 'T_ADD_CK';
DROP TABLE t_add_ck PURGE;

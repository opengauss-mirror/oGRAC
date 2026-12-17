-- A cached witness must not hide a later decisive value or an unknown result.
CREATE TABLE qsc_l (id INT, n NUMBER);
CREATE TABLE qsc_r (id INT, n NUMBER);
INSERT INTO qsc_l VALUES (1, 4), (2, 0), (3, 3), (4, 1), (5, NULL), (6, 4);
INSERT INTO qsc_r VALUES (1, 1), (2, 3), (3, NULL);
COMMIT;

SELECT id FROM qsc_l WHERE n > ALL (SELECT n FROM qsc_r) ORDER BY id;
SELECT id FROM qsc_l WHERE n > ALL (SELECT n FROM qsc_r WHERE id < 3) ORDER BY id;
SELECT id FROM qsc_l WHERE n >= ALL (SELECT n FROM qsc_r WHERE id < 3) ORDER BY id;
SELECT id FROM qsc_l WHERE n < ALL (SELECT n FROM qsc_r WHERE id < 3) ORDER BY id;
SELECT id FROM qsc_l WHERE n <= ALL (SELECT n FROM qsc_r WHERE id < 3) ORDER BY id;
SELECT id FROM qsc_l WHERE n > ALL (SELECT n FROM qsc_r WHERE id < 0) ORDER BY id;
SELECT id FROM qsc_l WHERE n != ANY (SELECT n FROM qsc_r WHERE id >= 2) ORDER BY id;
SELECT id FROM qsc_l WHERE n != ANY (SELECT n FROM qsc_r WHERE id = 3) ORDER BY id;
SELECT id FROM qsc_l WHERE n != ANY (SELECT n FROM qsc_r WHERE id < 0) ORDER BY id;
SELECT id FROM qsc_l WHERE n != ANY (SELECT n FROM qsc_r) ORDER BY id;

-- Evaluate FALSE and UNKNOWN separately under negation.
SELECT id FROM qsc_l WHERE NOT (n > ALL (SELECT n FROM qsc_r)) ORDER BY id;
SELECT id FROM qsc_l WHERE NOT (n != ANY (SELECT n FROM qsc_r WHERE id >= 2)) ORDER BY id;

-- A correlated input cannot share results across the outer rows.
SELECT l.id FROM qsc_l l WHERE l.n > ALL (SELECT r.n FROM qsc_r r WHERE r.id = l.id) ORDER BY l.id;

-- Keep the range predicates inside CASE so the WHERE-only MIN/MAX rewrite cannot replace them.
SELECT id,
    CASE WHEN n < ANY (SELECT n FROM qsc_r) THEN 1 WHEN n >= ALL (SELECT n FROM qsc_r) THEN 0 END AS lt,
    CASE WHEN n <= ANY (SELECT n FROM qsc_r) THEN 1 ELSE 0 END AS le,
    CASE WHEN n > ANY (SELECT n FROM qsc_r) THEN 1 ELSE 0 END AS gt,
    CASE WHEN n >= ANY (SELECT n FROM qsc_r) THEN 1 ELSE 0 END AS ge
FROM qsc_l ORDER BY id;
SELECT id, CASE WHEN n < ANY (SELECT n FROM qsc_r WHERE id < 0) THEN 1 ELSE 0 END AS empty_rhs
FROM qsc_l ORDER BY id;
SELECT l.id, CASE WHEN l.n < ANY (SELECT r.n FROM qsc_r r WHERE r.id = l.id) THEN 1 ELSE 0 END AS correlated_rhs
FROM qsc_l l ORDER BY l.id;

-- Re-executing the same SQL after changing its data must start a fresh cache.
SELECT id FROM qsc_l WHERE n >= ALL (SELECT n FROM qsc_r WHERE id < 3) ORDER BY id;
UPDATE qsc_r SET n = 4 WHERE id = 1;
COMMIT;
SELECT id FROM qsc_l WHERE n >= ALL (SELECT n FROM qsc_r WHERE id < 3) ORDER BY id;

-- Short-circuit before the row whose expression would fail.
DELETE FROM qsc_r;
INSERT INTO qsc_r VALUES (1, 1), (2, 0);
COMMIT;
SELECT id FROM qsc_l WHERE n > ALL (SELECT 10/n FROM qsc_r) ORDER BY id;
SELECT id FROM qsc_l WHERE n != ANY (SELECT 10/n FROM qsc_r) ORDER BY id;
SELECT id, CASE WHEN n < ANY (SELECT 10/n FROM qsc_r) THEN 1 ELSE 0 END AS short_circuit FROM qsc_l ORDER BY id;
DROP TABLE qsc_l PURGE;
DROP TABLE qsc_r PURGE;

-- The inner ALL fails for every row, leaving the RHS of ANY empty.
CREATE TABLE qsc_nested (n NUMBER);
INSERT INTO qsc_nested
SELECT (a.n - 1) * 100 + b.n
FROM (SELECT LEVEL AS n FROM sys_dummy CONNECT BY LEVEL <= 10) a
CROSS JOIN (SELECT LEVEL AS n FROM sys_dummy CONNECT BY LEVEL <= 100) b;
COMMIT;
SELECT COUNT(*) FROM qsc_nested
WHERE n != ANY (
    SELECT n FROM qsc_nested WHERE n < ALL (SELECT n - 1000 FROM qsc_nested)
);
DROP TABLE qsc_nested PURGE;

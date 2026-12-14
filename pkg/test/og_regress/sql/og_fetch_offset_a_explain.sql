CREATE TABLE og_fetch_offset_nulls_t (n INT);
INSERT INTO og_fetch_offset_nulls_t VALUES (1), (2), (NULL);
COMMIT;
ANALYZE TABLE og_fetch_offset_nulls_t COMPUTE STATISTICS;

-- Legacy LIMIT retains its original predicate text.
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n DESC LIMIT 1);

-- Query-level FETCH preserves default and explicit NULL ordering.
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n DESC FETCH FIRST 1 ROW ONLY);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n DESC NULLS LAST FETCH FIRST 1 ROW ONLY);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n NULLS FIRST FETCH FIRST 1 ROW ONLY);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n NULLS FIRST FETCH FIRST 1 ROW WITH TIES);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n DESC NULLS LAST FETCH FIRST 50 PERCENT ROWS ONLY);

-- Set-level ordering uses the SELECT context, not its first query's LIMIT.
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t UNION ALL SELECT n FROM og_fetch_offset_nulls_t ORDER BY 1 DESC LIMIT 1);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t UNION ALL SELECT n FROM og_fetch_offset_nulls_t ORDER BY 1 DESC NULLS LAST FETCH FIRST 1 ROW ONLY);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t UNION ALL SELECT n FROM og_fetch_offset_nulls_t ORDER BY 1 NULLS FIRST OFFSET 0 ROWS FETCH FIRST 1 ROW ONLY);

-- OFFSET without FETCH is also the new row-limiting syntax.
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n NULLS FIRST OFFSET 0 ROWS);

-- ONLY may push its ordering below the query holding FETCH.
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM (SELECT n FROM og_fetch_offset_nulls_t CONNECT BY LEVEL <= 2) t ORDER BY n NULLS FIRST FETCH FIRST 1 ROW ONLY);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM (SELECT n FROM og_fetch_offset_nulls_t CONNECT BY LEVEL <= 2) t ORDER BY n DESC LIMIT 1);

-- An outer FETCH must not change an inner legacy LIMIT's display.
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT n FROM (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n DESC LIMIT 2) t FETCH FIRST 1 ROW ONLY);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n DESC LIMIT 1) AS n FROM og_fetch_offset_nulls_t ORDER BY n NULLS FIRST FETCH FIRST 1 ROW ONLY);

-- Do not propagate FETCH display rules into independent scalar or set branches.
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = (SELECT (SELECT n FROM og_fetch_offset_nulls_t ORDER BY n DESC) AS n FROM og_fetch_offset_nulls_t FETCH FIRST 1 ROW ONLY);
EXPLAIN SELECT n FROM og_fetch_offset_nulls_t WHERE n = ((SELECT n FROM og_fetch_offset_nulls_t ORDER BY n DESC) UNION ALL SELECT n FROM og_fetch_offset_nulls_t FETCH FIRST 1 ROW ONLY);

DROP TABLE og_fetch_offset_nulls_t PURGE;

CREATE TABLE og_fetch_offset_cost_t (n INT, k INT);
INSERT INTO og_fetch_offset_cost_t SELECT LEVEL, CEIL(LEVEL/3) FROM SYS.SYS_DUMMY CONNECT BY LEVEL <= 100;
COMMIT;
ANALYZE TABLE og_fetch_offset_cost_t COMPUTE STATISTICS;

-- PERCENT estimates the output, but must consume all input before returning rows.
EXPLAIN SELECT n FROM og_fetch_offset_cost_t FETCH FIRST 10 PERCENT ROWS ONLY;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t ORDER BY n FETCH FIRST 10 PERCENT ROWS ONLY;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t OFFSET 90 ROWS FETCH FIRST 20 PERCENT ROWS ONLY;

-- Literal NULL/zero are empty; FOUND_ROWS still consumes the input for counting.
EXPLAIN SELECT n FROM og_fetch_offset_cost_t FETCH FIRST NULL PERCENT ROWS ONLY;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t OFFSET NULL ROWS FETCH FIRST 10 PERCENT ROWS ONLY;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t FETCH FIRST 0 PERCENT ROWS ONLY;
EXPLAIN SELECT SQL_CALC_FOUND_ROWS n FROM og_fetch_offset_cost_t FETCH FIRST 0 PERCENT ROWS ONLY;

-- Peer cardinality is conservatively estimated; set-level limits use the same costing.
EXPLAIN SELECT n FROM og_fetch_offset_cost_t ORDER BY k FETCH FIRST 10 PERCENT ROWS WITH TIES;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t UNION ALL SELECT n FROM og_fetch_offset_cost_t FETCH FIRST 10 PERCENT ROWS ONLY;

-- Runtime quantities do not use the cost estimate.
SELECT COUNT(*) FROM (SELECT n FROM og_fetch_offset_cost_t FETCH FIRST 10 PERCENT ROWS ONLY) t;
SELECT COUNT(*) FROM (SELECT n FROM og_fetch_offset_cost_t OFFSET 90 ROWS FETCH FIRST 20 PERCENT ROWS ONLY) t;
SELECT COUNT(*) FROM (SELECT n FROM og_fetch_offset_cost_t ORDER BY k FETCH FIRST 10 PERCENT ROWS WITH TIES) t;

-- ROWS ONLY estimates the bounded output and early-stoppable scan cost.
EXPLAIN SELECT n FROM og_fetch_offset_cost_t OFFSET 1 ROW FETCH NEXT 2 ROWS ONLY;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t OFFSET 98 ROWS;

-- Top-N still prepares all input; its preparation cost is not scaled by FETCH rows.
EXPLAIN SELECT n FROM og_fetch_offset_cost_t ORDER BY n OFFSET 1 ROW FETCH NEXT 2 ROWS ONLY;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t ORDER BY n FETCH FIRST 0 ROWS ONLY;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t FETCH FIRST NULL ROWS ONLY;

-- TIES retains the remaining-input estimate, even for signed zero/negative counts.
EXPLAIN SELECT n FROM og_fetch_offset_cost_t ORDER BY k OFFSET 1 ROW FETCH NEXT 2 ROWS WITH TIES;
EXPLAIN SELECT n FROM og_fetch_offset_cost_t ORDER BY k OFFSET 2 ROWS FETCH NEXT -1 ROWS WITH TIES;
SELECT COUNT(*) FROM (SELECT n FROM og_fetch_offset_cost_t ORDER BY k OFFSET 2 ROWS FETCH NEXT -1 ROWS WITH TIES) t;

-- SELECT-level estimates and FOUND_ROWS must account for input still consumed.
EXPLAIN SELECT n FROM og_fetch_offset_cost_t UNION ALL SELECT n FROM og_fetch_offset_cost_t OFFSET 1 ROW FETCH NEXT 2 ROWS ONLY;
EXPLAIN SELECT SQL_CALC_FOUND_ROWS n FROM og_fetch_offset_cost_t OFFSET 1 ROW FETCH NEXT 2 ROWS ONLY;
EXPLAIN SELECT SQL_CALC_FOUND_ROWS n FROM og_fetch_offset_cost_t FETCH FIRST 0 ROWS ONLY;

-- The legacy LIMIT formula is not changed by the new ROWS estimator.
EXPLAIN SELECT n FROM og_fetch_offset_cost_t ORDER BY n OFFSET 1 LIMIT 2;
DROP TABLE og_fetch_offset_cost_t PURGE;

-- Restore the default parser after the OFFSET/FETCH cases.
alter system set use_bison_parser = false scope = memory;

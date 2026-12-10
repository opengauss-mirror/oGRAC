ALTER SYSTEM SET USE_BISON_PARSER = TRUE SCOPE = MEMORY;

-- 395 parentheses and 200 ABS calls used to fail while growing the parser stack.
SELECT
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    (((((
    1
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    )))))
FROM SYS_DUMMY;

SELECT
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(ABS(
    1
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))
FROM SYS_DUMMY;

-- 128 SELECTs: a scalar subquery with 126 nested derived tables.
SELECT 1 FROM SYS_DUMMY WHERE 1 = (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (SELECT N FROM (SELECT N FROM (
    SELECT N FROM (SELECT N FROM (
    SELECT 1 AS N FROM SYS_DUMMY
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    )))))))))))))))))))))))))))))))))))))))))))))))));

-- The parser must also clean up if a syntax error occurs after stack growth.
SELECT
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    ((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((
    (((((
    1
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))
    ))))) +
FROM SYS_DUMMY;

SELECT 1 FROM SYS_DUMMY;

ALTER SYSTEM SET USE_BISON_PARSER = FALSE SCOPE = MEMORY;

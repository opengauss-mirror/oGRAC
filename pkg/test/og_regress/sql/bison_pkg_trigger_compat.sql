-- A two-part name resolves to a package function when no local column matches.
ALTER SYSTEM SET USE_BISON_PARSER = TRUE SCOPE = MEMORY;
SET SERVEROUTPUT ON;

CREATE PUBLIC SYNONYM bpt_out FOR DBE_OUTPUT;

CREATE OR REPLACE PACKAGE bpt_pkg IS
    FUNCTION f() RETURN NUMBER;
END;
/
CREATE OR REPLACE PACKAGE BODY bpt_pkg IS
    FUNCTION f() RETURN NUMBER AS
    BEGIN
        bpt_out.PRINT_LINE('jsadfjadfj');
        RETURN 1;
    END f;
END bpt_pkg;
/

CREATE TABLE bpt_as_tab (a NUMBER);
CREATE TABLE bpt_is_tab (a NUMBER);

SELECT bpt_pkg.f AS pkg_result FROM SYS_DUMMY;
SELECT bpt_pkg.f() AS explicit_result FROM SYS_DUMMY;
SELECT SYS.bpt_pkg.f AS qualified_result FROM SYS_DUMMY;
SELECT bpt_pkg.f AS column_result FROM (SELECT 9 AS f FROM SYS_DUMMY) bpt_pkg;

CREATE OR REPLACE TRIGGER bpt_tr_as AFTER INSERT ON bpt_as_tab AS
    job_no NUMBER;
BEGIN
    job_no := 7;
    bpt_out.PRINT_LINE('AS trigger ' || job_no);
END;
/

CREATE OR REPLACE TRIGGER bpt_tr_is AFTER INSERT ON bpt_is_tab FOR EACH ROW IS
    job_no NUMBER;
BEGIN
    job_no := :NEW.a;
    bpt_out.PRINT_LINE('IS trigger ' || job_no);
END;
/

INSERT INTO bpt_as_tab VALUES (1);
INSERT INTO bpt_is_tab VALUES (1);
COMMIT;
SELECT COUNT(*) AS AS_COUNT FROM bpt_as_tab;
SELECT COUNT(*) AS IS_COUNT FROM bpt_is_tab;

DROP TABLE IF EXISTS bpt_as_tab PURGE;
DROP TABLE IF EXISTS bpt_is_tab PURGE;
DROP PACKAGE IF EXISTS bpt_pkg;
DROP PUBLIC SYNONYM IF EXISTS bpt_out;

ALTER SYSTEM SET USE_BISON_PARSER = FALSE SCOPE = MEMORY;

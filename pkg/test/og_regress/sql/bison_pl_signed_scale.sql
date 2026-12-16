ALTER SYSTEM SET USE_BISON_PARSER = TRUE SCOPE = MEMORY;
SET SERVEROUTPUT ON;

DECLARE
    a NUMBER2(10,-1);
    b NUMBER2(10,-2);
    c NUMBER(10,+1);
    d DECIMAL(10,0);
BEGIN
    a := 126.78;
    b := 126.78;
    c := 126.78;
    d := 126.78;
    DBE_OUTPUT.PRINT_LINE('rounded: ' || a || ', ' || b || ', ' || c || ', ' || d);
END;
/

CREATE OR REPLACE PROCEDURE bison_pl_scale_proc AS
    n NUMBER2(10,-1);
BEGIN
    SELECT 1 INTO n FROM sys_dummy;
    DBE_OUTPUT.PRINT_LINE('rowcount: ' || SQL%ROWCOUNT || ', rounded: ' || n);
END;
/
CALL bison_pl_scale_proc();
DROP PROCEDURE bison_pl_scale_proc;

DECLARE
    n NUMBER2(10,-85);
BEGIN
    NULL;
END;
/

DECLARE
    n NUMBER2(10,-);
BEGIN
    NULL;
END;
/

DECLARE
    s VARCHAR2(-1);
BEGIN
    NULL;
END;
/

SET SERVEROUTPUT OFF;
ALTER SYSTEM SET USE_BISON_PARSER = FALSE SCOPE = MEMORY;

ALTER SYSTEM SET USE_BISON_PARSER = TRUE SCOPE = MEMORY;
SET SERVEROUTPUT ON;

DECLARE
    TYPE rec_t IS RECORD (id NUMBER, "itemLabel" VARCHAR2(10));
    TYPE tab_t IS TABLE OF rec_t;
    items tab_t;
    k INT := 1;
    v NUMBER;
BEGIN
    SELECT n, txt BULK COLLECT INTO items
    FROM (SELECT 2 n, 'two' txt FROM sys_dummy UNION ALL SELECT 1 n, 'one' txt FROM sys_dummy)
    ORDER BY n;
    FOR i IN items.FIRST .. items.LAST LOOP
        DBE_OUTPUT.PRINT_LINE(items(i).id || '=' || items(i)."itemLabel");
    END LOOP;
    SELECT items(k + 1).id INTO v FROM sys_dummy;
    DBE_OUTPUT.PRINT_LINE('second=' || v);
END;
/

DECLARE
    TYPE rec_t IS RECORD (id NUMBER);
    TYPE tab_t IS TABLE OF rec_t;
    items tab_t;
BEGIN
    DBE_OUTPUT.PRINT_LINE(items(1).missing);
END;
/

DECLARE
    TYPE tab_t IS TABLE OF NUMBER;
    items tab_t := tab_t(10);
BEGIN
    DBE_OUTPUT.PRINT_LINE(items(1).id);
END;
/

DECLARE
    TYPE tab_t IS TABLE OF NUMBER;
    items tab_t := tab_t(10);
BEGIN
    DBE_OUTPUT.PRINT_LINE('scalar=' || items(1));
END;
/

SET SERVEROUTPUT OFF;
ALTER SYSTEM SET USE_BISON_PARSER = FALSE SCOPE = MEMORY;

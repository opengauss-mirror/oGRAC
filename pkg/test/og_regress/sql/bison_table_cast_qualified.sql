-- Stored views may contain a schema-qualified collection type in TABLE(CAST(...)).
ALTER SYSTEM SET USE_BISON_PARSER = FALSE SCOPE = MEMORY;

CREATE TYPE bison_cast_int_list AS TABLE OF INT;
/
CREATE FUNCTION bison_cast_values RETURN bison_cast_int_list AS
BEGIN
    RETURN bison_cast_int_list(7, 9);
END;
/
CREATE VIEW bison_cast_v AS
    SELECT * FROM TABLE(CAST(SYS.bison_cast_values AS SYS.bison_cast_int_list));

ALTER SYSTEM SET USE_BISON_PARSER = TRUE SCOPE = MEMORY;

SELECT * FROM TABLE(CAST(SYS.bison_cast_values AS SYS.bison_cast_int_list)) ORDER BY 1;
SELECT * FROM bison_cast_v ORDER BY 1;
SELECT * FROM TABLE(CAST(SYS.bison_cast_values AS bison_cast_int_list)) ORDER BY 1;
SELECT * FROM TABLE(CAST(SYS.bison_cast_values AS SYS.bison_cast_missing_type));

DROP VIEW bison_cast_v;
DROP FUNCTION bison_cast_values;
DROP TYPE bison_cast_int_list;
ALTER SYSTEM SET USE_BISON_PARSER = FALSE SCOPE = MEMORY;

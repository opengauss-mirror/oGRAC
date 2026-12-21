ALTER SYSTEM SET USE_BISON_PARSER = TRUE SCOPE = MEMORY;

DECLARE
    TYPE rec_t IS RECORD (
        x miXed_missing_type,
        y INT
    );
BEGIN
    NULL;
END;
/

DECLARE
    TYPE rec_t IS RECORD (
        x SYS.missing_rec_type
    );
BEGIN
    NULL;
END;
/

CREATE OR REPLACE TYPE sy_r_obj AS VARRAY(5) OF INT;
/
CREATE OR REPLACE SYNONYM sy_r_name FOR sy_r_obj;
DECLARE
    TYPE rec_t IS RECORD (x sy_r_name, y INT);
    r rec_t;
BEGIN
    r.y := 1;
END;
/
DROP SYNONYM sy_r_name;
DECLARE
    TYPE rec_t IS RECORD (
        x sy_r_name, y INT
    );
BEGIN
    NULL;
END;
/
DROP TYPE sy_r_obj;

ALTER SYSTEM SET USE_BISON_PARSER = FALSE SCOPE = MEMORY;

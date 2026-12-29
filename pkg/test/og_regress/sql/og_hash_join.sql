DROP TABLE IF EXISTS small_customers;
DROP TABLE IF EXISTS small_orders;
CREATE TABLE small_customers (customer_id INT PRIMARY KEY, customer_name VARCHAR(50), city VARCHAR(50));
INSERT INTO small_customers VALUES (1,'Alice','New York'),(2,'Bob','London'),(3,'Charlie','New York'),(4,'David','Paris'),(5,'Eve','Berlin');
CREATE TABLE small_orders (order_id INT PRIMARY KEY, customer_id INT, order_date DATE, amount DECIMAL(10,2), city VARCHAR(50));
INSERT INTO small_orders VALUES (101,1,'2024-01-15',100.00,'New York'),(102,1,'2024-01-20',200.00,'London'),(103,2,'2024-01-25',150.00,'London'),(104,3,'2024-01-30',300.00,'New York'),(105,3,'2024-02-01',250.00,'Tokyo'),(106,3,'2024-02-05',400.00,'New York'),(107,5,'2024-02-10',500.00,'Berlin'),(108,5,'2024-02-15',350.00,'Berlin');
analyze table  small_customers  compute STATISTICS;
analyze table  small_orders  compute STATISTICS;
alter system set ENABLE_NESTLOOP_JOIN=false;
alter system set ENABLE_HASH_JOIN=true;

SELECT c.customer_id, c.customer_name, o.order_id, o.amount FROM small_customers c INNER JOIN small_orders o ON c.customer_id = o.customer_id AND c.city = o.city;
SELECT c.customer_id, c.customer_name, o.order_id, o.amount FROM small_customers c LEFT JOIN small_orders o ON c.customer_id = o.customer_id AND c.city = o.city AND o.amount > 200;
SELECT c.customer_id, c.customer_name FROM small_customers c WHERE EXISTS (SELECT 1 FROM small_orders o WHERE o.customer_id = c.customer_id AND o.city = c.city AND o.order_date > '2024-01-31');
SELECT c.customer_id, c.customer_name FROM small_customers c WHERE NOT EXISTS (SELECT 1 FROM small_orders o WHERE o.customer_id = c.customer_id AND o.city = c.city);
SELECT customer_id, customer_name FROM small_customers c WHERE customer_id IN (SELECT customer_id FROM small_orders WHERE city = 'New York' AND amount > 150);
SELECT customer_id, customer_name FROM small_customers c WHERE customer_id NOT IN (SELECT customer_id FROM small_orders WHERE city = c.city);
SELECT c.customer_id, c.customer_name, o1.order_id as order1, o2.order_id as order2 FROM small_customers c JOIN small_orders o1 ON c.customer_id = o1.customer_id JOIN small_orders o2 ON c.customer_id = o2.customer_id AND o1.order_id < o2.order_id AND o1.city = o2.city;
SELECT c.customer_id, c.customer_name FROM small_customers c JOIN small_orders o ON c.customer_id = o.customer_id WHERE c.city = 'New York' AND o.amount > 200 GROUP BY c.customer_id, c.customer_name HAVING COUNT(o.order_id) >= 2;
SELECT c.customer_name, o.order_id, o.amount FROM small_customers c RIGHT JOIN small_orders o ON c.customer_id = o.customer_id;
SELECT c.customer_name, o.order_id, o.amount FROM small_customers c RIGHT JOIN small_orders o ON c.customer_id = o.customer_id AND c.city = o.city;
SELECT c.customer_name, o.order_id, o.amount FROM small_orders o RIGHT JOIN small_customers c ON c.customer_id = o.customer_id;
SELECT c.customer_id, c.customer_name, o.order_id, o.amount FROM small_customers c RIGHT JOIN small_orders o ON c.customer_id = o.customer_id WHERE c.customer_id IS NULL;
SELECT c.customer_id, c.customer_name, o.order_id, o.amount FROM small_customers c RIGHT JOIN small_orders o ON c.customer_id = o.customer_id WHERE o.amount > 300;
SELECT c.city as customer_city, o.city as order_city, COUNT(o.order_id) FROM small_customers c RIGHT JOIN small_orders o ON c.customer_id = o.customer_id GROUP BY c.city, o.city;

SELECT c.customer_name, o.order_id FROM small_customers c FULL OUTER JOIN small_orders o ON c.customer_id = o.customer_id;
SELECT COUNT(*) FROM small_customers CROSS JOIN small_orders;
SELECT c.customer_id, c.customer_name, o.order_id, o.amount, RANK() OVER (PARTITION BY c.customer_id ORDER BY o.amount DESC) FROM small_customers c LEFT JOIN small_orders o ON c.customer_id = o.customer_id;
WITH high_value_orders AS (SELECT * FROM small_orders WHERE amount > 250) SELECT c.customer_name, h.order_id FROM small_customers c JOIN high_value_orders h ON c.customer_id = h.customer_id;

alter system set ENABLE_NESTLOOP_JOIN=true;

-- Nested-loop predicates must filter rows before hash build materialization.
-- Expected COUNT(*): 2. SELECT should finish within 1 second on the debug test node.
DROP TABLE IF EXISTS hj_nl_subset PURGE;
DROP TABLE IF EXISTS hj_nl_domain PURGE;
CREATE TABLE hj_nl_domain (item_no NUMBER);
CREATE TABLE hj_nl_subset (item_no NUMBER);
BEGIN
    FOR p IN 1..65536 LOOP
        INSERT INTO hj_nl_domain VALUES (p);
    END LOOP;
    FOR p IN 1..128 LOOP
        INSERT INTO hj_nl_subset VALUES (p);
    END LOOP;
END;
/
COMMIT;
ANALYZE TABLE hj_nl_domain COMPUTE STATISTICS;
ANALYZE TABLE hj_nl_subset COMPUTE STATISTICS;

SELECT COUNT(*)
  FROM hj_nl_domain a
  JOIN hj_nl_subset b ON a.item_no = b.item_no
  JOIN hj_nl_domain c ON c.item_no = b.item_no + 1
 WHERE a.item_no <= 2;

DROP TABLE hj_nl_subset PURGE;
DROP TABLE hj_nl_domain PURGE;

-- Apply cross-input filters before a parent hash join multiplies duplicate keys.
-- Expected COUNT(*) is 5 in under one second on a debug build.
DROP TABLE IF EXISTS hj_residual PURGE;
CREATE TABLE hj_residual (k INT, v INT);
BEGIN
    FOR i IN 1..256 LOOP
        INSERT INTO hj_residual VALUES (1, i);
    END LOOP;
END;
/
COMMIT;

SELECT COUNT(*)
  FROM hj_residual a
  JOIN hj_residual b ON a.k = b.k
  JOIN hj_residual c ON b.k = c.k
 WHERE a.v + b.v < 4 AND b.v + c.v < 4;

DROP TABLE hj_residual PURGE;

DROP TABLE IF EXISTS hj_expr_keys PURGE;
CREATE TABLE hj_expr_keys (k NUMBER);
CREATE INDEX hj_expr_key_idx ON hj_expr_keys (TO_CHAR(k));
INSERT INTO hj_expr_keys SELECT ROWNUM
  FROM (SELECT LEVEL FROM sys_dummy CONNECT BY LEVEL <= 128) a,
       (SELECT LEVEL FROM sys_dummy CONNECT BY LEVEL <= 64) b;
COMMIT;
ANALYZE TABLE hj_expr_keys COMPUTE STATISTICS;

SELECT COUNT(*)
  FROM hj_expr_keys a, hj_expr_keys b, hj_expr_keys c
 WHERE TO_CHAR(a.k) = '1' AND TO_CHAR(a.k) = TO_CHAR(b.k)
   AND TO_CHAR(b.k) = TO_CHAR(c.k);

-- The same expressions occupy opposite positions in the two OR branches.
create table hj_labels (label varchar(200));
insert into hj_labels select lpad(to_char(k), 120, 'x') from hj_expr_keys;
create index hj_upper_idx on hj_labels(upper(label), lower(label));
create index hj_lower_idx on hj_labels(lower(label), upper(label));
analyze table hj_labels compute statistics;

select substr(upper(label), 1, 1) as upper_char, substr(lower(label), 1, 1) as lower_char
from hj_labels
where upper(label) = lpad('3', 120, 'X') or lower(label) = lpad('42', 120, 'x');

select count(*) as matched from hj_labels a, hj_labels b
where (upper(b.label) = lpad('3', 120, 'X') or lower(b.label) = lpad('42', 120, 'x'))
  and upper(a.label) = upper(b.label);

drop table hj_labels purge;

DROP TABLE hj_expr_keys PURGE;

-- Switching drivers after an empty full join input must preserve hash matches.
CREATE TABLE hj_mixed_p (id INT);
CREATE TABLE hj_mixed_o (id INT, val INT);
CREATE TABLE hj_mixed_a (id INT);
CREATE TABLE hj_mixed_b (id INT);
INSERT INTO hj_mixed_p SELECT LEVEL FROM sys_dummy CONNECT BY LEVEL <= 32;
INSERT INTO hj_mixed_o VALUES (1, 10), (1, 20);
COMMIT;

SELECT COUNT(*) AS total_rows, COUNT(o.val) AS matched_rows, SUM(o.val) AS total_val
  FROM hj_mixed_p p
  LEFT JOIN hj_mixed_o o ON o.id = p.id
  FULL JOIN hj_mixed_a a ON a.id = p.id
  LEFT JOIN hj_mixed_b b ON b.id = p.id;

DROP TABLE hj_mixed_p PURGE;
DROP TABLE hj_mixed_o PURGE;
DROP TABLE hj_mixed_a PURGE;
DROP TABLE hj_mixed_b PURGE;

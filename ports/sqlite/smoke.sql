.bail on
PRAGMA journal_mode=DELETE;
PRAGMA synchronous=EXTRA;
CREATE TABLE items(id INTEGER PRIMARY KEY, label TEXT NOT NULL);
BEGIN IMMEDIATE;
INSERT INTO items VALUES (1, 'draft'), (2, 'delete me');
UPDATE items SET label = 'committed' WHERE id = 1;
DELETE FROM items WHERE id = 2;
COMMIT;
BEGIN IMMEDIATE;
UPDATE items SET label = 'rolled back' WHERE id = 1;
INSERT INTO items VALUES (3, 'rolled back');
ROLLBACK;
SELECT id, label FROM items ORDER BY id;
PRAGMA integrity_check;

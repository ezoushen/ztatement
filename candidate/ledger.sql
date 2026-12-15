BEGIN IMMEDIATE;
CREATE TABLE records(ref TEXT PRIMARY KEY, sid TEXT UNIQUE NOT NULL, state TEXT NOT NULL CHECK(state IN ('active','revoked')));
CREATE UNIQUE INDEX single_statement ON records((1));
COMMIT;

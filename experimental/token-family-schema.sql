CREATE TABLE experimental_token_families(id TEXT PRIMARY KEY,client_id TEXT NOT NULL,subject TEXT NOT NULL,generation INTEGER NOT NULL DEFAULT 0,revoked_at TEXT);
CREATE TABLE experimental_family_tokens(token_hash TEXT PRIMARY KEY,family_id TEXT NOT NULL REFERENCES experimental_token_families(id),generation INTEGER NOT NULL,revoked_at TEXT,UNIQUE(family_id,generation));

CREATE TABLE experimental_access_tokens(token_hash TEXT PRIMARY KEY,family_id TEXT NOT NULL REFERENCES experimental_token_families(id),expires_at TEXT NOT NULL);

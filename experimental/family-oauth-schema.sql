CREATE TABLE experimental_access_tokens(token_hash TEXT PRIMARY KEY,family_id TEXT NOT NULL REFERENCES experimental_token_families(id),expires_at TEXT NOT NULL);

ALTER TABLE experimental_family_tokens ADD COLUMN expires_at TEXT;
CREATE TABLE experimental_clients(id TEXT PRIMARY KEY,secret_hash TEXT NOT NULL,subject TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
CREATE TABLE experimental_codes(code_hash TEXT PRIMARY KEY,client_id TEXT NOT NULL,subject TEXT NOT NULL,challenge TEXT NOT NULL,redirect_uri TEXT NOT NULL,expires_at TEXT NOT NULL);

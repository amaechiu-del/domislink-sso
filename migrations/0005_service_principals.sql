CREATE TABLE sso_service_principals (
 client_id TEXT PRIMARY KEY REFERENCES sso_clients(client_id),
 subject TEXT NOT NULL UNIQUE CHECK(subject LIKE 'service:%'),
 secret_hash TEXT NOT NULL CHECK(length(secret_hash)=64),
 enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1))
);
CREATE TABLE sso_service_grants (
 client_id TEXT NOT NULL REFERENCES sso_service_principals(client_id),
 audience TEXT NOT NULL,
 scope TEXT NOT NULL,
 PRIMARY KEY(client_id,audience,scope)
);
CREATE TABLE sso_service_issuance (
 jti TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES sso_service_principals(client_id),
 audience TEXT NOT NULL, scope TEXT NOT NULL, issued_at INTEGER NOT NULL
);

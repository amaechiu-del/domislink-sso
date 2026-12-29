-- Review against live D1 schema before migration. Never store plaintext credentials.
CREATE TABLE sso_service_clients (
 client_id TEXT PRIMARY KEY NOT NULL,
 subject TEXT UNIQUE NOT NULL,
 app_id TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0)
);
CREATE TABLE sso_service_permissions (
 client_id TEXT NOT NULL REFERENCES sso_service_clients(client_id),
 audience TEXT NOT NULL,
 scope TEXT NOT NULL,
 PRIMARY KEY(client_id,audience,scope)
);
CREATE TABLE sso_service_credentials (
 client_id TEXT NOT NULL REFERENCES sso_service_clients(client_id),
 credential_id TEXT NOT NULL,
 secret_digest TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 revoked_at INTEGER,
 PRIMARY KEY(client_id,credential_id)
);

CREATE TABLE sso_service_audit (
 event_id TEXT PRIMARY KEY NOT NULL,
 client_id TEXT NOT NULL,
 event_type TEXT NOT NULL CHECK(event_type IN ('credential_created','credential_rotated','credential_revoked','token_issued','token_denied')),
 occurred_at INTEGER NOT NULL CHECK(typeof(occurred_at)='integer' AND occurred_at>=0),
 FOREIGN KEY(client_id) REFERENCES sso_service_clients(client_id)
);
CREATE INDEX sso_service_audit_client_time ON sso_service_audit(client_id,occurred_at,event_id);

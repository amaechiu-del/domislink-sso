-- One DomisLink platform registration per authentic Central SSO subject.
-- This is not a government credential or professional verification stamp.
CREATE TABLE IF NOT EXISTS sso_platform_digital_ids (
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 id TEXT NOT NULL UNIQUE,
 status TEXT NOT NULL CHECK(status IN ('active','suspended','revoked')),
 consent_version TEXT NOT NULL,
 registered_at TEXT NOT NULL,
 updated_at TEXT NOT NULL
);

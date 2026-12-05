ALTER TABLE sso_refresh_tokens ADD COLUMN family_id TEXT;
ALTER TABLE sso_access_tokens ADD COLUMN family_id TEXT;

CREATE INDEX idx_sso_refresh_family ON sso_refresh_tokens(client_id, family_id);
CREATE INDEX idx_sso_access_family ON sso_access_tokens(client_id, family_id);

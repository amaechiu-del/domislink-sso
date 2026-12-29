CREATE TABLE sso_service_rotations (
 client_id TEXT NOT NULL,
 old_credential_id TEXT NOT NULL,
 new_credential_id TEXT NOT NULL,
 secret_digest TEXT NOT NULL,
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>created_at),
 PRIMARY KEY(client_id,old_credential_id),
 UNIQUE(client_id,new_credential_id),
 CHECK(old_credential_id<>new_credential_id),
 FOREIGN KEY(client_id,old_credential_id) REFERENCES sso_service_credentials(client_id,credential_id)
);
CREATE TRIGGER sso_rotate_after_insert AFTER INSERT ON sso_service_rotations BEGIN
 UPDATE sso_service_credentials SET revoked_at=NEW.created_at
 WHERE client_id=NEW.client_id AND credential_id=NEW.old_credential_id
 AND revoked_at IS NULL AND created_at<=NEW.created_at AND expires_at>NEW.created_at
 AND EXISTS(SELECT 1 FROM sso_service_clients WHERE client_id=NEW.client_id AND enabled=1);
 SELECT CASE WHEN changes()<>1 THEN RAISE(ABORT,'rotation denied') END;
 INSERT INTO sso_service_credentials(client_id,credential_id,secret_digest,created_at,expires_at)
 VALUES(NEW.client_id,NEW.new_credential_id,NEW.secret_digest,NEW.created_at,NEW.expires_at);
END;

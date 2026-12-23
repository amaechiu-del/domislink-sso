-- AUTH-03H: Durable identity email delivery.
-- Additive schema; existing identity tables preserved.

-- Review only. Not in the active migration directory.
CREATE TABLE central_email_requests (
 event_id TEXT PRIMARY KEY NOT NULL,
 client_id TEXT NOT NULL,
 retry_key TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 recipient_digest TEXT NOT NULL,
 day_utc TEXT NOT NULL,
 application_limit INTEGER NOT NULL CHECK(application_limit BETWEEN 1 AND 100000),
 recipient_limit INTEGER NOT NULL CHECK(recipient_limit BETWEEN 1 AND 100),
 status TEXT NOT NULL DEFAULT 'reserved' CHECK(status IN ('reserved','submitting','accepted','uncertain')),
 UNIQUE(client_id,retry_key)
);
CREATE INDEX central_email_app_day ON central_email_requests(client_id,day_utc);
CREATE INDEX central_email_recipient_day ON central_email_requests(recipient_digest,day_utc);
CREATE TABLE central_email_audit (
 event_id TEXT NOT NULL REFERENCES central_email_requests(event_id),
 status TEXT NOT NULL CHECK(status IN ('reserved','submitting','accepted','uncertain')),
 recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(event_id,status)
);
-- Limits and digests must be supplied by trusted server policy, never caller input.
CREATE TRIGGER central_email_reserve_guard BEFORE INSERT ON central_email_requests
BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM central_email_requests WHERE client_id=NEW.client_id AND retry_key=NEW.retry_key AND fingerprint<>NEW.fingerprint) THEN RAISE(ABORT,'email_retry_conflict') END;
 SELECT CASE WHEN EXISTS(SELECT 1 FROM central_email_requests WHERE client_id=NEW.client_id AND retry_key=NEW.retry_key AND fingerprint=NEW.fingerprint) THEN RAISE(IGNORE) END;
 SELECT CASE WHEN NEW.status<>'reserved' THEN RAISE(ABORT,'email_invalid_initial_state') END;
 SELECT CASE WHEN (SELECT COUNT(*) FROM central_email_requests WHERE client_id=NEW.client_id AND day_utc=NEW.day_utc)>=NEW.application_limit THEN RAISE(ABORT,'email_application_quota') END;
 SELECT CASE WHEN (SELECT COUNT(*) FROM central_email_requests WHERE recipient_digest=NEW.recipient_digest AND day_utc=NEW.day_utc)>=NEW.recipient_limit THEN RAISE(ABORT,'email_recipient_quota') END;
END;
CREATE TRIGGER central_email_reserve_audit AFTER INSERT ON central_email_requests
BEGIN
 INSERT INTO central_email_audit(event_id,status) VALUES(NEW.event_id,NEW.status);
END;
CREATE TRIGGER central_email_transition_guard BEFORE UPDATE ON central_email_requests
BEGIN
 SELECT CASE WHEN NEW.event_id<>OLD.event_id OR NEW.client_id<>OLD.client_id OR NEW.retry_key<>OLD.retry_key OR NEW.fingerprint<>OLD.fingerprint OR NEW.recipient_digest<>OLD.recipient_digest OR NEW.day_utc<>OLD.day_utc OR NEW.application_limit<>OLD.application_limit OR NEW.recipient_limit<>OLD.recipient_limit THEN RAISE(ABORT,'email_immutable_reservation') END;
 SELECT CASE WHEN NOT ((OLD.status='reserved' AND NEW.status='submitting') OR (OLD.status='submitting' AND NEW.status IN ('accepted','uncertain'))) THEN RAISE(ABORT,'email_invalid_transition') END;
END;
CREATE TRIGGER central_email_transition_audit AFTER UPDATE ON central_email_requests
BEGIN
 INSERT INTO central_email_audit(event_id,status) VALUES(NEW.event_id,NEW.status);
END;


-- Apply locally only after email-schema-candidate.sql. Not an active migration.
CREATE TABLE central_email_receipts (
 event_id TEXT PRIMARY KEY REFERENCES central_email_requests(event_id),
 provider_id TEXT NOT NULL UNIQUE,
 recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TRIGGER central_email_receipt_guard BEFORE INSERT ON central_email_receipts
BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM central_email_requests WHERE event_id=NEW.event_id AND status='submitting') THEN RAISE(ABORT,'email_receipt_invalid_state') END;
END;
CREATE TRIGGER central_email_receipt_accept AFTER INSERT ON central_email_receipts
BEGIN
 UPDATE central_email_requests SET status='accepted' WHERE event_id=NEW.event_id AND status='submitting';
END;
CREATE VIEW central_email_interrupted AS
 SELECT r.event_id,r.client_id,a.recorded_at AS submitting_at
 FROM central_email_requests r JOIN central_email_audit a ON a.event_id=r.event_id AND a.status='submitting'
 WHERE r.status='submitting';
CREATE VIEW central_email_health AS
 SELECT client_id,day_utc,status,COUNT(*) AS request_count
 FROM central_email_requests GROUP BY client_id,day_utc,status;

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

CREATE TRIGGER central_email_accept_requires_receipt BEFORE UPDATE OF status ON central_email_requests
WHEN NEW.status='accepted'
BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM central_email_receipts WHERE event_id=NEW.event_id) THEN RAISE(ABORT,'email_receipt_required') END;
END;
CREATE TRIGGER central_email_receipt_immutable_update BEFORE UPDATE ON central_email_receipts BEGIN SELECT RAISE(ABORT,'email_receipt_immutable'); END;
CREATE TRIGGER central_email_receipt_immutable_delete BEFORE DELETE ON central_email_receipts BEGIN SELECT RAISE(ABORT,'email_receipt_immutable'); END;

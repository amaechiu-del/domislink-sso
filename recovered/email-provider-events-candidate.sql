-- Review only. Apply after the reservation and receipt candidates in local D1.
DROP TRIGGER central_email_transition_guard;
DROP TRIGGER central_email_receipt_guard;
DROP TRIGGER central_email_receipt_accept;
DROP VIEW central_email_interrupted;

CREATE TRIGGER central_email_transition_guard BEFORE UPDATE ON central_email_requests
BEGIN
 SELECT CASE WHEN NEW.event_id<>OLD.event_id OR NEW.client_id<>OLD.client_id OR NEW.retry_key<>OLD.retry_key OR NEW.fingerprint<>OLD.fingerprint OR NEW.recipient_digest<>OLD.recipient_digest OR NEW.day_utc<>OLD.day_utc OR NEW.application_limit<>OLD.application_limit OR NEW.recipient_limit<>OLD.recipient_limit THEN RAISE(ABORT,'email_immutable_reservation') END;
 SELECT CASE WHEN NOT ((OLD.status='reserved' AND NEW.status='submitting') OR (OLD.status='submitting' AND NEW.status IN ('accepted','uncertain')) OR (OLD.status='uncertain' AND NEW.status='accepted')) THEN RAISE(ABORT,'email_invalid_transition') END;
 SELECT CASE WHEN NEW.status='accepted' AND NOT EXISTS(SELECT 1 FROM central_email_receipts WHERE event_id=NEW.event_id) THEN RAISE(ABORT,'email_missing_receipt') END;
END;

CREATE TRIGGER central_email_receipt_guard BEFORE INSERT ON central_email_receipts
WHEN NOT EXISTS(SELECT 1 FROM central_email_receipts WHERE event_id=NEW.event_id AND provider_id=NEW.provider_id)
BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM central_email_requests WHERE event_id=NEW.event_id AND status IN ('submitting','uncertain')) THEN RAISE(ABORT,'email_receipt_invalid_state') END;
END;
CREATE TRIGGER central_email_receipt_accept AFTER INSERT ON central_email_receipts
BEGIN
 UPDATE central_email_requests SET status='accepted' WHERE event_id=NEW.event_id AND status IN ('submitting','uncertain');
END;
CREATE VIEW central_email_interrupted AS
 SELECT r.event_id,r.client_id,a.recorded_at AS submitting_at
 FROM central_email_requests r JOIN central_email_audit a ON a.event_id=r.event_id AND a.status='submitting'
 WHERE r.status IN ('submitting','uncertain');

CREATE TABLE central_email_provider_events (
 event_key TEXT PRIMARY KEY NOT NULL,
 event_id TEXT NOT NULL REFERENCES central_email_requests(event_id),
 provider_id TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('sent','delivery_delayed','delivered','failed','bounced','suppressed','complained')),
 source TEXT NOT NULL CHECK(source IN ('webhook','lookup')),
 occurred_at TEXT,
 recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX central_email_provider_events_request ON central_email_provider_events(event_id,provider_id);

-- Terminal outcomes outrank progress. For competing terminal outcomes, a signed
-- occurrence time is preferable to an undated provider lookup snapshot.
CREATE VIEW central_email_delivery_status AS
 SELECT r.event_id,r.client_id,r.status AS submission_status,
        COALESCE(e.status,r.status) AS delivery_status,e.source,e.occurred_at
 FROM central_email_requests r
 LEFT JOIN central_email_receipts receipt ON receipt.event_id=r.event_id
 LEFT JOIN central_email_provider_events e ON e.event_key=(
  SELECT event_key FROM central_email_provider_events
  WHERE event_id=r.event_id AND provider_id=receipt.provider_id
  ORDER BY CASE status
   WHEN 'sent' THEN 1
   WHEN 'delivery_delayed' THEN 2
   WHEN 'complained' THEN 4
   ELSE 3 END DESC,
   occurred_at IS NULL, occurred_at DESC, event_key DESC
  LIMIT 1
 );

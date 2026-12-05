-- Review only. Apply after late receipt and webhook candidates.
ALTER TABLE central_email_webhook_events ADD COLUMN reservation_id TEXT;
CREATE TRIGGER central_email_webhook_reconcile AFTER INSERT ON central_email_webhook_events
WHEN NEW.event_type='email.sent' AND NEW.reservation_id IS NOT NULL
BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM central_email_receipts WHERE (event_id=NEW.reservation_id AND provider_id<>NEW.provider_id) OR (provider_id=NEW.provider_id AND event_id<>NEW.reservation_id)) THEN RAISE(ABORT,'email_correlation_conflict') END;
 INSERT INTO central_email_receipts(event_id,provider_id)
 SELECT NEW.reservation_id,NEW.provider_id
 WHERE EXISTS(SELECT 1 FROM central_email_requests WHERE event_id=NEW.reservation_id AND status IN ('submitting','uncertain'))
 AND NOT EXISTS(SELECT 1 FROM central_email_receipts WHERE event_id=NEW.reservation_id);
END;

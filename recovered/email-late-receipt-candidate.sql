-- Review only; apply after reservation and receipt candidates. Trusted provider receipts only.
DROP TRIGGER central_email_transition_guard;
DROP TRIGGER central_email_receipt_guard;
DROP TRIGGER central_email_receipt_accept;
CREATE TRIGGER central_email_transition_guard BEFORE UPDATE ON central_email_requests
BEGIN
 SELECT CASE WHEN NEW.event_id<>OLD.event_id OR NEW.client_id<>OLD.client_id OR NEW.retry_key<>OLD.retry_key OR NEW.fingerprint<>OLD.fingerprint OR NEW.recipient_digest<>OLD.recipient_digest OR NEW.day_utc<>OLD.day_utc OR NEW.application_limit<>OLD.application_limit OR NEW.recipient_limit<>OLD.recipient_limit THEN RAISE(ABORT,'email_immutable_reservation') END;
 SELECT CASE WHEN NOT ((OLD.status='reserved' AND NEW.status='submitting') OR (OLD.status='submitting' AND NEW.status IN ('accepted','uncertain')) OR (OLD.status='uncertain' AND NEW.status='accepted')) THEN RAISE(ABORT,'email_invalid_transition') END;
END;
CREATE TRIGGER central_email_receipt_guard BEFORE INSERT ON central_email_receipts
BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM central_email_requests WHERE event_id=NEW.event_id AND status IN ('submitting','uncertain')) THEN RAISE(ABORT,'email_receipt_invalid_state') END;
END;
CREATE TRIGGER central_email_receipt_accept AFTER INSERT ON central_email_receipts
BEGIN
 UPDATE central_email_requests SET status='accepted' WHERE event_id=NEW.event_id AND status IN ('submitting','uncertain');
END;

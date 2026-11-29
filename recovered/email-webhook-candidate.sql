-- Review only; apply after receipt candidate in local tests.
CREATE TABLE central_email_webhook_events (
 event_id TEXT PRIMARY KEY NOT NULL,
 provider_id TEXT NOT NULL,
 event_type TEXT NOT NULL CHECK(event_type IN ('email.sent','email.delivered','email.bounced','email.complained','email.delivery_delayed','email.failed')),
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
 received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX central_email_webhook_provider ON central_email_webhook_events(provider_id);
CREATE VIEW central_email_provider_review AS
 SELECT e.event_id,e.provider_id,e.event_type,e.received_at,r.event_id AS reservation_id
 FROM central_email_webhook_events e LEFT JOIN central_email_receipts r ON r.provider_id=e.provider_id;

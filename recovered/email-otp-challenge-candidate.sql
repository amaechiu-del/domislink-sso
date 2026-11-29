-- Review only; not an active migration.
CREATE TABLE central_email_otp_challenges (
 challenge_id TEXT PRIMARY KEY NOT NULL,
 subject_id TEXT NOT NULL,
 purpose TEXT NOT NULL CHECK(purpose IN ('verification','recovery')),
 recipient_digest TEXT NOT NULL CHECK(length(recipient_digest)=64 AND recipient_digest NOT GLOB '*[^0-9a-f]*'),
 code_digest TEXT NOT NULL CHECK(length(code_digest)=64 AND code_digest NOT GLOB '*[^0-9a-f]*'),
 issued_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK(expires_at=issued_at+600),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 consumed_at INTEGER CHECK(consumed_at IS NULL OR (consumed_at>=issued_at AND consumed_at<expires_at))
);
CREATE INDEX central_email_otp_subject ON central_email_otp_challenges(subject_id,purpose,expires_at);
CREATE TRIGGER central_email_otp_guard BEFORE UPDATE ON central_email_otp_challenges
BEGIN
 SELECT CASE WHEN OLD.consumed_at IS NOT NULL OR NEW.challenge_id<>OLD.challenge_id OR NEW.subject_id<>OLD.subject_id OR NEW.purpose<>OLD.purpose OR NEW.recipient_digest<>OLD.recipient_digest OR NEW.code_digest<>OLD.code_digest OR NEW.issued_at<>OLD.issued_at OR NEW.expires_at<>OLD.expires_at OR NEW.attempts<>OLD.attempts+1 THEN RAISE(ABORT,'otp_invalid_transition') END;
END;

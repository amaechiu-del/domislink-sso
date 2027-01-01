-- REVIEW ONLY: not in the canonical migrations directory. No runtime registration or accounts.
CREATE TABLE sso_google_oidc_transactions (
 state_hash TEXT PRIMARY KEY CHECK(length(state_hash)=43),
 browser_hash TEXT NOT NULL CHECK(length(browser_hash)=43),
 nonce TEXT NOT NULL CHECK(length(nonce)=43),
 verifier TEXT NOT NULL CHECK(length(verifier)=43),
 client_id TEXT NOT NULL,
 redirect_uri TEXT NOT NULL CHECK(redirect_uri IN ('https://sso.domislink.com/auth/google/callback','https://sso-staging.domislink.com/auth/google/callback')),
 expires_at INTEGER NOT NULL,
 return_path TEXT NOT NULL CHECK(length(return_path)<=4096)
);
CREATE INDEX sso_google_transactions_expiry ON sso_google_oidc_transactions(expires_at);

-- An immutable provider subject can identify one existing central identity only.
-- No production linking, provisioning, activation or backfill policy is created here.
CREATE TABLE sso_google_subjects (
 issuer TEXT NOT NULL CHECK(issuer='https://accounts.google.com'),
 subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 255),
 user_id TEXT NOT NULL REFERENCES users(id),
 status TEXT NOT NULL CHECK(status IN ('active','revoked')),
 PRIMARY KEY(issuer,subject)
);
CREATE TRIGGER sso_google_subject_identity_immutable BEFORE UPDATE OF issuer,subject,user_id ON sso_google_subjects
 WHEN NEW.issuer IS NOT OLD.issuer OR NEW.subject IS NOT OLD.subject OR NEW.user_id IS NOT OLD.user_id
 BEGIN SELECT RAISE(ABORT,'immutable provider identity'); END;

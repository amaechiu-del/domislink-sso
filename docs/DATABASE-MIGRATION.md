# Database migration runbook (not yet executed)

## Scope
The numbered SQL files establish and upgrade the standalone identity schema. The existing Church database uses its own migration ledger. This sequence is for disposable local D1 and the verified Registry staging database.

The consolidated sequence preserves the staging ledger prefix `0001`–`0004` and the baseline's `0005_registry_registration_audit.sql`. Confidential clients, credential revocation, and the enabled-client guard occupy `0006`–`0008`. Engineering runners, service principals, and token families follow as `0009`–`0011`. Email delivery, receipts, and provider events occupy `0012`–`0014`. Branch-specific numbers and SQL files outside `migrations/` belong to earlier review candidates.

## Data preservation
Export the current users, sso_clients, sso_sessions, sso_authorization_codes, sso_access_tokens, sso_refresh_tokens, sso_verification_challenges, sso_verified_phones, sso_webauthn_challenges, sso_passkeys, sso_church_setup_tokens, and sso_rate_limits tables from the current authoritative D1 database. Verify schema columns and indexes against production before importing.

Maintain user IDs, password hashes, client IDs, token hashes, expirations, revocations, credential counters and account associations unchanged. Never export OIDC private keys into Git or logs. Preserve Cloudflare Worker secrets separately using restricted deployment configuration.

## Execution order
1. Take a verified, access-controlled backup and record table counts and schema.
2. Verify the existing isolated Registry staging database and its ledger against [staging setup](STAGING-SETUP.md).
3. After staging approval, apply the pending consolidated migrations using the named staging environment and inspect every SQL result.
4. Import a protected copy of identity data in foreign-key order, with users and clients before dependent records.
5. Compare counts, referential integrity, sample identity records, and cryptographic compatibility.
6. Bind only the staging Worker to staging D1. Confirm OIDC discovery, PKCE, JWKS, login, refresh, OTP, passkeys and Church account linking.
7. Plan a short write freeze or dual-write strategy for production cutover; replay changes since snapshot.
8. Switch the production route only after approved end-to-end verification, monitored rollback, and key continuity checks.

Do not repoint the production issuer to an empty database. Any export containing personal data must remain outside source control.

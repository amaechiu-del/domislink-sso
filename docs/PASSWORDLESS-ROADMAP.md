# Universal passwordless authentication — AUTH-G01–G07

Owner direction: Google sign-in or other passwordless means; no mandatory password. Central SSO and OneLink own identity for all existing and future DomisLink apps. Preserve production, existing accounts and the existing identity release gate. Use Cloudflare Workers and existing D1; no duplicate identity infrastructure.

## Construction tracker

| Batch | Implementation | Acceptance | Status |
|---|---|---|---|
| AUTH-G01 | Recover existing Google OAuth code, reconcile with recovered gateway, add Google-first UI and server authorization-code flow | Exact registered callback, PKCE S256, random single-use state and nonce, bounded transaction expiry, safe return paths | Pending |
| AUTH-G02 | Validate Google identity and durable issuer/subject mapping | Verify RS256 signature against trusted JWKS, issuer, audience, expiry, nonce, verified email; reject replay, wrong audience and account collisions | Pending |
| AUTH-G03 | Create account on verified Google sign-in; issue existing central session | Atomic unique issuer/subject mapping; repeat login preserves central subject; existing email collision requires explicit authenticated linking, never automatic takeover | Pending |
| AUTH-G04 | Passkeys and biometric sign-in | Exact RP/origin, user verification, single-use challenge, enrollment after authentication, browser acceptance | Existing handlers; acceptance pending |
| AUTH-G05 | Email OTP and magic-link alternatives | Single-use expiring challenges, rate limits, durable delivery quotas, owner-approved recipient policy, no token leakage | OTP source implemented; hosted acceptance and magic links pending |
| AUTH-G06 | Passwordless recovery and secure contact management | Recent reauthentication, intent/session-bound contact changes, verified ownership, session revocation and audit; no unverified phone fallback | Pending |
| AUTH-G07 | Universal application adoption | Central OIDC PKCE, exact callbacks, stable subject, tenant isolation, logout and PWA acceptance across Linkups, LoveLinkUp, Digital City and other apps | Pending |

## Execution order

Prioritize G01–G03 independently of Resend, SMS and migration 0005. Inspect existing Google implementations and current branch before modifying code. Reuse existing session, client registry, signing and identity services. Google-specific schema changes, if needed, must be additive, tested and separately approved for staging. Do not enable Google until configuration and hosted acceptance pass. Google secrets are server-only; never log credentials, authorization codes, tokens or personal identity payloads.

Google first, email OTP and passkeys as primary alternatives; magic links and verified phone OTP as alternatives; WhatsApp verification is future work subject to provider/security approval. Legacy password accounts remain supported, but new users must not be forced to create passwords. Do not silently merge accounts by email. Contact linking must be a separate authenticated operation. Do not claim phone ownership from an unverified legacy field.

## Release gates

Run syntax/type checks, existing suites and new negative-path tests; test D1 concurrency and identity uniqueness. Verify exact staging issuer and callback, secret presence without values, session cookies, safe redirects, browser login and downstream OIDC acceptance. Keep OTP delivery disabled until separately authorized. Preserve production and existing custom domains. No new paid services, production cutover, or unauthorized migrations. Rollback must not reintroduce unrestricted OTP delivery.

Latest owner-supplied baseline: 1ae769f, 142 passing tests, one skipped; staging dry-run passed. Google is not implemented in the recovered gateway according to docs/IDENTITY-RELEASE-GATE.md. This roadmap is not evidence of completed implementation. Record actual commit SHA, test results, deployment version, verified acceptance and blockers after every batch. Continue independent Linkups membership work while hosted identity prerequisites are resolved.

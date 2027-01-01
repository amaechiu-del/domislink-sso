# Google-first central SSO adapter (AUTH-G01–G03 review only)

This independently tested provider verification and subject-resolution component is not wired to the Worker. It does not create sessions or user records, alter existing phone/email authentication, publish routes, apply migrations, or call Google in tests. The candidate callback path is /auth/google/callback; its exact provider registration has not been established.

Required before integration: confirm the existing Google client and exact redirect metadata for each issuer, configure its server-only secret without disclosing values, approve and locally rehearse an additive D1 provider mapping and transaction schema that preserves current central user IDs. Bind the transaction port to an atomically single-use, browser-bound, bounded and expiring D1 store. Bind the identity lookup to exact Google issuer/subject mapping. An email match cannot authenticate any existing central user. Explicit authenticated account linking and atomic new-account provisioning require separate tested flows, including collisions, disabled accounts and concurrent operations. Only the existing central SSO session implementation may issue a session after those checks.

The adapter's mock tests exercise PKCE, state, nonce, RSA signature, fixed endpoints, issuer/audience and verified-email checks, callback replay/expiry and no email auto-link. Neither these tests nor this source commit establish a live Google sign-in flow.

## Isolated D1 storage review

The intentionally unapplied proposal `review/google-d1-schema.review.sql` and default-disabled `review/google-d1-storage.mjs` provide the transaction port and read-only subject repository. Atomic DELETE RETURNING binds the exact state and browser digests, enforces expiry and prevents replay; bounded cleanup and a 1000-row cap guard temporary state storage. Local tests apply all existing migrations to isolated SQLite, then the proposal, testing competing consumes and immutable mapping constraints. No actual production D1 storage is touched.

The mapping is not created through email matching. There is no account-linking, provisioning, or session issuing method in this adapter. The recent-reauthentication, explicit authenticated linking, account lifecycle/retention rules and atomic user creation/session policy remain review requirements; no new identity policy is inferred. This proposal must not be added to canonical migrations or applied before those decisions and isolated D1 hosted rehearsal.

# SSO migration cutover gate

The existing Cloudflare Worker and Church D1 database remain authoritative.

1. Inventory all SSO tables and production migrations 0040-0042; export a consistent backup.
2. Confirm that all user IDs, password hashes, passkeys, OIDC clients, signing keys, refresh tokens, and active sessions are preserved.
3. Run the builds, tests, and disposable D1 checks in this repository.
4. Follow the [Registry staging setup](STAGING-SETUP.md) for the existing staging Worker and its isolated D1 binding. Confirm the backup and migration plan before a separately approved staging release.
5. Verify discovery, JWKS, PKCE, state/nonce, email and SMS verification, refresh/revocation, logout, Church account linking, and rollback.
6. Only after successful verification, explicitly approve the route and deployment ownership change to sso.domislink.com.

Do not activate production routing or point a new empty D1 database at the live issuer.

# Central SSO staging

The existing Registry staging Worker is `domislink-sso-registry-staging` in account
`03713ca2567633c4ab85e5ab8ef47cde` on `amaechi-u.workers.dev`. Its active
`DB` binding is `domislink-sso-registry-staging-db`
(`a9fbade6-42b8-45b8-9afd-0c6558a4261d`). The read-only ledger inspection
found `0001_identity_users.sql` through `0004_rate_limits.sql` in order.
The consolidated migrations `0005` through `0014` are pending.
The independent confidential staging database
(`8bd15fee-5033-4c84-8c0e-02d0a6578551`) is empty and has no corresponding
Worker in the account inventory.

`wrangler.staging.jsonc` targets the existing Registry Worker and binds its
remote database only in the named staging environment. The top-level
configuration has no Worker name, custom route, or database binding. Run
`npm run build:staging` to validate the target and compile a dry run.
`npm run db:local:verify` applies the same migrations to disposable local D1
using `wrangler.local.jsonc`.

## Live configuration and prerequisites

| Host or service | Observed ownership |
| --- | --- |
| `sso.domislink.com` | `domislink-sso-gateway`, bound to the production Church D1 database |
| `church.domislink.com` | `domislink-church`, with `SSO_GATEWAY` bound to `domislink-sso-gateway` |
| `pay.domislink.com` | `domislink-pay`, with its own D1 binding |
| `onelink.domislink.com` | `domislink-sellnow` |
| `domislink-sso-gateway-migration` | Local build configuration name. No Worker exists under this name. |

The staging Worker has OIDC signing key bindings. The live discovery issuer
and `RS256` JWKS were verified, and the configuration preserves the live key ID
`domislink-registry-staging`. The remote staging database has zero active users
and zero enabled clients registered for the OneLink staging callback. The
account inventory does not include the expected `domislink-onelink-staging`
Worker. The Registry route requires an approved same-account callback, a real
client ID, and explicit subject grants. Provider delivery and service token
issuance start disabled.

Before a separately approved staging release, verify a recoverable staging
backup, confirm the candidate SHA and remote ledger prefix, and verify the
intended OneLink callback and Registry grants. Apply the pending migrations
before activating the candidate. Verify discovery, JWKS, PKCE exchange,
refresh/revocation, scoped service grants, Registry login, and recovery
against that staged revision. Keep production routes and the Church D1
binding in the existing deployed services.

# Central SSO rapid build evidence

The Central SSO review branch `review/global-rapid-sso` started at `f89b025` and was tested at implementation commit `dfab11cbfdd7c6f15d50a24b2a48f0cf7d92245a` on 2026-11-30. The separate gateway administration and refresh rotation candidate `aa855ca` was reviewed as a divergent source. The email review branch uses the pre-existing email policies, reservation, adapter, and durable receipts.

## Local acceptance

The DRCP initial scope gives each milestone a weight of one. Local evidence for this workstream accepts **5/5 (100%)**, leaving zero local acceptance milestones. The previous 3/13 figure is historical reporting for the entire DRCP scope. The specification lists 17A, 17B, and 17C by ID. The local criteria here map those IDs to the existing policy, adapter, and receipt implementation series.

| Milestone | Local state | Criteria, dependency, and observed evidence | Remaining gate |
|---|---|---|---|
| CE-06A.17A | 🟢 Accepted · 100% | Server-controlled application identity, templates and quotas. Wrong scope, foreign client and sensitive audit fields rejected. Eight native Node tests. | Candidate policy approval before release. |
| CE-06A.17B | 🟢 Accepted · 100% | Depends on .17A. Fixed Resend endpoint, sender and idempotency key, private event tag, rejected redirects and uncertain transport outcomes. Six adapter tests plus stub provider execution from the Worker. | Verify the approved sender and provider credentials in authorized staging. |
| CE-06A.17C | 🟢 Accepted · 100% | Depends on .17A/B. Atomic quota and reservation, one provider submission, durable provider receipt and redacted audit. Nine native SQLite tests plus local D1 receipt and rollback tests. | Approve and verify candidate D1 schema in authorized staging. |
| CE-06A.18 | 🟢 Accepted · 100% | Depends on .17C. The local Worker verified raw-body Svix signatures, timestamp tolerance, bounded event ingestion, replay, rollback and delivery preceding the provider response. The late sent event preserved the delivered outcome. | Verify approved provider subscription and signature secret in authorized staging. |
| CE-06A.19 | 🟢 Accepted · 100% | Depends on .17C/.18. The forward-only candidate preserved a pre-upgrade receipt. Historical lookup matched its recorded provider ID. An ambiguous historical row required an exact provider event tag before acquiring a receipt. The verified bounced event outranked a conflicting undated lookup snapshot. | Review the operator lookup access and scope before any authorized staging reconciliation. |

The associated Central SSO recovery scenario serves as local evidence for CE-06B.2. The Worker returns the same response shape for active, missing, unverified, and disabled users. Two concurrent starts send only one code to the stored active verified address, two concurrent resets succeed once, a subsequent retry fails, and an existing session is revoked. Legacy accounts without a verified email need to verify that address before password reset.

## Execution

- `node --test recovered/*.test.mjs tests/*.test.mjs` exited **0**, 40 passed. The six cases in [tests/email-worker.test.mjs](../tests/email-worker.test.mjs) exercised the real bundled SSO Worker and a disposable Miniflare D1 binding. Other cases exercised native Node SQLite, security and adapter behavior or source guards.
- `node --test tests/email-worker.test.mjs` exited **0**, six passed independently. The first invocations exposed a SQL fixture parser error and an application defect. The application switched from an affected-row count to a returned row when claiming a reservation with an audit trigger.
- `npm run check` exited **1** with the inherited missing `D1Database` declaration. `node node_modules/wrangler/bin/wrangler.js types --config wrangler.local.jsonc --include-env=false .wrangler/runtime.d.ts` generated the declaration locally. `node node_modules/typescript/bin/tsc --noEmit --target ES2022 --module ESNext --moduleResolution Bundler --lib ES2022,WebWorker --allowImportingTsExtensions --skipLibCheck .wrangler/runtime.d.ts recovery.ts security.ts sms.ts` then exited **0**.
- Windows PowerShell, Node `24.22.2`, Wrangler `4.169.0`, Miniflare `5.20261127.0-beta`, workerd `1.20261127.1`. The worktree used the existing candidate dependency directory. Provider HTTP responses and account data were synthetic, and no Cloudflare or Resend account was contacted in acceptance tests.

The Worker candidate is disabled by default. The three review schemas in `recovered/` are applied in order in the disposable D1 test. Historical reconciliation uses an internal function and requires a verified stored receipt or exact provider tag, with no automatic resend. Production, hosted staging, and live provider delivery are unverified.

Provider contracts used by the candidate are documented by [Resend webhook verification](https://resend.com/docs/webhooks/verify-webhooks-requests), [Svix manual verification](https://docs.svix.com/receiving/verifying-payloads/how-manual), and [Resend Retrieve Sent Email](https://resend.com/docs/api-reference/emails/retrieve-email).

### Tested worktree bytes

| Source | SHA-256 |
|---|---|
| `recovered/index.js` | `e929dd40700478c720ffd3e82c695682d61236e6ffe4f2fa9651e2649c808f2e` |
| `recovered/email-contract.mjs` | `964d2ad0ed6d2f640dd47b2c55a31f3aa798dfeeabd92df8e48233d6ec7aeff3` |
| `recovered/resend-delivery.mjs` | `fd6edac7a26fde683f04ad721ae600bee4e4366da8cf1b03164683b697d93deb` |
| `recovered/email-reservation.mjs` | `5182b2b13c8c59c6b251e17682332496de94192c7ef23e1d46ee3e5dd28aeb8f` |
| `recovered/email-provider-events.mjs` | `7891ba64172a55f5736d7b5680d3453d0910c828f8758fa1ecfd08079c85de47` |
| `recovered/email-provider-events-candidate.sql` | `8cf6f0f03b0399ae202d8ae5e9c3511bcfb280679690f5972648f865298b2496` |
| `recovery.ts` | `3b5f8ce26e37b819bf28d583452726a50aa18400008115c6139e208d5d5eaa63` |
| `tests/email-worker.test.mjs` | `4724f90e6a5b42f2dcdf67c65843078874f3ca557b622c7d5df9852f81de442d` |

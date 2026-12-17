# DomisLink SSO Gateway

Independent source repository for the existing OneLink identity provider at `https://sso.domislink.com`.

## Migration status
Recovered gateway source, SMS, account recovery and password security modules have been copied from `amaechiu-del/domislink-church`. The original gateway remains the live deployment. **Do not deploy this repository until D1 schema compatibility, dependency build, secrets, routes and end-to-end OIDC flows have been verified.**

The gateway still expects the existing SSO schema in the Church D1 database. A dedicated D1 migration must preserve users, sessions, clients, authorization codes and keys before a production cutover. Do not create an empty replacement production identity database.

## OIDC callback routes

The gateway does not define one fixed application callback path. Each OIDC client registers its exact `redirect_uris` with the SSO client record. `GET /oauth/authorize` validates the requested `redirect_uri` against that allowlist and, after login, redirects back to that client URL with a one-time authorization `code` and the original `state`. The client owns that callback route and exchanges the code at `POST /oauth/token`, sending the same `redirect_uri` and its PKCE verifier. `GET /oauth/userinfo` serves claims for a valid access token. Do not point an application callback at `/oauth/token`; it is a server-side code-exchange endpoint, not a browser redirect target.

Run `npm install`, `npm run check`, and `npm run build` to validate locally. The production domain route is intentionally omitted from the new Wrangler configuration pending cutover.

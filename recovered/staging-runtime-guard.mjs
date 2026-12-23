const STAGING_ORIGIN =
  "https://sso-staging.domislink.com";

const PRODUCTION_ORIGIN =
  "https://sso.domislink.com";

export function identityRuntimeAllowed(request, env) {
  try {
    const origin = new URL(request.url).origin;

    const staging =
      env.APP_ENV === "staging" ||
      origin === STAGING_ORIGIN ||
      env.APP_ORIGIN === STAGING_ORIGIN ||
      env.SSO_ISSUER === STAGING_ORIGIN;

    if (staging) {
      return (
        env.APP_ENV === "staging" &&
        origin === STAGING_ORIGIN &&
        env.APP_ORIGIN === STAGING_ORIGIN &&
        env.SSO_ISSUER === STAGING_ORIGIN &&
        env.WEBAUTHN_RP_ID ===
          "sso-staging.domislink.com"
      );
    }

    return origin === PRODUCTION_ORIGIN &&
      (!env.APP_ENV || env.APP_ENV === "production") &&
      (!env.APP_ORIGIN ||
        env.APP_ORIGIN === PRODUCTION_ORIGIN) &&
      (!env.SSO_ISSUER ||
        env.SSO_ISSUER === PRODUCTION_ORIGIN);
  } catch {
    return false;
  }
}

import test from "node:test";
import assert from "node:assert/strict";
import gateway from "./index.js";

const origin = "https://sso-staging.domislink.com";

function fixture() {
  return {
    APP_ENV: "staging",
    APP_ORIGIN: origin,
    SSO_ISSUER: origin,
    WEBAUTHN_RP_ID: "sso-staging.domislink.com",
    STAGING_OTP_DELIVERY_ENABLED: "false",
    STAGING_EMAIL_DELIVERY_ENABLED: "false",
    STAGING_SMS_DELIVERY_ENABLED: "false",
    DB: {
      prepare() {
        throw new Error("Unexpected database access");
      }
    }
  };
}

test("gateway exposes executable fetch handler", () => {
  assert.equal(typeof gateway.fetch, "function");
});

for (const channel of ["email", "phone"]) {
  test("actual gateway blocks disabled " + channel + " OTP", async () => {
    const request = new Request(
      origin + "/auth/" + channel + "/start",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Origin": origin
        },
        body: JSON.stringify({})
      }
    );

    const response = await gateway.fetch(
      request,
      fixture(),
      {}
    );

    assert.equal(response.status, 503);
    assert.match(
      response.headers.get("Cache-Control") || "",
      /no-store/
    );
  });
}

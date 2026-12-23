import test from "node:test";
import assert from "node:assert/strict";
import gateway from "./index.js";

const origin = "https://sso-staging.domislink.com";

const env = {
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

const routes = [
  "/auth/email/start",
  "/auth/email/verify",
  "/auth/phone/start",
  "/auth/phone/verify",
  "/forgot-password",
  "/reset-password"
];

function post(path, cookie = "") {
  return new Request(origin + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Origin": origin,
      "Cookie": cookie
    },
    body: JSON.stringify({
      email: "owner@example.test",
      phone: "+2348012345678",
      code: "123456"
    })
  });
}

for (const path of routes) {
  test("missing environment rejects " + path, async () => {
    const config = {...env};
    delete config.APP_ENV;

    const response = await gateway.fetch(
      post(path), config
    );

    assert.equal(response.status, 503);
    assert.equal(
      response.headers.get("Cache-Control"),
      "no-store"
    );
  });
}

for (const path of routes.slice(0, 4)) {
  test("implicit contact linking rejected at " + path, async () => {
    const response = await gateway.fetch(
      post(path, "dl_sso_session=synthetic"),
      env
    );

    assert.equal(response.status, 409);
  });
}

for (const path of [
  "/auth/email/start",
  "/auth/phone/start",
  "/forgot-password"
]) {
  test("disabled delivery rejects valid input at " + path, async () => {
    let networkCalls = 0;
    const originalFetch = globalThis.fetch;

    globalThis.fetch = async () => {
      networkCalls++;
      throw new Error("Unexpected provider request");
    };

    try {
      const response = await gateway.fetch(
        post(path), env
      );

      assert.equal(response.status, 503);
      assert.equal(networkCalls, 0);
      assert.equal(
        response.headers.get("Cache-Control"),
        "no-store"
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
}


test("identity interface disables implicit contact changes", async () => {
  const response = await gateway.fetch(
    new Request(origin + "/identity"),
    env
  );

  assert.equal(response.status, 200);

  const html = await response.text();

  const button = html.match(
    /<button\b[^>]*\bid="linkContact"[^>]*>/
  );

  assert.ok(button);
  assert.match(button[0], /\bdisabled\b/);
});

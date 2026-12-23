import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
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

async function get(path) {
  return gateway.fetch(
    new Request(origin + path),
    env,
    {}
  );
}

for (const path of ["/", "/install", "/account", "/identity"]) {
  test("identity interface renders at " + path, async () => {
    const response = await get(path);

    assert.equal(response.status, 200);

    assert.match(
      response.headers.get("Content-Type") || "",
      /text\/html/
    );

    const html = await response.text();

    assert.match(html, /DomisLink Identity/);
    assert.match(html, /manifest\.webmanifest/);
    assert.match(html, /id="emailStart"/);
    assert.match(html, /id="passkeyLogin"/);
  });
}

test("actual rendered identity scripts compile", async () => {
  const response = await get("/identity");
  const html = await response.text();

  const scripts = [
    ...html.matchAll(
      /<script\b[^>]*>([\s\S]*?)<\/script>/gi
    )
  ];

  assert.ok(scripts.length > 0);

  for (const [index, script] of scripts.entries()) {
    new vm.Script(script[1], {
      filename: "identity-browser-" + index + ".js"
    });
  }
});

test("identity manifest is valid JSON", async () => {
  const response = await get("/manifest.webmanifest");

  assert.equal(response.status, 200);

  const manifest = await response.json();

  assert.match(manifest.name, /DomisLink/);
  assert.ok(manifest.start_url);
  assert.ok(manifest.display);
  assert.ok(manifest.icons?.length);
});

test("service worker is served and compiles", async () => {
  const response = await get("/sw.js");

  assert.equal(response.status, 200);

  const script = await response.text();

  new vm.Script(script, {
    filename: "identity-service-worker.js"
  });
});

test("anonymous session is rejected", async () => {
  const response = await get("/auth/session");

  assert.equal(response.status, 401);
  assert.equal(
    (await response.json()).authenticated,
    false
  );
});

test("password login offers identity alternative", async () => {
  const response = await get(
    "/login?return_to=" +
    encodeURIComponent("/oauth/authorize?client_id=test")
  );

  assert.equal(response.status, 200);

  const html = await response.text();

  assert.match(html, /\/identity\?return_to=/);
  assert.match(html, /\/forgot-password/);
});

test("identity PWA exposes password recovery", async () => {
  const response = await get("/identity");
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.match(html, /href="\/forgot-password"/);
});

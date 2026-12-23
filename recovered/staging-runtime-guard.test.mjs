import test from "node:test";
import assert from "node:assert/strict";
import {
  identityRuntimeAllowed
} from "./staging-runtime-guard.mjs";

const origin = "https://sso-staging.domislink.com";

const env = {
  APP_ENV: "staging",
  APP_ORIGIN: origin,
  SSO_ISSUER: origin,
  WEBAUTHN_RP_ID: "sso-staging.domislink.com"
};

const request = new Request(origin + "/auth/email/start");

test("exact staging configuration accepted", () => {
  assert.equal(identityRuntimeAllowed(request, env), true);
});

for (const key of Object.keys(env)) {
  test("missing " + key + " fails closed", () => {
    const copy = {...env};
    delete copy[key];
    assert.equal(
      identityRuntimeAllowed(request, copy),
      false
    );
  });

  test("incorrect " + key + " fails closed", () => {
    assert.equal(
      identityRuntimeAllowed(request, {
        ...env,
        [key]: "incorrect"
      }),
      false
    );
  });
}

test("staging cannot use production origin", () => {
  assert.equal(
    identityRuntimeAllowed(
      new Request("https://sso.domislink.com"),
      env
    ),
    false
  );
});

test("unapproved workers.dev origin rejected", () => {
  assert.equal(
    identityRuntimeAllowed(
      new Request("https://example.workers.dev"),
      env
    ),
    false
  );
});

test("canonical production remains supported", () => {
  assert.equal(
    identityRuntimeAllowed(
      new Request("https://sso.domislink.com"),
      {}
    ),
    true
  );
});

test("unknown environment rejected", () => {
  assert.equal(
    identityRuntimeAllowed(
      new Request("https://sso.domislink.com"),
      { APP_ENV: "unknown" }
    ),
    false
  );
});

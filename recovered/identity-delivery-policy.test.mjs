import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  assertIdentityDeliveryAllowed as gate
} from "./identity-delivery-policy.mjs";

test("staging delivery disabled by default", () => {
  for (const channel of ["email", "phone"]) {
    assert.throws(() => gate({
      APP_ENV: "staging"
    }, channel), /identity_delivery_disabled/);
  }
});

test("master approval alone cannot enable delivery", () => {
  for (const channel of ["email", "phone"]) {
    assert.throws(() => gate({
      APP_ENV: "staging",
      STAGING_OTP_DELIVERY_ENABLED: "true"
    }, channel), /identity_channel_disabled/);
  }
});

test("email approval cannot enable SMS", () => {
  const env = {
    APP_ENV: "staging",
    STAGING_OTP_DELIVERY_ENABLED: "true",
    STAGING_EMAIL_DELIVERY_ENABLED: "true"
  };

  assert.doesNotThrow(() => gate(env, "email"));
  assert.throws(() => gate(env, "phone"));
});

test("SMS approval cannot enable email", () => {
  const env = {
    APP_ENV: "staging",
    STAGING_OTP_DELIVERY_ENABLED: "true",
    STAGING_SMS_DELIVERY_ENABLED: "true"
  };

  assert.doesNotThrow(() => gate(env, "phone"));
  assert.throws(() => gate(env, "email"));
});

test("channel approval cannot bypass master gate", () => {
  assert.throws(() => gate({
    APP_ENV: "staging",
    STAGING_EMAIL_DELIVERY_ENABLED: "true"
  }, "email"));
});

test("production behavior remains unchanged", () => {
  assert.doesNotThrow(() =>
    gate({ APP_ENV: "production" }, "email"));

  assert.doesNotThrow(() =>
    gate({ APP_ENV: "production" }, "phone"));
});

test("invalid channel rejected", () => {
  assert.throws(() => gate({}, "unknown"));
});

test("both identity delivery adapters invoke the gate", () => {
  const source = readFileSync(
    new URL("./index.js", import.meta.url), "utf8"
  );

  assert.match(source,
    /async function sendEmailOtp\(env, email, code, challengeId, template\) \{\s*assertIdentityDeliveryAllowed\(env, "email"\)/);

  assert.match(source,
    /async function sendPhoneOtp\(env, phone, code\) \{\s*assertIdentityDeliveryAllowed\(env, "phone"\)/);

  assert.match(source, /send:\s*sendEmailOtp/);
});

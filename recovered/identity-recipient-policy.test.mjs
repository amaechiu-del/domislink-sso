import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  assertIdentityRecipientAllowed as gate
} from "./identity-delivery-policy.mjs";

const env = {
  APP_ENV: "staging",
  STAGING_OTP_DELIVERY_ENABLED: "true",
  STAGING_EMAIL_DELIVERY_ENABLED: "true",
  STAGING_SMS_DELIVERY_ENABLED: "false",
  STAGING_EMAIL_ALLOWED_RECIPIENTS:
    '["owner@example.test"]'
};

test("approved recipient accepted", () => {
  assert.doesNotThrow(() =>
    gate(env, "email", "owner@example.test"));
});

test("email matching is case insensitive", () => {
  assert.doesNotThrow(() =>
    gate(env, "email", "OWNER@example.test"));
});

test("foreign recipient rejected", () => {
  assert.throws(() =>
    gate(env, "email", "foreign@example.test"));
});

test("missing recipient policy fails closed", () => {
  assert.throws(() => gate({
    ...env, STAGING_EMAIL_ALLOWED_RECIPIENTS: ""
  }, "email", "owner@example.test"));
});

test("wildcard recipient rejected", () => {
  assert.throws(() => gate({
    ...env, STAGING_EMAIL_ALLOWED_RECIPIENTS: '["*"]'
  }, "email", "owner@example.test"));
});

test("malformed policy rejected", () => {
  assert.throws(() => gate({
    ...env, STAGING_EMAIL_ALLOWED_RECIPIENTS: "invalid"
  }, "email", "owner@example.test"));
});

test("disabled SMS cannot bypass recipient policy", () => {
  assert.throws(() => gate({
    ...env,
    STAGING_SMS_ALLOWED_RECIPIENTS: '["+12025550123"]'
  }, "phone", "+12025550123"));
});

test("production behavior preserved", () => {
  assert.doesNotThrow(() => gate({
    APP_ENV: "production"
  }, "email", "user@example.test"));
});

test("both delivery adapters enforce recipient policy", () => {
  const source = readFileSync(
    new URL("./index.js", import.meta.url), "utf8"
  );

  assert.match(source,
    /assertIdentityRecipientAllowed\(env, "email", email\)/);

  assert.match(source,
    /assertIdentityRecipientAllowed\(env, "phone", phone\)/);
});

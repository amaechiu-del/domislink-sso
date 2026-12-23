import test from "node:test";
import assert from "node:assert/strict";
import {
  submitIdentityEmail
} from "./identity-email-delivery.mjs";

const env = {
  APP_ENV: "staging",
  STAGING_OTP_DELIVERY_ENABLED: "true",
  STAGING_EMAIL_DELIVERY_ENABLED: "true",
  STAGING_EMAIL_ALLOWED_RECIPIENTS:
    '["owner@example.test"]',
  STAGING_EMAIL_DAILY_LIMIT: "10"
};

const message = {
  recipient: "owner@example.test",
  code: "123456",
  challengeId: "challenge_1234567890",
  template: "identity_verification"
};

test("identity delivery uses server-owned policy", async () => {
  await submitIdentityEmail(
    env, message,
    async (e, identity, request, policy, render) => {
      assert.equal(identity.client_id,
        "domislink-identity-staging");
      assert.equal(identity.scope, "email:send");
      assert.equal(policy.daily_limit, 10);
      assert.equal(policy.recipient_limit, 5);
      assert.equal(request.idempotency_key,
        message.challengeId);
      const content = await render(request.template);
      assert.match(content.text, /123456/);
    }
  );
});

test("recovery shares the identity delivery budget", async () => {
  await submitIdentityEmail(
    env,
    {...message, template: "password_recovery"},
    async (e, identity, request, policy) => {
      assert.equal(identity.client_id,
        "domislink-identity-staging");
      assert.equal(policy.daily_limit, 10);
      assert.equal(request.template, "password_recovery");
    }
  );
});

test("invalid quotas fail before submission", async () => {
  for (const value of [undefined, "", "0", "11", "100", "1.5"]) {
    await assert.rejects(
      submitIdentityEmail(
        {...env, STAGING_EMAIL_DAILY_LIMIT: value},
        message,
        async () => assert.fail("Unexpected submission")
      ),
      /identity_quota_unconfigured/
    );
  }
});

test("foreign recipient cannot reach provider", async () => {
  await assert.rejects(
    submitIdentityEmail(
      env,
      {...message, recipient: "foreign@example.test"},
      async () => assert.fail("Unexpected submission")
    )
  );
});

test("disabled delivery cannot reach provider", async () => {
  await assert.rejects(
    submitIdentityEmail(
      {...env, STAGING_EMAIL_DELIVERY_ENABLED: "false"},
      message,
      async () => assert.fail("Unexpected submission")
    )
  );
});

test("invalid challenges fail before submission", async () => {
  await assert.rejects(
    submitIdentityEmail(
      env, {...message, code: "invalid"},
      async () => assert.fail("Unexpected submission")
    )
  );
});

test("unapproved template rejected", async () => {
  await assert.rejects(
    submitIdentityEmail(
      env, {...message, template: "advertisement"},
      async () => assert.fail("Unexpected submission")
    )
  );
});

test("production cannot invoke staging adapter", async () => {
  await assert.rejects(
    submitIdentityEmail(
      {...env, APP_ENV: "production"},
      message,
      async () => assert.fail("Unexpected submission")
    )
  );
});

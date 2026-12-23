import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { submitIdentityEmail } from "./identity-email-delivery.mjs";
import { reserveAndSubmit } from "./email-reservation.mjs";

function fixture(limit = "2") {
  const db = new DatabaseSync(":memory:");

  db.exec("PRAGMA foreign_keys=ON");

  for (const file of [
    "email-schema-candidate.sql",
    "email-receipts-candidate.sql"
  ]) {
    db.exec(readFileSync(new URL(file, import.meta.url), "utf8"));
  }

  const DB = {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            async run() {
              return {
                meta: {
                  changes: Number(db.prepare(sql).run(...args).changes)
                }
              };
            },
            async first() {
              return db.prepare(sql).get(...args) ?? null;
            }
          };
        }
      };
    }
  };

  const env = {
    DB,
    APP_ENV: "staging",
    STAGING_OTP_DELIVERY_ENABLED: "true",
    STAGING_EMAIL_DELIVERY_ENABLED: "true",
    STAGING_SMS_DELIVERY_ENABLED: "false",
    STAGING_EMAIL_ALLOWED_RECIPIENTS:
      '["owner@example.test","second@example.test"]',
    STAGING_EMAIL_DAILY_LIMIT: limit,
    EMAIL_HMAC_SECRET: "local-test-secret-not-for-production-123",
    RESEND_API_KEY: "re_test_only"
  };

  let calls = 0;

  const provider = async () => {
    calls++;
    return Response.json({ id: crypto.randomUUID() });
  };

  const send = (overrides = {}, fetcher = provider) =>
    submitIdentityEmail(
      env,
      {
        recipient: "owner@example.test",
        code: "123456",
        challengeId: "challenge_1234567890",
        template: "identity_verification",
        ...overrides
      },
      (...args) => reserveAndSubmit(...args, fetcher)
    );

  return { db, env, send, calls: () => calls };
}

test("real identity reservation persists accepted receipt", async () => {
  const f = fixture();
  const result = await f.send();

  assert.equal(result.status, "accepted");
  assert.equal(f.calls(), 1);
  assert.equal(f.db.prepare(
    "SELECT COUNT(*) n FROM central_email_receipts"
  ).get().n, 1);

  f.db.close();
});

test("verification and recovery share actual daily quota", async () => {
  const f = fixture("1");

  await f.send();

  await assert.rejects(f.send({
    recipient: "second@example.test",
    template: "password_recovery",
    challengeId: "recovery_12345678901"
  }), /email_application_quota/);

  assert.equal(f.calls(), 1);
  f.db.close();
});

test("concurrent identical identity requests submit once", async () => {
  const f = fixture();
  const results = await Promise.all([f.send(), f.send()]);

  assert.equal(f.calls(), 1);
  assert.equal(results.filter(
    r => r.status === "accepted"
  ).length, 1);

  f.db.close();
});

test("missing HMAC secret prevents provider submission", async () => {
  const f = fixture();
  delete f.env.EMAIL_HMAC_SECRET;

  await assert.rejects(f.send(), /email_policy_unconfigured/);
  assert.equal(f.calls(), 0);
  f.db.close();
});

test("uncertain submission is not automatically repeated", async () => {
  const f = fixture();

  const first = await f.send({}, async () => {
    throw new Error("network");
  });

  assert.equal(first.status, "uncertain");

  const second = await f.send();
  assert.equal(second.status, "already_reserved");
  assert.equal(f.calls(), 0);

  f.db.close();
});

test("missing reservation schema prevents submission", async () => {
  const f = fixture();
  f.db.exec("DROP VIEW central_email_health");
  f.db.exec("DROP VIEW central_email_interrupted");
  f.db.exec("DROP TABLE central_email_receipts");
  f.db.exec("DROP TABLE central_email_audit");
  f.db.exec("DROP TABLE central_email_requests");

  await assert.rejects(f.send());
  assert.equal(f.calls(), 0);

  f.db.close();
});

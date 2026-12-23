import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const worker = readFileSync(
  new URL("./index.js", import.meta.url), "utf8"
);

const recovery = readFileSync(
  new URL("../recovery.ts", import.meta.url), "utf8"
);

test("staging email adapter is imported", () => {
  assert.match(worker,
    /import\s*\{\s*submitIdentityEmail\s*\}/);
});

test("verification passes original challenge identifier", () => {
  assert.match(worker,
    /sendEmailOtp\(env, destination, code, id, "identity_verification"\)/);
});

test("recovery passes original challenge identifier", () => {
  assert.match(recovery,
    /view\.send\(env,email,code,id,"password_recovery"\)/);
});

test("staging requires accepted provider submission", () => {
  assert.match(worker,
    /result\?\.status\s*!==\s*"accepted"/);
});

test("recipient gate precedes durable submission", () => {
  const start = worker.indexOf(
    "async function sendEmailOtp("
  );

  assert.ok(start >= 0);

  const end = worker.indexOf(
    '__name(sendEmailOtp', start
  );

  assert.ok(end > start);

  const body = worker.slice(start, end);

  const gate = body.indexOf(
    'assertIdentityRecipientAllowed(env, "email", email)'
  );

  const submit = body.indexOf(
    "await submitIdentityEmail("
  );

  assert.ok(gate >= 0);
  assert.ok(submit > gate);
});

test("recovery retains failed-delivery challenge consumption", () => {
  assert.match(recovery,
    /catch\s*\{\s*await env\.DB\.prepare\('UPDATE sso_verification_challenges SET consumed_at=/);
});

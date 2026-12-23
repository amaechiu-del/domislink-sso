import {
  assertIdentityRecipientAllowed
} from "./identity-delivery-policy.mjs";

import {
  reserveAndSubmit
} from "./email-reservation.mjs";

export async function submitIdentityEmail(
  env,
  message,
  submit = reserveAndSubmit
) {
  if (env.APP_ENV !== "staging") {
    throw new Error("identity_staging_adapter_only");
  }

  assertIdentityRecipientAllowed(
    env, "email", message?.recipient
  );

  if (
    typeof message.code !== "string" ||
    !/^\d{6}$/.test(message.code) ||
    typeof message.challengeId !== "string" ||
    !/^[A-Za-z0-9_-]{16,80}$/.test(message.challengeId)
  ) {
    throw new Error("identity_invalid_challenge");
  }

  const templates = [
    "identity_verification",
    "password_recovery"
  ];

  if (!templates.includes(message.template)) {
    throw new Error("identity_invalid_template");
  }

  const configured = env.STAGING_EMAIL_DAILY_LIMIT;

  if (
    typeof configured !== "string" ||
    !/^(?:[1-9]|10)$/.test(configured)
  ) {
    throw new Error("identity_quota_unconfigured");
  }

  const limit = Number(configured);

  const identity = {
    token_use: "service",
    client_id: "domislink-identity-staging",
    scope: "email:send"
  };

  const policy = {
    client_id: identity.client_id,
    enabled: true,
    templates,
    daily_limit: limit,
    recipient_limit: Math.min(limit, 5)
  };

  const request = {
    template: message.template,
    recipient: message.recipient.toLowerCase(),
    idempotency_key: message.challengeId
  };

  return submit(
    env,
    identity,
    request,
    policy,
    async template => ({
      subject: template === "password_recovery"
        ? "DomisLink password recovery"
        : "DomisLink verification code",
      text: "Your DomisLink verification code is " +
        message.code +
        ". It expires in 10 minutes. " +
        "Do not share this code."
    })
  );
}

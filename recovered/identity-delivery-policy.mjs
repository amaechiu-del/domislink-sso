export function assertIdentityDeliveryAllowed(env, channel) {
  if (channel !== "email" && channel !== "phone") {
    throw new Error("identity_delivery_invalid_channel");
  }

  if (env.APP_ENV !== "staging") return;

  if (env.STAGING_OTP_DELIVERY_ENABLED !== "true") {
    throw new Error("identity_delivery_disabled");
  }

  const flag = channel === "email"
    ? env.STAGING_EMAIL_DELIVERY_ENABLED
    : env.STAGING_SMS_DELIVERY_ENABLED;

  if (flag !== "true") {
    throw new Error("identity_channel_disabled");
  }
}

export function assertIdentityRecipientAllowed(env, channel, recipient) {
  assertIdentityDeliveryAllowed(env, channel);

  if (env.APP_ENV !== "staging") return;

  const configured = channel === "email"
    ? env.STAGING_EMAIL_ALLOWED_RECIPIENTS
    : env.STAGING_SMS_ALLOWED_RECIPIENTS;

  let allowed;

  try {
    allowed = JSON.parse(configured || "[]");
  } catch {
    throw new Error("identity_recipient_policy_invalid");
  }

  const valid = value =>
    typeof value === "string" &&
    (channel === "email"
      ? value.length <= 254 &&
        /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(value)
      : /^\+[1-9]\d{7,14}$/.test(value));

  if (!Array.isArray(allowed) ||
      allowed.length < 1 ||
      allowed.length > 20 ||
      !allowed.every(valid)) {
    throw new Error("identity_recipient_policy_invalid");
  }

  if (!valid(recipient)) {
    throw new Error("identity_recipient_invalid");
  }

  const normalize = value =>
    channel === "email" ? value.toLowerCase() : value;

  if (!allowed.some(value =>
      normalize(value) === normalize(recipient))) {
    throw new Error("identity_recipient_forbidden");
  }
}

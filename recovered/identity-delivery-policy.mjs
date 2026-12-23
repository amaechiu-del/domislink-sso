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

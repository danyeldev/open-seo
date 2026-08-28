import type { JWTPayload } from "jose";

export type AccessIdentity = {
  userId: string;
  userEmail: string;
};

function nonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function serviceTokenLabel(commonName: string): string {
  const sanitized = commonName
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return sanitized || "token";
}

/**
 * Map a verified Cloudflare Access JWT to an app user.
 * Human tokens carry `sub` + `email`. Service tokens have an empty `sub` and
 * `common_name` equal to CF-Access-Client-Id
 * (Cloudflare application-token docs).
 */
export function identityFromAccessPayload(
  payload: JWTPayload,
): AccessIdentity | null {
  const userId = nonEmptyString(payload.sub);
  const userEmail = nonEmptyString(payload.email);
  if (userId && userEmail) {
    return { userId, userEmail };
  }

  const commonName = nonEmptyString(payload.common_name);
  if (!commonName) {
    return null;
  }

  const label = serviceTokenLabel(commonName);
  return {
    userId: `cf-access-svc:${label}`,
    userEmail: `${label}@access.service`,
  };
}

import { describe, expect, it } from "vitest";
import { identityFromAccessPayload } from "./accessIdentity";

describe("identityFromAccessPayload", () => {
  it("maps a human Access JWT with sub and email", () => {
    expect(
      identityFromAccessPayload({
        sub: "cf-user-1",
        email: "person@example.com",
      }),
    ).toEqual({
      userId: "cf-user-1",
      userEmail: "person@example.com",
    });
  });

  it("maps a service-token JWT (empty sub, common_name = client id)", () => {
    expect(
      identityFromAccessPayload({
        sub: "",
        common_name: "18ad46e90d61d03276aecc19ff8890e8.access",
      }),
    ).toEqual({
      userId: "cf-access-svc:18ad46e90d61d03276aecc19ff8890e8.access",
      userEmail: "18ad46e90d61d03276aecc19ff8890e8.access@access.service",
    });
  });

  it("treats whitespace-only sub/email as missing", () => {
    expect(
      identityFromAccessPayload({
        sub: "   ",
        email: " ",
        common_name: "svc-token.access",
      }),
    ).toEqual({
      userId: "cf-access-svc:svc-token.access",
      userEmail: "svc-token.access@access.service",
    });
  });

  it("returns null when there is no identity to map", () => {
    expect(identityFromAccessPayload({ sub: "" })).toBeNull();
    expect(identityFromAccessPayload({})).toBeNull();
  });

  it("sanitizes common_name for the synthetic user record", () => {
    expect(
      identityFromAccessPayload({
        common_name: "ari openseo/token",
      }),
    ).toEqual({
      userId: "cf-access-svc:ari-openseo-token",
      userEmail: "ari-openseo-token@access.service",
    });
  });
});

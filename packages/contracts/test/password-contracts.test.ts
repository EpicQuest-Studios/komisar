import { describe, expect, it } from "vitest";
import {
  ACR_EMAIL,
  ACR_PASSWORD,
  ErrorCodeSchema,
  GroupCreateRequestSchema,
  IdTokenClaimsSchema,
  InlineEmailLoginConfirmRequestSchema,
  InlineEmailLoginStartRequestSchema,
  InlinePasswordRegisterRequestSchema,
  PasswordResetConfirmRequestSchema,
  RbacNameSchema,
  RoleCreateRequestSchema,
  UserRolesResponseSchema,
} from "../src/index.js";

const base = {
  redirect_uri: "http://localhost:4000/callback",
  code_challenge: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOQR",
  password: "correct horse battery staple",
};

describe("password and email contracts", () => {
  it("defines the password and email ACRs plus required error codes", () => {
    expect(ACR_PASSWORD).toBe("urn:komisar:acr:password");
    expect(ACR_EMAIL).toBe("urn:komisar:acr:email");
    for (const code of [
      "invalid_credentials",
      "email_not_verified",
      "username_taken",
      "email_taken",
      "password_too_weak",
      "feature_disabled",
    ]) {
      expect(ErrorCodeSchema.safeParse(code).success).toBe(true);
    }
  });

  it("requires username or email at registration and accepts both", () => {
    expect(InlinePasswordRegisterRequestSchema.safeParse(base).success).toBe(false);
    expect(InlinePasswordRegisterRequestSchema.safeParse({ ...base, username: "alice" }).success).toBe(true);
    expect(InlinePasswordRegisterRequestSchema.safeParse({ ...base, email: "a@example.com" }).success).toBe(true);
    expect(InlinePasswordRegisterRequestSchema.safeParse({
      ...base,
      username: "alice",
      email: "a@example.com",
    }).success).toBe(true);
  });

  it("enforces canonical username shape and reset token bounds", () => {
    expect(InlinePasswordRegisterRequestSchema.safeParse({ ...base, username: "UPPER" }).success).toBe(false);
    expect(InlinePasswordRegisterRequestSchema.safeParse({ ...base, username: "valid_name-1" }).success).toBe(true);
    expect(PasswordResetConfirmRequestSchema.safeParse({
      email: "a@example.com",
      token: "prt_token",
      password: "correct horse battery staple",
    }).success).toBe(true);
  });

  it("defines passwordless email login start and confirm contracts", () => {
    const start = {
      email: "person@example.com",
      redirect_uri: base.redirect_uri,
      code_challenge: base.code_challenge,
      state: "state",
      nonce: "nonce",
    };
    expect(InlineEmailLoginStartRequestSchema.safeParse(start).success).toBe(true);
    expect(InlineEmailLoginStartRequestSchema.safeParse({ ...start, email: undefined }).success).toBe(false);
    expect(InlineEmailLoginConfirmRequestSchema.safeParse({
      token: "eml_token",
      redirect_uri: base.redirect_uri,
      code_challenge: base.code_challenge,
    }).success).toBe(true);
    expect(InlineEmailLoginConfirmRequestSchema.safeParse({
      redirect_uri: base.redirect_uri,
      code_challenge: base.code_challenge,
    }).success).toBe(false);
  });
});


describe("RBAC contracts", () => {
  it("enforces canonical role and group slugs", () => {
    for (const valid of ["a", "admin", "billing:read", "team.one_two-three", "0abc"]) {
      expect(RbacNameSchema.safeParse(valid).success).toBe(true);
      expect(RoleCreateRequestSchema.safeParse({ name: valid }).success).toBe(true);
      expect(GroupCreateRequestSchema.safeParse({ name: valid }).success).toBe(true);
    }
    for (const invalid of ["", "Admin", "-admin", ".admin", "bad name", "bad/slash", "a".repeat(65)]) {
      expect(RbacNameSchema.safeParse(invalid).success).toBe(false);
      expect(RoleCreateRequestSchema.safeParse({ name: invalid }).success).toBe(false);
      expect(GroupCreateRequestSchema.safeParse({ name: invalid }).success).toBe(false);
    }
  });

  it("types user role inventories and optional id_token roles/groups claims", () => {
    expect(UserRolesResponseSchema.safeParse({
      sub: "subject",
      roles: ["admin", "editor"],
      directRoles: ["editor"],
    }).success).toBe(true);
    expect(UserRolesResponseSchema.safeParse({
      sub: "subject",
      roles: ["Admin"],
      directRoles: [],
    }).success).toBe(false);

    const baseClaims = {
      iss: "http://localhost:3000",
      aud: "default",
      sub: "subject",
      jti: "018f0000-0000-7000-8000-000000000000",
      iat: 1,
      exp: 2,
      auth_time: 1,
      acr: "urn:komisar:acr:passkey",
      rid: "018f0000-0000-7000-8000-000000000001",
    };
    expect(IdTokenClaimsSchema.safeParse(baseClaims).success).toBe(true);
    const parsed = IdTokenClaimsSchema.parse({
      ...baseClaims,
      roles: ["admin", "editor"],
      groups: ["engineering"],
    });
    expect(parsed.roles).toEqual(["admin", "editor"]);
    expect(parsed.groups).toEqual(["engineering"]);
  });
});

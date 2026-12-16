import type { IdentitySettings } from "@/db/schema";
import { IDENTITY_KINDS, type IdentityKind } from "@/lib/engine/types";
import { inScope, type Scope } from "@/lib/scope";
import { decidesRoute } from "@/scanner-images/egress-proxy/routing-names";

/** Turns what a person typed into the identity form into an identity, or into per-field messages. Pure. */

export const MAX_IDENTITIES = 5;

export interface IdentityInput {
  label: string;
  role: string;
  kind: string;
  username: string;
  /** Empty when editing and keeping the saved one. */
  secret: string;
  headerName: string;
  loginPath: string;
  usernameField: string;
  passwordField: string;
  tokenField: string;
  /** The account asks for a code from an authenticator app. */
  otp: boolean;
  /** Empty when editing and keeping the saved one. */
  otpSecret: string;
  otpField: string;
  otpPath: string;
  checkPath: string;
  checkText: string;
  /** One path prefix per line. */
  avoidPaths: string;
  /** Empty: signing out is not tested. */
  logoutPath: string;
  logoutMethod: string;
  /** One per line. */
  markers: string;
  enabled: boolean;
  testAccount: boolean;
}

export interface IdentityValues {
  label: string;
  role: string;
  kind: IdentityKind;
  settings: IdentitySettings;
  /** Null: keep the saved credential. */
  secret: string | null;
  /** Null: no two-factor codes. `keep`: the saved setup key stays. */
  otpSecret: string | "keep" | null;
  enabled: boolean;
}

export type IdentityValidation = { ok: true; value: IdentityValues } | { ok: false; fieldErrors: Record<string, string> };

export const TEST_ACCOUNT_CONFIRMATION = "This is a dedicated test account. It belongs to no real person, and holds no real person's data.";

export const KIND_INFO: Record<IdentityKind, { label: string; secretLabel: string; hint: string }> = {
  form: { label: "Sign-in form", secretLabel: "Password", hint: "Opens the sign-in page, fills in its form and sends it, hidden fields included." },
  json: { label: "JSON sign-in", secretLabel: "Password", hint: "Posts the username and password as JSON, and keeps the cookie or the token that comes back." },
  browser: { label: "By hand, in a browser window", secretLabel: "", hint: "For a CAPTCHA, single sign-on, or anything else a person has to do. You sign in yourself in a window Qaphela opens, and it keeps that session. It cannot be renewed when it expires." },
  header: { label: "Token in a header", secretLabel: "Header value", hint: "Sends a fixed header with every request. It cannot be renewed when it expires." },
  cookie: { label: "Session cookie", secretLabel: "Cookie", hint: "Uses a session you copied from a browser. It cannot be renewed when it expires." },
};

/** What is saved for a sign-in by hand until somebody has done it. */
const NO_SESSION = "{}";

/** Headers that decide where a request goes or how it is framed, and the ones other kinds own. */
const RESERVED_HEADERS = /^(host|content-length|content-type|transfer-encoding|connection|upgrade|te|trailer|cookie|proxy-.*)$/i;
const LOCAL = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/** True when a credential for this address would cross a network unencrypted. */
export function sendsInClear(baseUrl: string): boolean {
  const url = new URL(baseUrl);
  return url.protocol === "http:" && !LOCAL.has(url.hostname);
}

/** `saved`: the identity being edited has a credential that can be kept, for this kind and this origin. */
export function validateIdentity(input: IdentityInput, target: { baseUrl: string; scope: Scope }, saved: { kind: IdentityKind; origin: string; otpSecret?: string | null } | null): IdentityValidation {
  const errors: Record<string, string> = {};
  const text = (value: string) => value.trim();
  const origin = new URL(target.baseUrl).origin;

  const label = text(input.label);
  if (label.length === 0) errors.label = "Give it a label, for example user A.";
  else if (label.length > 40 || /[\p{Cc}]/u.test(label)) errors.label = "Use at most 40 characters, on one line.";
  const role = text(input.role);
  if (role.length === 0) errors.role = "Say what this account may do, for example user or admin.";
  else if (role.length > 40 || /[\p{Cc}]/u.test(role)) errors.role = "Use at most 40 characters, on one line.";

  const kind = input.kind as IdentityKind;
  if (!IDENTITY_KINDS.includes(kind)) return { ok: false, fieldErrors: { ...errors, kind: "Choose how it signs in." } };
  const signsIn = kind === "form" || kind === "json";

  const path = (field: "loginPath" | "checkPath" | "otpPath" | "logoutPath", what: string): string => {
    const value = text(input[field]);
    if (!value.startsWith("/") || value.startsWith("//") || /[\s#\\]/.test(value) || value.length > 500) errors[field] = `Enter ${what} as a path, starting with /.`;
    else if (!inScope(target.scope, origin + value).allowed) errors[field] = "This path is outside the target's scope, so the scan may not open it.";
    return value;
  };
  const checkPath = path("checkPath", "an address only a signed-in user can open,");
  const settings: IdentitySettings = { checkPath };
  const checkText = text(input.checkText);
  if (checkText.length > 200) errors.checkText = "Use at most 200 characters.";
  else if (checkText) settings.checkText = checkText;

  const avoid = input.avoidPaths.split(/[\n,]/).map(text).filter((p) => p.length > 0);
  const badAvoid = avoid.find((p) => !p.startsWith("/") || p === "/" || /[\s?#]/.test(p));
  if (badAvoid) errors.avoidPaths = `"${badAvoid.slice(0, 60)}" is not a path prefix. Each one starts with / and is more than that.`;
  else if (avoid.length > 20) errors.avoidPaths = "Use at most 20 paths.";
  else if (avoid.length > 0) settings.avoidPaths = [...new Set(avoid)];

  const markers = [...new Set(input.markers.split("\n").map(text).filter((m) => m.length > 0))];
  const username = text(input.username).toLowerCase();
  if (markers.some((m) => m.length < 8)) errors.markers = "Use at least 8 characters for each, so it cannot turn up somewhere by chance.";
  else if (markers.some((m) => m.length > 200 || /[\p{Cc}]/u.test(m))) errors.markers = "Use at most 200 characters for each.";
  else if (markers.length > 5) errors.markers = "Use at most 5 texts.";
  else if (markers.some((m) => signsIn && (username.includes(m.toLowerCase()) || m.toLowerCase() === username))) errors.markers = "The sign-in name is often shown to others. Use a text from the account's own records.";
  else if (markers.some((m) => input.secret.length > 0 && (m.includes(input.secret) || input.secret.includes(m)))) errors.markers = "Never a credential: this text is shown in evidence.";
  else if (markers.length > 0) settings.markers = markers;

  let otpSecret: string | null = null;
  if (signsIn || kind === "browser") settings.loginPath = path("loginPath", "the sign-in address");
  if (signsIn && text(input.logoutPath)) {
    settings.logoutPath = path("logoutPath", "the sign-out address");
    settings.logoutMethod = input.logoutMethod === "POST" ? "POST" : "GET";
    if (settings.logoutPath === checkPath) errors.logoutPath = "This is the signed-in check. Enter the address that signs out.";
  }
  if (signsIn) {
    settings.username = text(input.username);
    if (settings.username.length === 0 || settings.username.length > 200) errors.username = "Enter the username or email it signs in with.";
    for (const field of ["usernameField", "passwordField"] as const) {
      const value = text(input[field]);
      if (value.length === 0 || value.length > 100) errors[field] = "Enter the field's name, as the sign-in request sends it.";
      settings[field] = value;
    }
    const tokenField = text(input.tokenField);
    if (kind === "json" && tokenField) {
      if (!/^[\w$-]+(\.[\w$-]+){0,9}$/.test(tokenField)) errors.tokenField = "Write it as names joined by dots, for example data.token.";
      settings.tokenField = tokenField;
    }
    if (input.otp) {
      settings.otpField = text(input.otpField);
      if (settings.otpField.length === 0 || settings.otpField.length > 100) errors.otpField = "Enter the name of the field the code goes in.";
      if (kind === "json" && text(input.otpPath)) settings.otpPath = path("otpPath", "the address the code is sent to");
      otpSecret = text(input.otpSecret) || (saved?.otpSecret && saved.origin === origin ? "keep" : "");
      if (otpSecret === "") errors.otpSecret = "Enter the setup key: the text the app shows next to the QR code, not a code from the authenticator.";
      else if (/^\d{6,8}$/.test(otpSecret)) errors.otpSecret = "That is a code, which is valid for seconds. Enter the setup key the app shows next to the QR code.";
    }
  }
  if (kind === "header") {
    settings.headerName = text(input.headerName) || "Authorization";
    if (!/^[A-Za-z0-9-]{1,60}$/.test(settings.headerName) || RESERVED_HEADERS.test(settings.headerName) || decidesRoute(settings.headerName)) errors.headerName = "Enter the name of the header that carries the token, for example Authorization.";
  }

  // A password is kept exactly as typed. The others are pasted, and a stray line end would break the request.
  const secret = signsIn ? input.secret : text(input.secret);
  const canKeep = saved !== null && saved.kind === kind && saved.origin === origin;
  if (kind === "browser") {
    // Nothing to type: the session comes from the window.
  } else if (secret.length === 0) {
    if (!canKeep) errors.secret = saved === null ? "Enter the credential." : "Enter the credential again: the saved one was for another address or another way to sign in.";
  } else if (secret.length > 8000) errors.secret = "That is longer than a credential can be.";
  else if (/[\r\n\0]/.test(secret)) errors.secret = "The credential must be on one line.";
  else if (!signsIn && /[^\x20-\x7e]/.test(secret)) errors.secret = "This holds characters that cannot be sent in a header.";
  else if (kind === "cookie" && !/^[^=;\s]+=/.test(secret)) errors.secret = "Paste it as the browser sends it, for example session=abc123.";
  else if (kind === "header" && settings.headerName?.toLowerCase() === "authorization" && !/^\S+ \S/.test(secret)) errors.secret = "Include the scheme, for example Bearer followed by the token.";

  if (!input.testAccount) errors.testAccount = "Tick the box to confirm. Qaphela does not sign in as a real person.";

  if (Object.keys(errors).length > 0) return { ok: false, fieldErrors: errors };
  return { ok: true, value: { label, role, kind, settings, secret: kind === "browser" ? (canKeep ? null : NO_SESSION) : secret.length > 0 ? secret : null, otpSecret, enabled: input.enabled } };
}

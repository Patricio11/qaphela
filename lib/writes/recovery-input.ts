import type { RecoveryConfig, RecoverySend } from "@/scanner-images/egress-proxy/recovery-rules";
import { fieldsOf } from "./input";

/** The recovery settings as their dialog holds them, and back. Pure and free of Node: the browser uses it too. */

export interface RecoveryInput {
  email: string;
  /** Empty: none. */
  second: string;
  /** Empty: not tested. */
  lifetimeMinutes: string;
  /** Empty: ten. */
  wrongCodes: string;
  mailbox: string;
  identityId: string;
  requestPath: string;
  requestType: string;
  requestFields: string;
  resetPath: string;
  resetType: string;
  resetFields: string;
  tokenPlace: string;
  tokenName: string;
}

export const RECOVERY_CONFIRMATION =
  "These accounts exist only for this test. Their passwords may be changed and thrown away, and the application sends its messages to the mailbox above.";

export const EMPTY_RECOVERY: RecoveryInput = {
  email: "",
  second: "",
  lifetimeMinutes: "",
  wrongCodes: "",
  mailbox: "http://localhost:8025",
  identityId: "",
  requestPath: "",
  requestType: "json",
  requestFields: '{\n  "email": "{email}"\n}',
  resetPath: "",
  resetType: "json",
  resetFields: '{\n  "token": "{token}",\n  "password": "{password}"\n}',
  tokenPlace: "query",
  tokenName: "token",
};

export function recoveryInputOf(config: RecoveryConfig, identityId: string | null): RecoveryInput {
  const { request, reset, token } = config;
  return {
    email: config.email,
    second: config.second ?? "",
    lifetimeMinutes: String(config.lifetimeMinutes ?? ""),
    wrongCodes: String(config.wrongCodes ?? ""),
    mailbox: config.mailbox,
    identityId: identityId ?? "",
    requestPath: request.path,
    requestType: request.type,
    requestFields: JSON.stringify(request.fields, null, 2),
    resetPath: reset.path,
    resetType: reset.type,
    resetFields: JSON.stringify(reset.fields, null, 2),
    tokenPlace: token.place,
    tokenName: token.place === "query" ? token.name : "token",
  };
}

/** What a person wrote. Whether it is allowed is for `recoveryProblemOn`. */
export function recoveryOf(input: RecoveryInput, signIn: RecoveryConfig["signIn"]): { ok: true; config: RecoveryConfig } | { ok: false; fieldErrors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const send = (path: string, type: string, text: string, name: string): RecoverySend => {
    const fields = fieldsOf(text);
    if (!fields) errors[name] = 'Enter one JSON object, for example {"email": "{email}"}.';
    // `recoveryProblem` refuses a list or an object.
    return { path: path.trim(), type: type === "form" ? "form" : "json", fields: (fields ?? {}) as RecoverySend["fields"] };
  };
  const request = send(input.requestPath, input.requestType, input.requestFields, "requestFields");
  const reset = send(input.resetPath, input.resetType, input.resetFields, "resetFields");
  if (Object.keys(errors).length > 0) return { ok: false, fieldErrors: errors };
  const token: RecoveryConfig["token"] = input.tokenPlace === "path" || input.tokenPlace === "code" ? { place: input.tokenPlace } : { place: "query", name: input.tokenName.trim() };
  return { ok: true, config: { email: input.email.trim(), ...(input.second.trim() ? { second: input.second.trim() } : {}), ...(input.lifetimeMinutes.trim() ? { lifetimeMinutes: Number(input.lifetimeMinutes) } : {}), ...(input.wrongCodes.trim() ? { wrongCodes: Number(input.wrongCodes) } : {}), mailbox: input.mailbox.trim().replace(/\/$/, ""), request, reset, token, signIn } };
}

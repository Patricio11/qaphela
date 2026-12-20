import type http from "node:http";
import type net from "node:net";
import type tls from "node:tls";

export const OFF_SCOPE_HOST: string;
export const PLANTED_USERS: { alice: string; bob: string };
export interface PlantedState {
  logins: number;
  failedLogins: number;
  logouts: number;
  deletes: number;
  /** Session cookie value to user. */
  sessions: Map<string, string>;
  /** Bearer token to user. */
  tokens: Map<string, string>;
}
/** `git`: the .git folder of a real repository, which is then handed out whole under /.git/. */
export function createPlantedApp(port: number, otherPort?: number, options?: { git?: string }): http.Server & { planted: PlantedState };
export function overTls(app: http.Server, secureContext: tls.SecureContext): net.Server;

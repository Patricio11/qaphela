import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import type { ActiveRules, SourceChange } from "@/scanner-images/egress-proxy/guard";
import { IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, createSender, signInWay, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { ACTIVE_USER, createActiveApp } from "../fixtures/active-app.mjs";
import { testLedger } from "./write-setup";

/**
 * Level 2 on the planted app: every form of its home page is sent as the signed-in identity, as a crawler
 * would, through the real proxy code. What counts is what the app itself saw arrive. Real sockets, no Docker.
 */

const listen = (server: http.Server) => new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
const open: http.Server[] = [];
afterEach(() => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

function send(proxyPort: number, url: string, method = "GET", body = ""): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const headers = { host: new URL(url).host, ...(body ? { "content-type": "application/x-www-form-urlencoded", "content-length": String(Buffer.byteLength(body)) } : {}) };
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method, path: url, headers, agent: false }, (res) => {
      let text = "";
      res.on("data", (chunk) => (text += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: text }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

const PROBE = "<script>alert(1)</script>";

/** Signs in as the test account, reads the home page and sends every form that it has. */
async function sendEveryForm(settings: { activeSignedIn?: boolean; activeDeep?: boolean; activeRules?: ActiveRules; sourceSends?: SourceChange[] }) {
  const app = createActiveApp(0);
  const port = await listen(app);
  const origin = `http://localhost:${port}`;
  const log: ProxyLogEntry[] = [];
  // As the proxy sets up the port of an identity (`addIdentity`): the methods of the profile only with the yes, and else reads.
  const config: ProxyConfig = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: settings.activeSignedIn ? ["GET", "HEAD", "OPTIONS", "POST"] : ["GET", "HEAD", "OPTIONS"], ...settings };
  const identity = { id: "id-erin", label: "erin", origin, kind: "form" as const, loginPath: "/login", usernameField: "username", passwordField: "password", username: ACTIVE_USER.name, secret: ACTIVE_USER.password, checkPath: "/home", checkText: `Signed in as ${ACTIVE_USER.name}` };
  const ledger = testLedger();
  const session = new IdentitySession(identity, createSender(config, identity, (entry) => log.push(entry), undefined, signInWay(identity, testLedger().gate)), () => 0, () => undefined);
  await session.start();
  const proxy = createEgressProxy(config, (entry) => log.push(entry), undefined, { session, gate: ledger.gate });
  const proxyPort = await listen(proxy);
  open.push(app, proxy);

  const home = await send(proxyPort, `${origin}/home`);
  const forms = [...home.body.matchAll(/<form method="post" action="([^"]+)"><input name="([^"]+)"/g)].map((match) => ({ action: match[1] ?? "", field: match[2] ?? "" }));
  const replies = new Map<string, { status: number; body: string }>();
  for (const { action, field } of forms) replies.set(action, await send(proxyPort, origin + action, "POST", `${field}=${encodeURIComponent(PROBE)}`));
  const after = await send(proxyPort, `${origin}/home`);
  const refused = Object.fromEntries(log.filter((entry) => entry.decision === "deny" && entry.method === "POST").map((entry) => [(entry.path ?? "/").split("?")[0] ?? "/", entry.reason ?? ""]));
  return { forms: forms.map((one) => one.action), replies, reached: Object.keys(app.planted.signedInPosts).sort(), refused, written: [...ledger.saved.values()].map((one) => new URL(one.url).pathname).sort(), stillSignedIn: after.body.includes(`Signed in as ${ACTIVE_USER.name}`) };
}

describe("signed-in attack requests on the planted app", () => {
  it("send no form at all without the yes of a person", async () => {
    const run = await sendEveryForm({});
    expect(run.forms).toHaveLength(7);
    expect(run.reached).toEqual([]);
    expect(run.written).toEqual([]);
    expect(run.stillSignedIn).toBe(true);
  });

  it("send the harmless forms with it, find what is planted, write each one down first and leave alone what deletes, pays, messages, changes the account or signs out", async () => {
    const run = await sendEveryForm({ activeSignedIn: true });
    expect(run.reached).toEqual(["/notes/find", "/profile/update"]);
    expect(run.written).toEqual(["/notes/find", "/profile/update"]);
    // The planted flaw is only there for somebody who is signed in and sends the form.
    expect(run.replies.get("/notes/find")?.body).toContain(PROBE);
    expect(run.replies.get("/profile/update")?.body).not.toContain(PROBE);
    expect(Object.keys(run.refused).sort()).toEqual(["/account/delete", "/account/password", "/logout", "/messages/send", "/payments/new"]);
    for (const action of Object.keys(run.refused)) expect(run.replies.get(action)?.status, action).toBe(403);
    expect(run.stillSignedIn).toBe(true);
  });

  it("go by the lists of the target and by what the source says of a form, and never past what signs out or deletes", async () => {
    const run = await sendEveryForm({
      activeSignedIn: true,
      activeRules: { never: ["/profile"], may: ["/payments", "/messages", "/logout", "/account"] },
      sourceSends: [{ route: "/notes/find", why: "mail->send in controllers/NotesController.php" }],
    });
    // Two were opened by name. What by its name deletes, sends or signs out cannot be, whatever the list says.
    // A money or message name is the floor: the may list does not open /payments/new or /messages/send.
    expect(run.reached).toEqual(["/account/password"]);
    expect(run.refused["/notes/find"]).toContain("leaves the application (mail->send");
    expect(run.refused["/profile/update"]).toContain("on the list of this target");
    expect(Object.keys(run.refused).sort()).toEqual(["/account/delete", "/logout", "/messages/send", "/notes/find", "/payments/new", "/profile/update"]);
    expect(run.stillSignedIn).toBe(true);
  });

  it("with the deep switch on, fire the destructive routes of the owner's own system, and never money or a person", async () => {
    const run = await sendEveryForm({ activeSignedIn: true, activeDeep: true });
    // Delete and a password change are fired and written down; money, a message and signing out are not.
    expect(run.reached).toEqual(["/account/delete", "/account/password", "/notes/find", "/profile/update"]);
    expect(run.written).toContain("/account/delete");
    expect(Object.keys(run.refused).sort()).toEqual(["/logout", "/messages/send", "/payments/new"]);
    expect(run.stillSignedIn).toBe(true);
  });
});

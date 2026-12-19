import http from "node:http";
import type { AddressInfo } from "node:net";
import type { Subject } from "@/lib/engine/access";
import type { WriteInput } from "@/lib/engine/write-tests";
import { createCanary } from "@/lib/writes/canaries";
import { IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, createSender, signInWay, createWriter, DENIED_HEADER, type EgressServer, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { type ChangeCheck, type ChangeEnd, ChangeGate, type HeldChange } from "@/scanner-images/egress-proxy/hold";
import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { createWriteApp, WRITE_USERS } from "../fixtures/write-app.mjs";

/** A ledger in memory, with the answers a worker would give. `refuse`: why it cannot save, for a test of that. */
export function testLedger(refuse: (change: HeldChange) => string | null = () => null) {
  const saved = new Map<string, HeldChange>();
  const ends = new Map<string, ChangeEnd>();
  const checks = new Map<string, ChangeCheck>();
  const gate: ChangeGate = new ChangeGate({
    tell: (event) => {
      if (event.event === "change-end") ends.set(event.id, event.end);
      else if (event.event === "change-checked") checks.set(event.id, event.check);
      else {
        // Later, as over a socket.
        setImmediate(() => {
          const no = refuse(event.change);
          if (no === null) saved.set(event.change.id, event.change);
          gate.answer(event.change.id, no === null, no ?? undefined);
        });
      }
    },
  });
  return { gate, saved, ends, checks };
}

/** The known-answer app behind the real proxy code, with everybody signed in and the write step open. */

const open: http.Server[] = [];
export const closeAll = () => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
};
const listen = async (server: http.Server) => {
  open.push(server);
  return new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
};

type Name = keyof typeof WRITE_USERS;

export async function setup(recipes: WriteRecipe[], options: { fixed?: boolean; maxWrites?: number; cleanupOnly?: boolean; ledger?: ReturnType<typeof testLedger>; app?: ReturnType<typeof createWriteApp> } = {}) {
  const app = options.app ?? createWriteApp(0, options);
  const port = options.app ? (app.address() as AddressInfo).port : await listen(app);
  const origin = `http://localhost:${port}`;
  const config: ProxyConfig = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS"], writes: { recipes, maxWrites: options.maxWrites ?? 60, origin, ...(options.cleanupOnly ? { cleanupOnly: true } : {}) } };
  const log: ProxyLogEntry[] = [];
  const ledger = options.ledger ?? testLedger();
  const { gate } = ledger;
  const write = (entry: ProxyLogEntry) => void log.push(entry);
  const doors = new Map<string | null, EgressServer>([[null, createEgressProxy(config, write, undefined, { gate })]]);
  const names = Object.keys(WRITE_USERS) as Name[];
  for (const name of names) {
    const identity = { id: name, label: name, origin, kind: "json" as const, loginPath: "/api/login", usernameField: "email", passwordField: "password", username: name, checkPath: "/me", secret: WRITE_USERS[name].password };
    const session = new IdentitySession(identity, createSender(config, identity, write, undefined, signInWay(identity, gate)), () => 0);
    await session.start();
    doors.set(name, createEgressProxy(config, write, undefined, { session, gate }));
  }
  const writer = createWriter(config, (as) => doors.get(as), write, (as) => as, undefined, gate);
  await writer.setOpen(true);
  const ids = new Set<string>();
  const subjects: Subject[] = [{ id: null, label: "Signed out", role: "", markers: [] }, ...names.map((name) => ({ id: name, label: name, role: WRITE_USERS[name].role, markers: [WRITE_USERS[name].note], username: name, checkUrl: `${origin}/me` }))];
  const input: WriteInput = {
    origin,
    recipes,
    subjects,
    mayRead: () => false,
    create: async (recipe, identity, render) => {
      const made = await createCanary({ plan: async () => {}, settle: async () => {} }, writer, { recipe, origin, identity, ...(render ? { render } : {}) });
      if (made.id) ids.add(made.id);
      return made;
    },
    remove: async (marker) => {
      const done = await writer.remove(marker);
      return { gone: done.gone === true, problem: done.problem };
    },
    send: (ask) => writer.write(ask),
    ask: async (as, url) => {
      const got = await (doors.get(as) as EgressServer).ask(url);
      return { status: got.status, body: got.body, contentType: String(got.headers["content-type"]), ...(got.headers[DENIED_HEADER] ? { blocked: "refused" } : {}) };
    },
    alive: async () => true,
  };
  return { app, origin, log, writer, input, ids, doors, ledger };
}

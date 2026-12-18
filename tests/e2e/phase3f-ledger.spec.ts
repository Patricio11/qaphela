import { type ChildProcess, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import http from "node:http";
import { expect, test } from "@playwright/test";
import { eq } from "drizzle-orm";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { ensureLocalUser, LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { getDocker } from "@/lib/docker/client";
import { cleanupScan, createScanNetwork } from "@/lib/docker/run";
import { signIn } from "@/lib/identities/sign-in";
import { saveIdentity } from "@/lib/identities/store";
import { type EgressProxy, READ_METHODS, startEgressProxy } from "@/lib/scan/egress";
import { runIdentityCheck } from "@/lib/scan/identity-check";
import { createScan, requestCancel, runScan } from "@/lib/scan/run-scan";
import { canaryStore, checkChange, cleanUpCanaries, createCanary } from "@/lib/writes/canaries";
import { changeLedger, changesForPerson, changesOfRemoved, leaveToPerson, reportSettled, requestsOfScan, requestChangeCheck, settleInterrupted, unsettledOn } from "@/lib/writes/changes";
import type { HeldChange } from "@/scanner-images/egress-proxy/hold";
import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { approvalOf, standIn } from "./contained";
import { createProject, leftovers, query, registerTarget, removeProject, useProject } from "./helpers";

/**
 * Phase 3F, step 3: the ledger of changes, with a real database, a real proxy container and workers
 * that are killed. The containment is a stand-in, because the app is in this file. In a database of its own, like worker.spec.ts, so no other worker is asked to step down.
 */

const PORT = 4414;
const BASE = `http://localhost:${PORT}`;
const KEY = "key-of-alice-3f-77ab10";
const NAME = "qaphela_ledger_test";
const url = new URL(process.env.DATABASE_URL ?? "");
url.pathname = `/${NAME}`;
const docker = getDocker();
let pool: Pool;
let db: NodePgDatabase<typeof schema>;
const children: ChildProcess[] = [];
const verify = () => Promise.resolve(standIn());

/** A notes application. `arrived` is every request that can change something: all but GET, HEAD and OPTIONS. `mode`: what it does with one before it answers. */
const arrived: string[] = [];
const notes = new Map<string, string>();
let nextId = 100;
let mode: "answer" | "hang" | "drop" = "answer";
const app = http.createServer((req, res) => {
  let body = "";
  req.on("data", (chunk) => (body += chunk));
  req.on("end", () => {
    const reply = (status: number, value: unknown = {}) => void res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
    const [, kind, id = ""] = new URL(req.url ?? "/", BASE).pathname.split("/");
    if (kind === "" && req.method === "GET") return void res.writeHead(200, { "content-type": "text/html" }).end('<title>Notes</title><p>Notes</p><form method="post" action="/search"><input name="q" value="milk"><input name="password" value="planted-secret-1"><button>Go</button></form>' + Array.from({ length: 25 }, (_, n) => `<a href="/page/${n}">Page</a>`).join(""));
    if (kind === "search" && req.method === "GET") return reply(200);
    if (kind === "page" && req.method === "GET") return void res.writeHead(200, { "content-type": "text/html" }).end(`<title>Page ${id}</title>`);
    // Also what is refused below: it was received.
    if (!READ_METHODS.includes(req.method ?? "")) arrived.push(`${req.method} ${req.url}`);
    if (kind === "login" && req.method === "POST") return void res.writeHead(200, { "content-type": "application/json", "set-cookie": "sid=session-of-alice; Path=/" }).end("{}");
    if (kind === "search" || kind === "page") {
      // Now and then one gets no answer.
      if (arrived.length % 25 === 0) return void req.socket.destroy();
      return void res.writeHead(200, { "content-type": "text/html" }).end("<p>Nothing found</p>");
    }
    if (kind === "me" && req.headers.cookie?.includes("sid=session-of-alice")) return reply(200, { ok: true });
    if (req.headers["x-api-key"] !== KEY) return reply(401);
    if (kind === "me") return reply(200, { ok: true });
    if (req.method === "GET") return notes.has(id) ? reply(200, { id, title: notes.get(id) }) : reply(404);
    let made = "";
    if (req.method === "POST") notes.set((made = String(nextId++)), (JSON.parse(body) as { title: string }).title);
    else notes.delete(id);
    if (mode === "hang") return;
    if (mode === "drop") return void req.socket.destroy();
    reply(made ? 201 : 204, made ? { id: Number(made) } : {});
  });
});

const recipe: WriteRecipe = {
  id: "notes",
  name: "Notes",
  create: { method: "POST", path: "/notes", type: "json", fields: { title: "x" } },
  idFrom: { place: "json", field: "id" },
  markerField: "title",
  read: { path: "/notes/{id}", field: "title" },
  update: null,
  remove: { method: "DELETE", path: "/notes/{id}" },
};

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => void app.listen(PORT, "127.0.0.1", resolve));
  await query(`drop database if exists ${NAME} with (force)`);
  await query(`create database ${NAME}`);
  pool = new Pool({ connectionString: url.toString() });
  pool.on("error", () => {});
  db = drizzle(pool, { schema });
  await migrate(db, { migrationsFolder: "db/migrations" });
  await ensureLocalUser(db, systemClock);
});
test.beforeEach(async () => {
  mode = "answer";
  arrived.length = 0;
  notes.clear();
  // Each test has the ledger to itself: what one leaves unresolved would rightly stop the next.
  await pool.query("truncate change_events, change_attempts");
});
test.afterAll(async () => {
  await Promise.all(children.map((child) => new Promise((resolve) => (child.exitCode !== null || child.signalCode !== null ? resolve(null) : (child.on("exit", resolve), child.kill("SIGKILL"))))));
  await pool?.end();
  await query(`drop database if exists ${NAME} with (force)`);
  app.closeAllConnections();
  app.close();
});

async function setup(name: string) {
  const now = systemClock.now();
  const [project] = await db.insert(schema.projects).values({ name, createdAt: now, updatedAt: now }).returning({ id: schema.projects.id });
  const projectId = project?.id ?? "";
  const [target] = await db.insert(schema.targets).values({ projectId, name, baseUrl: `${BASE}/`, scope: { origins: [{ host: "localhost", port: PORT }], pathPrefixes: ["/"] }, profile: "recon", disposableConfirmedAt: now, createdAt: now, updatedAt: now }).returning();
  if (!target) throw new Error("no target");
  const blank = { username: "", loginPath: "", usernameField: "", passwordField: "", tokenField: "", otp: false, otpSecret: "", otpField: "", otpPath: "", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "", markers: "" };
  const saved = await saveIdentity(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, input: { ...blank, label: "alice", role: "user", kind: "header", headerName: "X-Api-Key", secret: KEY, checkPath: "/me", enabled: true, testAccount: true } });
  if (!saved.ok) throw new Error(saved.error);
  const own = { ...recipe, id: randomUUID() };
  await db.insert(schema.writeRecipes).values({ id: own.id, projectId, targetId: target.id, source: "traffic", recipe: own, confirmedAt: now, confirmedBy: LOCAL_USER_ID, createdAt: now, updatedAt: now });
  const scanId = await createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, approval: await approvalOf(db, target.id) });
  const owner = { projectId, targetId: target.id, scanId, targetName: name, baseUrl: target.baseUrl };
  return { target, projectId, scanId, owner, recipe: own, identity: { id: saved.value.id, label: "alice" } };
}
type Made = Awaited<ReturnType<typeof setup>>;

async function proxyFor(made: Made, changes = changeLedger(db, systemClock, made.owner)): Promise<{ proxy: EgressProxy; changes: typeof changes; create: () => ReturnType<typeof createCanary> }> {
  const network = await createScanNetwork(made.scanId, docker);
  const proxy = await startEgressProxy({ scanId: made.scanId, network, scope: made.target.scope, writes: { recipes: [made.recipe], maxWrites: 20, origin: BASE }, changes }, docker);
  await signIn(db, systemClock, proxy, made.identity.id, made.target.baseUrl);
  await proxy.writes(true);
  return { proxy, changes, create: () => createCanary(canaryStore(db, systemClock, made.owner), proxy, { recipe: made.recipe, origin: BASE, identity: made.identity }) };
}
const rows = (made: Made) => db.select().from(schema.changeAttempts).where(eq(schema.changeAttempts.targetId, made.target.id)).orderBy(schema.changeAttempts.createdAt);
const shape = async (made: Made) => (await rows(made)).map((row) => [row.op, row.state, row.cleanup]);
const historyOf = async (id: string) => (await db.select().from(schema.changeEvents).where(eq(schema.changeEvents.changeId, id)).orderBy(schema.changeEvents.id)).map((row) => row.state);
const held = (over: Partial<HeldChange> = {}): HeldChange => ({ id: randomUUID(), kind: "write", op: "create", method: "POST", url: `${BASE}/notes`, marker: `qaphela-${"a".repeat(24)}`, ...over });

test("a whole scan: every change that arrived has an entry, and its record is checked to be gone", async () => {
  test.setTimeout(10 * 60_000);
  const made = await setup("Whole scan");
  await runScan({ db, clock: systemClock, docker, workerStartedAt: systemClock.now(), verify }, made.scanId);
  const all = await rows(made);
  expect(arrived.length).toBeGreaterThan(1);
  expect(all.filter((row) => row.state !== "not_sent").map((row) => `${row.method} ${new URL(row.url).pathname}`).sort()).toEqual([...arrived].sort());
  expect(all.filter((row) => row.op === "create").every((row) => row.state === "effect_verified" && row.cleanup === "removed")).toBe(true);
  expect(all.some((row) => row.op === "delete" && row.state === "effect_verified")).toBe(true);
  expect(all.some((row) => row.state === "attempted" || row.state === "unresolved")).toBe(false);
  expect(JSON.stringify(all)).not.toContain(KEY);
  const create = all.find((row) => row.op === "create");
  expect(await historyOf(create?.id ?? "")).toEqual(["attempted", "response_received", "effect_verified", "effect_verified", "effect_verified"]);
  expect(leftovers()).toBe("");
});

test("a Deep scan: every POST of a scanner and every sign-in that arrived has an entry, and a lost one stops nothing", async () => {
  test.setTimeout(30 * 60_000);
  const made = await setup("Deep scan");
  await db.update(schema.scans).set({ status: "done" }).where(eq(schema.scans.id, made.scanId));
  await db.update(schema.targets).set({ profile: "deep", disposableConfirmedAt: null }).where(eq(schema.targets.id, made.target.id));
  await db.delete(schema.scanIdentities).where(eq(schema.scanIdentities.targetId, made.target.id));
  const blank = { tokenField: "", otp: false, otpSecret: "", otpField: "", otpPath: "", headerName: "", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "", markers: "" };
  const saved = await saveIdentity(db, systemClock, { targetId: made.target.id, userId: LOCAL_USER_ID, input: { ...blank, label: "bob", role: "user", kind: "json", username: "bob", loginPath: "/login", usernameField: "email", passwordField: "password", secret: "password-of-bob-91", checkPath: "/me", enabled: true, testAccount: true } });
  expect(saved.ok, JSON.stringify(saved)).toBe(true);
  // The check of a sign-in by itself has entries too.
  await runIdentityCheck({ db, clock: systemClock, docker }, saved.ok ? saved.value.id : "");
  const scanId = await createScan(db, systemClock, { targetId: made.target.id, userId: LOCAL_USER_ID });
  const started = performance.now();
  await runScan({ db, clock: systemClock, docker, workerStartedAt: systemClock.now() }, scanId);
  const all = await rows(made);
  console.log(`${all.length} entries, ${all.filter((row) => row.state === "unresolved").length} unresolved, ${Math.round((performance.now() - started) / 1000)} s`);
  const of = (list: string[]) => Object.fromEntries([...new Set(list)].sort().map((one) => [one, list.filter((other) => other === one).length]));
  const path = (address: string) => address.split("?")[0] ?? "";
  expect(of(all.filter((row) => row.state !== "not_sent").map((row) => `${row.method} ${new URL(row.url).pathname}`))).toEqual(of(arrived.map(path)));
  expect(all.filter((row) => row.kind === "scan").length).toBeGreaterThan(50);
  expect(all.filter((row) => row.kind === "login" && row.scanId !== scanId).length).toBeGreaterThan(0);
  expect(all.filter((row) => row.kind === "login" && row.scanId === scanId).length).toBeGreaterThan(0);
  expect(all.filter((row) => row.state === "attempted")).toEqual([]);
  expect(all.filter((row) => row.kind === "scan" && row.state === "unresolved").length).toBeGreaterThan(0);
  expect(await unsettledOn(db, { targetId: made.target.id, baseUrl: made.target.baseUrl })).toBeNull();
  expect(await changesForPerson(db, made.projectId)).toEqual([]);
  const text = JSON.stringify(all);
  for (const secret of ["password-of-bob-91", "planted-secret-1", "session-of-alice"]) expect(text).not.toContain(secret);
  const groups = await requestsOfScan(db, scanId);
  expect(groups.reduce((sum, one) => sum + one.sent, 0)).toBe(all.filter((row) => row.scanId === scanId && row.state !== "not_sent").length);
  const [scan] = await db.select({ status: schema.scans.status, error: schema.scans.error }).from(schema.scans).where(eq(schema.scans.id, scanId));
  expect(scan).toEqual({ status: "done", error: null });
  expect(leftovers()).toBe("");
});

test("thousands at a time are saved in batches, each before its answer", async () => {
  const made = await setup("Many");
  const ledger = changeLedger(db, systemClock, made.owner);
  const many = Array.from({ length: 3000 }, () => held({ kind: "scan", op: "probe", marker: undefined }));
  const started = performance.now();
  await Promise.all(
    many.map(async (one) => {
      expect(await ledger.save(one)).toBeNull();
      ledger.ended(one.id, { outcome: "answered", status: 200 });
    }),
  );
  await ledger.settled();
  const ms = performance.now() - started;
  console.log(`3000 entries and their ends in ${Math.round(ms)} ms`);
  // The proxy sends at most 150 a second, so this has to be far quicker than 20 seconds.
  expect(ms).toBeLessThan(10_000);
  const all = await rows(made);
  expect([all.length, all.every((row) => row.state === "response_received")]).toEqual([3000, true]);
  // When the save fails, every one that waited for it is told no.
  await pool.query("alter table change_events rename to change_events_away");
  const refused = await Promise.all(Array.from({ length: 20 }, () => ledger.save(held({ kind: "scan", op: "probe", marker: undefined }))));
  await pool.query("alter table change_events_away rename to change_events");
  expect(new Set(refused)).toEqual(new Set(["its entry could not be saved"]));
  expect((await rows(made)).length).toBe(3000);
  // What has the name of a secret is masked in the row itself.
  const secret = held({ kind: "scan", op: "probe", marker: undefined, url: `${BASE}/a?token=planted-secret-2`, excerpt: '{"password":"planted-secret-2"}', bodySha256: "h", bodyBytes: 31 });
  expect(await ledger.save(secret)).toBeNull();
  const [row] = await db.select().from(schema.changeAttempts).where(eq(schema.changeAttempts.id, secret.id));
  expect(row).toMatchObject({ bodyExcerpt: '{"password":"****"}', bodySha256: null });
  expect(JSON.stringify(row)).not.toContain("planted-secret-2");
  await db.update(schema.scans).set({ cancelRequestedAt: systemClock.now() }).where(eq(schema.scans.id, made.scanId));
  expect(await ledger.save(held({ kind: "scan", op: "probe" }))).toBe("the scan was cancelled");
  // A sign-in for cleaning up still may.
  expect(await ledger.save(held({ kind: "login", op: "sign-in" }))).toBe("the scan was cancelled");
  expect(await ledger.save(held({ kind: "login", op: "sign-in", cleanup: true }))).toBeNull();
});

test("nothing is sent when the entry cannot be saved, or when the run keeps no ledger", async () => {
  const made = await setup("No save");
  const { proxy } = await proxyFor(made);
  try {
    await pool.query("alter table change_events rename to change_events_away");
    const store = canaryStore(db, systemClock, made.owner);
    const refused = await createCanary(store, proxy, { recipe: made.recipe, origin: BASE, identity: made.identity });
    await pool.query("alter table change_events_away rename to change_events");
    expect(refused).toMatchObject({ state: "not_made", note: expect.stringContaining("could not be saved") });
    expect(arrived).toEqual([]);
    // The entry and its history are one: half of it is not there either.
    expect(await rows(made)).toEqual([]);
  } finally {
    await cleanupScan(made.scanId, docker);
  }
  const network = await createScanNetwork(made.scanId, docker);
  try {
    const bare = await startEgressProxy({ scanId: made.scanId, network, scope: made.target.scope, writes: { recipes: [made.recipe], maxWrites: 20, origin: BASE } }, docker);
    await signIn(db, systemClock, bare, made.identity.id, made.target.baseUrl);
    await bare.writes(true);
    expect((await createCanary(canaryStore(db, systemClock, made.owner), bare, { recipe: made.recipe, origin: BASE, identity: made.identity })).state).toBe("not_made");
    expect(arrived).toEqual([]);
  } finally {
    await cleanupScan(made.scanId, docker);
  }
});

test("a lost answer is unresolved and not sent again, and stops the next change but not the next scan", async () => {
  test.setTimeout(10 * 60_000);
  const made = await setup("Lost answer");
  const { proxy, changes, create } = await proxyFor(made);
  try {
    mode = "drop";
    expect((await create()).state).toBe("unknown");
    mode = "answer";
    expect(arrived).toEqual(["POST /notes"]);
    expect(await shape(made)).toEqual([["create", "unresolved", "pending"]]);
    await proxy.writes(false);
    expect(await cleanUpCanaries({ db, clock: systemClock, docker }, made.scanId, proxy)).toEqual({ removed: 0, left: 1 });
    await changes.finish();
  } finally {
    await cleanupScan(made.scanId, docker);
  }
  expect(await shape(made)).toEqual([["create", "unresolved", "manual"]]);
  expect(await unsettledOn(db, { targetId: made.target.id, baseUrl: made.target.baseUrl })).toContain("unresolved");
  // Registered again under another name, it is still the same application.
  expect(await unsettledOn(db, { targetId: randomUUID(), baseUrl: BASE })).not.toBeNull();
  expect(await unsettledOn(db, { targetId: randomUUID(), baseUrl: "http://localhost:1" })).toBeNull();

  await db.update(schema.scans).set({ status: "done" }).where(eq(schema.scans.id, made.scanId));
  const next = await createScan(db, systemClock, { targetId: made.target.id, userId: LOCAL_USER_ID, approval: await approvalOf(db, made.target.id) });
  await runScan({ db, clock: systemClock, docker, workerStartedAt: systemClock.now(), verify }, next);
  expect(arrived).toEqual(["POST /notes"]);
  const [scan] = await db.select({ status: schema.scans.status }).from(schema.scans).where(eq(schema.scans.id, next));
  expect(scan?.status).toBe("done");
  const steps = await db.select({ tool: schema.scanSteps.tool, status: schema.scanSteps.status, summary: schema.scanSteps.summary }).from(schema.scanSteps).where(eq(schema.scanSteps.scanId, next));
  expect(steps.find((step) => step.tool === "writes")).toMatchObject({ status: "skipped", summary: expect.stringContaining("unresolved") });
  expect(steps.some((step) => step.tool === "httpx" && step.status === "done")).toBe(true);
  // The ledger itself refuses too, whatever step asks.
  expect(await changeLedger(db, systemClock, { ...made.owner, scanId: next }).save(held())).toContain("unresolved");

  const [row] = await rows(made);
  const id = row?.id ?? "";
  expect(await reportSettled(db, systemClock, { id, userId: LOCAL_USER_ID, note: " " })).toMatchObject({ ok: false });
  expect(await reportSettled(db, systemClock, { id, userId: LOCAL_USER_ID, note: "Deleted note 100 by hand." })).toMatchObject({ ok: true });
  expect((await rows(made))[0]).toMatchObject({ state: "unresolved", cleanup: "reported" });
  expect(await unsettledOn(db, { targetId: made.target.id, baseUrl: made.target.baseUrl })).toBeNull();
  expect(await reportSettled(db, systemClock, { id, userId: LOCAL_USER_ID, note: "Again" })).toMatchObject({ ok: false });
});

test("a cancelled scan may clean up and nothing else, and what is under way gets its answer", async () => {
  const made = await setup("Cancelled");
  const { proxy, changes, create } = await proxyFor(made);
  try {
    const canary = await create();
    expect(canary.state).toBe("created");
    await db.update(schema.scans).set({ status: "running" }).where(eq(schema.scans.id, made.scanId));
    await requestCancel(db, systemClock, { scanId: made.scanId, userId: LOCAL_USER_ID });
    expect(await create()).toMatchObject({ state: "not_made", note: expect.stringContaining("cancelled") });
    expect(arrived).toEqual(["POST /notes"]);
    expect(await cleanUpCanaries({ db, clock: systemClock, docker }, made.scanId, proxy)).toEqual({ removed: 1, left: 0 });
    await changes.finish();
    expect(await changes.save(held({ cleanup: true }))).toBe("the scan has ended");
  } finally {
    await cleanupScan(made.scanId, docker);
  }
  expect((await shape(made)).filter(([op]) => op === "create")).toEqual([["create", "effect_verified", "removed"]]);
  expect(notes.size).toBe(0);
});

test("a proxy that dies in the middle leaves an unresolved change", async () => {
  const made = await setup("Dead proxy");
  const { changes, create } = await proxyFor(made);
  mode = "hang";
  void create().catch(() => {});
  await expect.poll(() => arrived.length, { timeout: 20_000 }).toBe(1);
  expect(await shape(made)).toEqual([["create", "attempted", "none"]]);
  await cleanupScan(made.scanId, docker);
  await changes.finish(500);
  expect(await shape(made)).toEqual([["create", "unresolved", "pending"]]);
});

const run = (env: Record<string, string>, ...args: string[]) => {
  const child = spawn(process.execPath, ["--import", "tsx", ...args], { env: { ...process.env, DATABASE_URL: url.toString(), ...env }, stdio: ["ignore", "pipe", "pipe"] });
  children.push(child);
  const said = { text: "" };
  for (const stream of [child.stdout, child.stderr]) stream?.on("data", (chunk: Buffer) => (said.text += chunk.toString()));
  return { child, said };
};
const startWorker = (env: Record<string, string> = {}) => run(env, "worker/index.ts");
const killed = (child: ChildProcess) => new Promise((resolve) => (child.on("exit", resolve), child.kill("SIGKILL")));

test("a worker that is killed after the send loses nothing, and the next one settles it without Docker", async () => {
  test.setTimeout(10 * 60_000);
  const made = await setup("Killed worker");
  mode = "hang";
  // The scan of a worker, in a process that can be given the stand-in.
  const first = run({}, "tests/fixtures/scan-once.ts", made.scanId);
  await expect.poll(() => arrived.length, { timeout: 5 * 60_000 }).toBe(1);
  await killed(first.child);
  expect(await shape(made)).toEqual([["create", "attempted", "none"]]);

  const second = startWorker({ DOCKER_HOST: "tcp://127.0.0.1:1" });
  await expect.poll(() => second.said.text, { timeout: 120_000 }).toContain("Docker engine not reachable");
  expect(second.said.text).toContain("1 change(s) without a known answer are now unresolved");
  expect(await shape(made)).toEqual([["create", "unresolved", "pending"]]);
  expect((await changesForPerson(db, made.projectId)).length).toBe(1);
  await killed(second.child);

  mode = "answer";
  const third = startWorker();
  await expect.poll(() => third.said.text, { timeout: 120_000 }).toContain("Ready.");
  expect(await shape(made)).toEqual([["create", "unresolved", "manual"]]);
  await killed(third.child);
  // Three processes, and it was sent once.
  expect(arrived).toEqual(["POST /notes"]);
  expect(leftovers()).toBe("");
});

test("a proxy whose worker is gone sends nothing more", async () => {
  test.setTimeout(3 * 60_000);
  const made = await setup("Silent worker");
  const { proxy } = await proxyFor(made);
  try {
    // The container lives on, as after a kill, and nobody answers it.
    const silent = { ...changeLedger(db, systemClock, made.owner), save: () => new Promise<string | null>(() => {}) };
    await cleanupScan(made.scanId, docker);
    const again = await proxyFor(made, silent);
    expect(await again.create()).toMatchObject({ state: "not_made", note: expect.stringContaining("did not confirm it in time") });
    expect(arrived).toEqual([]);
    expect(proxy).toBeDefined();
  } finally {
    await cleanupScan(made.scanId, docker);
  }
});

test("a record that was left behind: one look finds it there, and later finds it gone", async () => {
  test.setTimeout(3 * 60_000);
  const made = await setup("Check again");
  const { proxy, changes, create } = await proxyFor(made);
  const canary = await create();
  await proxy.writes(false);
  await changes.finish();
  await cleanupScan(made.scanId, docker);
  await canaryStore(db, systemClock, made.owner).settle(canary.marker, { state: "left", note: "It could not be removed." });
  const id = (await rows(made))[0]?.id ?? "";
  // Known to be there, so it stops no scan. A person still has to remove it.
  expect(await shape(made)).toEqual([["create", "effect_verified", "manual"]]);
  expect(await unsettledOn(db, { targetId: made.target.id, baseUrl: made.target.baseUrl })).toBeNull();
  arrived.length = 0;

  expect(await requestChangeCheck(db, systemClock, id)).toBe(true);
  expect(await requestChangeCheck(db, systemClock, id)).toBe(false);
  await checkChange({ db, clock: systemClock, docker }, id);
  expect((await rows(made))[0]).toMatchObject({ cleanup: "manual", checkRequestedAt: null, note: "Looked again: the record is still there." });

  await reportSettled(db, systemClock, { id, userId: LOCAL_USER_ID, note: "Gone, I think." });
  expect(await shape(made)).toEqual([["create", "effect_verified", "reported"]]);
  notes.delete(canary.id ?? "");
  expect(await requestChangeCheck(db, systemClock, id)).toBe(true);
  await checkChange({ db, clock: systemClock, docker }, id);
  expect(await shape(made)).toEqual([["create", "effect_verified", "removed"]]);
  expect(arrived).toEqual([]);
  expect(leftovers()).toBe("");
});

test("the history stays when the target is deleted, and nobody can rewrite it", async () => {
  const made = await setup("Deleted target");
  const ledger = changeLedger(db, systemClock, made.owner);
  const [lost, fine] = [held(), held({ op: "update", marker: `qaphela-${"b".repeat(24)}` })];
  for (const one of [lost, fine]) expect(await ledger.save(one)).toBeNull();
  ledger.ended(lost.id, { outcome: "lost", reason: "x" });
  ledger.ended(fine.id, { outcome: "answered", status: 200 });
  await ledger.settled();
  await db.transaction(async (tx) => {
    await leaveToPerson(tx, systemClock, made.target.id);
    await tx.delete(schema.targets).where(eq(schema.targets.id, made.target.id));
  });
  const open = await changesForPerson(db, made.projectId);
  expect(open).toMatchObject([{ targetThere: false, scanThere: false, checkable: false, change: { id: lost.id, cleanup: "manual", targetName: "Deleted target", origin: BASE } }]);
  expect(open[0]?.events.length).toBeGreaterThan(1);
  expect((await changesOfRemoved(db, made.projectId)).map((one) => one.change.id)).toEqual([fine.id]);
  await expect(pool.query("delete from change_attempts")).rejects.toThrow("only added to");
  await expect(pool.query("delete from change_events")).rejects.toThrow("only added to");
  await expect(pool.query("update change_events set detail = 'x'")).rejects.toThrow("only added to");
  // A scan that is no longer there takes no change.
  expect(await ledger.save(held())).toBe("the scan is no longer there");
  expect(await settleInterrupted(db, systemClock)).toBe(0);
});

test.describe("in the interface", () => {
  const PROJECT = "E2E Phase 3F ledger";
  test.afterAll(() => removeProject(PROJECT));
  test("an unresolved change is shown until a person settles it, under their name", async ({ page, context }) => {
    await removeProject(PROJECT);
    await createProject(page, PROJECT);
    await useProject(context, PROJECT);
    await registerTarget(page, { name: "Ledger notes", baseUrl: BASE, profile: "Recon" });
    const [target] = await query<{ id: string; project: string }>("select t.id, t.project_id as project from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]);
    const id = randomUUID();
    const now = new Date(systemClock.now());
    await query(
      "insert into change_attempts (id, project_id, target_id, scan_id, target_name, origin, kind, op, method, url, identity_label, marker, body_excerpt, state, cleanup, note, created_at, updated_at) values ($1,$2,$3,$4,'Ledger notes',$5,'write','create','POST',$6,'alice','qaphela-cccccccccccccccccccccccc','{\"title\":\"x\"}','unresolved','manual','No answer came: the time ran out. The request may have arrived. It is not sent again.',$7,$7)",
      [id, target?.project, target?.id, randomUUID(), BASE, `${BASE}/notes`, now],
    );
    await query("insert into change_events (change_id, state, cleanup, detail, at) values ($1,'attempted','none','Saved before it was sent.',$2)", [id, now]);
    // Sign-ins and what a scanner sent: one lost, and it asks nothing of anybody.
    for (const [kind, op, path, state] of [["login", "sign-in", "/login", "response_received"], ["login", "sign-in", "/login", "unresolved"], ["scan", "probe", "/page/1?a=1", "response_received"], ["scan", "probe", "/page/1?a=2", "not_sent"]])
      await query("insert into change_attempts (id, project_id, target_id, scan_id, target_name, origin, kind, op, method, url, state, created_at, updated_at) values ($1,$2,$3,$4,'Ledger notes',$5,$6,$7,'POST',$8,$9,$10,$10)", [randomUUID(), target?.project, target?.id, randomUUID(), BASE, kind, op, BASE + path, state, now]);

    await page.goto(`/targets/${target?.id}`);
    await expect(page.getByText("1 change needs you.")).toBeVisible();
    await page.goto("/");
    await expect(page.getByText("1 change to a target needs you.")).toBeVisible();
    await page.getByRole("link", { name: "Open the changes" }).click();
    await expect(page).toHaveURL(/\/changes$/);
    const row = page.getByRole("list", { name: "Changes that need you" }).getByRole("listitem").first();
    await expect(row).toContainText("Unresolved");
    await expect(row).toContainText("Search the application and its database for qaphela-cccccccccccccccccccccccc");
    // It has no address, so one read could not show anything.
    await expect(row.getByRole("button", { name: /Check again/ })).toHaveCount(0);
    const signIns = page.getByRole("region", { name: "Sign-in checks" });
    await signIns.getByText("2 requests of scanners and sign-ins that could change something, 1 without an answer").click();
    await expect(signIns.getByRole("row", { name: `Sign in POST ${BASE}/login 2 1 0` })).toBeVisible();
    await page.screenshot({ path: "screenshots/phase-3/p3f-changes.png", fullPage: true });
    await page.setViewportSize({ width: 360, height: 800 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: "screenshots/phase-3/p3f-changes-360.png", fullPage: true });
    await page.setViewportSize({ width: 1280, height: 800 });

    await row.getByRole("button", { name: /I removed it/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: "I removed it" }).click();
    await expect(dialog.getByText("Say what you did or saw.")).toBeVisible();
    await dialog.getByLabel("What you did or saw").fill("Deleted it in the database.");
    await page.screenshot({ path: "screenshots/phase-3/p3f-changes-dialog.png" });
    await dialog.getByRole("button", { name: "I removed it" }).click();
    await expect(dialog).toBeHidden();
    await expect(page.getByText("Nothing needs you.", { exact: false })).toBeVisible();
    const [stored] = await query<{ state: string; cleanup: string; reported_by: string }>("select state, cleanup, reported_by from change_attempts where id = $1", [id]);
    expect(stored).toMatchObject({ state: "unresolved", cleanup: "reported" });

    await page.goto("/targets");
    await page.getByRole("button", { name: /Remove target/ }).click();
    await page.getByRole("dialog").getByRole("button", { name: /Remove/ }).click();
    await expect(page.getByText("No targets yet.")).toBeVisible();
    await page.goto("/changes");
    const removed = page.getByRole("region", { name: "Targets that were removed" });
    await removed.getByText(/need.* nothing from you/).click();
    await removed.getByText(/3 requests of scanners and sign-ins/).click();
    await expect(removed.getByRole("row", { name: `Request of a scanner POST ${BASE}/page/1 1 0 1` })).toBeVisible();
    await expect(removed).toContainText(`Removed according to ${stored?.reported_by}`);
    await expect(removed).toContainText("The target was removed from Qaphela");
    await page.screenshot({ path: "screenshots/phase-3/p3f-changes-removed.png", fullPage: true });
  });
});

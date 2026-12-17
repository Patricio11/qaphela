import { type ChildProcess, spawn } from "node:child_process";
import http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { eq } from "drizzle-orm";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { ensureLocalUser, LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { getDocker } from "@/lib/docker/client";
import { cleanupScan, createScanNetwork } from "@/lib/docker/run";
import { saveIdentity } from "@/lib/identities/store";
import { signIn } from "@/lib/identities/sign-in";
import { type EgressProxy, startEgressProxy } from "@/lib/scan/egress";
import { createScan, runScan } from "@/lib/scan/run-scan";
import { canaryStore, cleanUpCanaries, createCanary } from "@/lib/writes/canaries";
import { changeLedger } from "@/lib/writes/changes";
import { writePermission } from "@/lib/writes/permission";
import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { approvalOf, standIn } from "./contained";
import { createProject, leftovers, query, removeProject, useProject } from "./helpers";

/**
 * Phase 3D. The setting and the recipes through the real interface, and then the parts that
 * need a real proxy container, a real database and a real worker: what the server and the worker
 * refuse, and that test records are removed after a crash. The containment is a stand-in here, because the app
 * is in this file: the check itself is in phase3f-containment.spec.ts. What the write tests find is in phase3d-writes.spec.ts.
 */

const PORT = 4408;
const BASE = `http://localhost:${PORT}`;
const KEY = "key-of-alice-3d-5f1e9c";
const SHOTS = "screenshots/phase-3";

/** A notes application that does whatever a signed-in user asks. `changes` is everything that got through to it. */
const changes: string[] = [];
const notes = new Map<string, string>();
let nextId = 100;
const app = http.createServer((req, res) => {
  let body = "";
  req.on("data", (chunk) => (body += chunk));
  req.on("end", () => {
    const reply = (status: number, value: unknown = {}) => void res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
    const [, kind, id = ""] = new URL(req.url ?? "/", BASE).pathname.split("/");
    if (kind === "") return void res.writeHead(200, { "content-type": "text/html" }).end("<title>Notes</title><p>Notes</p>");
    if (req.headers["x-api-key"] !== KEY) return reply(401);
    if (kind === "me") return reply(200, { ok: true });
    if (kind !== "notes") return reply(404);
    if (req.method === "GET") return notes.has(id) ? reply(200, { id, title: notes.get(id) }) : reply(404);
    changes.push(`${req.method} ${req.url}`);
    if (req.method === "POST") {
      const made = String(nextId++);
      notes.set(made, (JSON.parse(body) as { title: string }).title);
      return reply(201, { id: Number(made) });
    }
    notes.delete(id);
    return reply(204);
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
test.beforeAll(() => new Promise<void>((resolve) => void app.listen(PORT, "127.0.0.1", resolve)));
test.beforeEach(() => {
  changes.length = 0;
  notes.clear();
  notes.set("1", "a person's own note");
});
test.afterAll(() => {
  app.closeAllConnections();
  app.close();
});

test.describe("in the interface", () => {
  const PROJECT = "E2E Phase 3D";
  const box = (page: Page) => page.getByRole("dialog").getByRole("checkbox", { name: /holds only test data/ });
  const stored = async () => (await query<{ at: Date | null; profile: string }>("select t.disposable_confirmed_at as at, t.profile from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]))[0];
  const audited = async () => (await query<{ action: string }>("select a.action from audit_log a join projects p on p.id = a.project_id where p.name = $1 and a.action like 'target.disposable%' order by a.at", [PROJECT])).map((row) => row.action);
  test.beforeEach(async ({ context }) => useProject(context, PROJECT));

  test("the disposable setting is off by default, and Deep does not turn it on", async ({ page }) => {
    await removeProject(PROJECT);
    await createProject(page, PROJECT);
    await page.goto("/targets");
    await page.getByRole("button", { name: "New target" }).click();
    const dialog = page.getByRole("dialog");
    await expect(box(page)).not.toBeChecked();
    await dialog.getByLabel("Name").fill("Notes");
    await dialog.getByLabel("Base URL").fill(BASE);
    await dialog.getByRole("combobox", { name: "Profile" }).click();
    await page.getByRole("option", { name: "Deep" }).click();
    await dialog.getByRole("checkbox", { name: /Deep sends crafted requests/ }).check();
    await expect(box(page)).not.toBeChecked();
    await dialog.getByRole("button", { name: "Register target" }).click();
    await expect(dialog).toBeHidden();
    expect(await stored()).toEqual({ at: null, profile: "deep" });
    expect(await audited()).toEqual([]);
  });

  test("it is refused for a remote address and for a changed one, and is audited when it is on", async ({ page }) => {
    await page.goto("/targets");
    await page.getByRole("button", { name: "Edit target Notes" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("combobox", { name: "Profile" }).click();
    await page.getByRole("option", { name: "Recon" }).click();
    await dialog.getByLabel("Base URL").fill("http://example.com");
    await box(page).check();
    await dialog.getByRole("button", { name: "Save target" }).click();
    await expect(dialog.getByText(/in a container that you name can be disposable/)).toBeVisible();
    await dialog.getByLabel("Base URL").fill(BASE);
    await dialog.getByRole("button", { name: "Save target" }).click();
    await expect(dialog.getByText(/base URL has changed since this was ticked/)).toBeVisible();
    expect((await stored())?.at).toBeNull();
    await box(page).uncheck();
    await box(page).check();
    await box(page).scrollIntoViewIfNeeded();
    await page.screenshot({ path: `${SHOTS}/p3d-target-form.png` });
    await dialog.getByRole("button", { name: "Save target" }).click();
    await expect(dialog).toBeHidden();
    const first = await stored();
    expect(first?.at).not.toBeNull();
    expect(first?.profile).toBe("recon");
    expect(await audited()).toEqual(["target.disposable_confirmed"]);

    // Saving again without touching it is not a new confirmation.
    await page.getByRole("button", { name: "Edit target Notes" }).click();
    await expect(box(page)).toBeChecked();
    await dialog.getByRole("button", { name: "Save target" }).click();
    await expect(dialog).toBeHidden();
    expect(await stored()).toEqual(first);
    expect(await audited()).toHaveLength(1);
  });

  test("recipes come from recorded traffic and a specification, and wait for a person", async ({ page }) => {
    await page.goto("/targets");
    await page.getByRole("link", { name: "Notes", exact: true }).click();
    const entry = (method: string, path: string, body?: string, status = 200) => ({
      request: { method, url: BASE + path, headers: [{ name: "Content-Type", value: "application/json" }], ...(body ? { postData: { mimeType: "application/json", text: body } } : {}) },
      response: { status, headers: [], content: {} },
    });
    const har = { log: { entries: [entry("POST", "/notes", '{"title":"Milk"}', 201), entry("DELETE", "/notes/41"), entry("POST", "/users", '{"name":"x"}', 201), entry("DELETE", "/users/9")] } };
    await page.getByLabel("HAR file or saved Burp items").setInputFiles({ name: "notes.har", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(har)) });
    await page.getByRole("button", { name: "Import", exact: true }).click();
    await expect(page.getByRole("row", { name: /notes\.har/ })).toBeVisible();

    await page.getByRole("link", { name: "Write recipes" }).click();
    await expect(page.getByText(/only to records that the scan made/)).toBeVisible();
    await page.getByRole("button", { name: "Find in recorded traffic" }).click();
    const recipes = page.getByRole("region", { name: "Recipes", exact: true });
    const manual = page.getByRole("region", { name: "Needs manual testing" });
    await expect(recipes.getByText("DELETE /notes/{id}")).toBeVisible();
    await expect(recipes.getByText("Not confirmed yet")).toBeVisible();
    await expect(manual.getByText("POST /users")).toBeVisible();

    const spec = { openapi: "3.0.0", paths: { "/payments": { post: { requestBody: { content: { "application/json": { schema: { required: ["note"], properties: { note: { type: "string" } } } } } } } } } };
    await page.getByLabel("OpenAPI file (JSON)").setInputFiles({ name: "api.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(spec)) });
    await page.getByRole("button", { name: "Read file" }).click();
    await expect(manual.getByText("POST /payments")).toBeVisible();

    await recipes.getByRole("button", { name: /Check recipe/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Confirm recipe" }).click();
    await expect(dialog.getByText(/Tick the box to confirm/)).toBeVisible();
    await dialog.getByLabel("Create: fields").fill('{"title":"x","role":"admin"}');
    await dialog.getByRole("checkbox").check();
    await dialog.getByRole("button", { name: "Confirm recipe" }).click();
    await expect(dialog.getByRole("alert")).toContainText("Never done by Qaphela: the field role");
    await dialog.getByLabel("Create: fields").fill('{"title":"x"}');
    await expect(dialog.getByRole("checkbox")).not.toBeChecked();
    await dialog.getByRole("checkbox").check();
    await page.screenshot({ path: `${SHOTS}/p3d-recipe.png` });
    await dialog.getByRole("button", { name: "Confirm recipe" }).click();
    await expect(dialog).toBeHidden();
    await expect(recipes.getByText("Confirmed", { exact: true })).toBeVisible();
    await page.screenshot({ path: `${SHOTS}/p3d-recipes.png`, fullPage: true });
    await page.setViewportSize({ width: 360, height: 800 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.screenshot({ path: `${SHOTS}/p3d-recipes-360.png`, fullPage: true });
    expect(changes).toEqual([]);
  });

  test("turning the setting off takes the confirmation away", async ({ page }) => {
    const confirmed = async () => (await query<{ n: number }>("select count(*)::int as n from write_recipes r join projects p on p.id = r.project_id where p.name = $1 and r.confirmed_at is not null", [PROJECT]))[0]?.n;
    expect(await confirmed()).toBe(1);
    await page.goto("/targets");
    await page.getByRole("button", { name: "Edit target Notes" }).click();
    await box(page).uncheck();
    await page.getByRole("button", { name: "Save target" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
    expect(await stored()).toMatchObject({ at: null });
    expect(await confirmed()).toBe(0);
    expect(await audited()).toEqual(["target.disposable_confirmed", "target.disposable_removed"]);
    await page.getByRole("link", { name: "Notes", exact: true }).click();
    await expect(page).toHaveURL(/\/targets\/[0-9a-f-]{36}$/);
    await page.goto(`${page.url()}/writes`);
    await expect(page.getByText(/not marked as disposable\. Recipes can be collected here, but not confirmed/)).toBeVisible();
    await expect(page.getByRole("button", { name: /Check recipe/ })).toHaveCount(0);
  });
});

/** In a database of its own, like worker.spec.ts, so no other worker is asked to step down. */
test.describe("with a real proxy, database and worker", () => {
  const NAME = "qaphela_writes_test";
  const url = new URL(process.env.DATABASE_URL ?? "");
  url.pathname = `/${NAME}`;
  const docker = getDocker();
  let pool: Pool;
  let db: NodePgDatabase<typeof schema>;
  let projectId = "";
  const workers: ChildProcess[] = [];
  const deps = () => ({ db, clock: systemClock, docker, verify: () => Promise.resolve(standIn()) });

  test.beforeAll(async () => {
    await query(`drop database if exists ${NAME} with (force)`);
    await query(`create database ${NAME}`);
    pool = new Pool({ connectionString: url.toString() });
    db = drizzle(pool, { schema });
    await migrate(db, { migrationsFolder: "db/migrations" });
    await ensureLocalUser(db, systemClock);
    const now = systemClock.now();
    const [project] = await db.insert(schema.projects).values({ name: "Writes", createdAt: now, updatedAt: now }).returning({ id: schema.projects.id });
    projectId = project?.id ?? "";
  });
  test.afterAll(async () => {
    await Promise.all(workers.map((child) => new Promise((resolve) => (child.exitCode !== null || child.signalCode !== null ? resolve(null) : (child.on("exit", resolve), child.kill("SIGKILL"))))));
    await pool?.end();
    await query(`drop database if exists ${NAME} with (force)`);
  });

  async function setup(name: string, disposable = true) {
    const now = systemClock.now();
    const [made] = await db
      .insert(schema.targets)
      .values({ projectId, name, baseUrl: `${BASE}/`, scope: { origins: [{ host: "localhost", port: PORT }], pathPrefixes: ["/"] }, profile: "recon", disposableConfirmedAt: disposable ? now : null, createdAt: now, updatedAt: now })
      .returning();
    if (!made) throw new Error("no target");
    const blank = { username: "", loginPath: "", usernameField: "", passwordField: "", tokenField: "", otp: false, otpSecret: "", otpField: "", otpPath: "", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "", markers: "" };
    const saved = await saveIdentity(db, systemClock, { targetId: made.id, userId: LOCAL_USER_ID, input: { ...blank, label: "alice", role: "user", kind: "header", headerName: "X-Api-Key", secret: KEY, checkPath: "/me", enabled: true, testAccount: true } });
    if (!saved.ok) throw new Error(`${saved.error} ${JSON.stringify(saved.fieldErrors)}`);
    const [row] = await db.insert(schema.writeRecipes).values({ projectId, targetId: made.id, source: "traffic", recipe, confirmedAt: now, confirmedBy: LOCAL_USER_ID, createdAt: now, updatedAt: now }).returning({ id: schema.writeRecipes.id });
    const own = { ...recipe, id: row?.id ?? "" };
    await db.update(schema.writeRecipes).set({ recipe: own }).where(eq(schema.writeRecipes.id, own.id));
    const approval = disposable ? await approvalOf(db, made.id) : undefined;
    const [target] = await db.select().from(schema.targets).where(eq(schema.targets.id, made.id));
    if (!target) throw new Error("no target");
    const scanId = await createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, approval });
    const [scan] = await db.select().from(schema.scans).where(eq(schema.scans.id, scanId));
    if (!scan?.targetSnapshot) throw new Error("no scan");
    return { target, identity: { id: saved.value.id, label: "alice" }, recipe: own, scanId, scan, snapshot: scan.targetSnapshot };
  }
  /** The proxy as `runScan` starts it, with the identity signed in. */
  async function proxyFor(made: Awaited<ReturnType<typeof setup>>): Promise<EgressProxy> {
    const permission = writePermission({ snapshot: made.snapshot, config: made.scan.config }, { target: made.target, confirmed: [made.recipe] });
    const network = await createScanNetwork(made.scanId, docker);
    const proxy = await startEgressProxy({ scanId: made.scanId, network, scope: made.target.scope, ...(permission.ok ? { writes: permission.writes } : {}), changes: changeLedger(db, systemClock, { projectId, targetId: made.target.id, scanId: made.scanId, targetName: made.target.name, baseUrl: made.target.baseUrl }) }, docker);
    await signIn(db, systemClock, proxy, made.identity.id, made.target.baseUrl);
    return proxy;
  }
  const canaries = (scanId: string) => db.select().from(schema.writeCanaries).where(eq(schema.writeCanaries.scanId, scanId)).orderBy(schema.writeCanaries.createdAt);
  const proxyLog = async (scanId: string) => {
    const lines = await db.select({ line: schema.scanStepLogs.line }).from(schema.scanStepLogs).where(eq(schema.scanStepLogs.scanId, scanId));
    return lines.map((row) => row.line).join("\n");
  };

  test("a target that is not disposable: the server queues no writes, and the proxy refuses them", async () => {
    const made = await setup("Not disposable", false);
    expect(made.snapshot.disposable).toBeUndefined();
    expect(made.scan.config.writeRecipes).toBeUndefined();
    const proxy = await proxyFor(made);
    try {
      await expect(proxy.writes(true)).rejects.toThrow("not marked disposable");
      const store = canaryStore(db, systemClock, { projectId, targetId: made.target.id, scanId: made.scanId });
      expect(await createCanary(store, proxy, { recipe: made.recipe, origin: BASE, identity: made.identity })).toMatchObject({ state: "not_made", id: null });
    } finally {
      await cleanupScan(made.scanId, docker);
    }
    expect(changes).toEqual([]);
  });

  test("a whole scan of a disposable target takes the confirmed recipes along, and leaves the target as it was", async () => {
    test.setTimeout(10 * 60_000);
    const made = await setup("Disposable scan");
    expect(made.snapshot.disposable?.confirmedAt).toBe(made.target.disposableConfirmedAt?.toISOString());
    expect(made.scan.config.writeRecipes).toEqual([made.recipe]);
    await runScan({ ...deps(), workerStartedAt: systemClock.now() }, made.scanId);
    expect(await proxyLog(made.scanId)).toContain("Write tests: allowed for 1 confirmed recipe(s), at most 30 changes.");
    const records = await canaries(made.scanId);
    expect(records.length).toBeGreaterThan(0);
    expect(records.every((one) => one.state === "removed")).toBe(true);
    // Each one made was deleted, and the note that was there before was never asked about.
    expect(changes.filter((one) => one === "POST /notes")).toHaveLength(records.length);
    expect(changes.filter((one) => one !== "POST /notes" && !records.some((record) => one === `DELETE /notes/${record.recordId}`))).toEqual([]);
    expect([...notes.entries()]).toEqual([["1", "a person's own note"]]);
    const [ended] = await db.select({ summary: schema.scans.summary }).from(schema.scans).where(eq(schema.scans.id, made.scanId));
    expect(ended?.summary?.writeTests?.map((row) => row.outcome)).toEqual(["held"]);
    expect(leftovers()).toBe("");
  });

  test("a setting that is turned off while the scan waits is seen by the worker", async () => {
    test.setTimeout(10 * 60_000);
    const made = await setup("Turned off");
    await db.update(schema.targets).set({ disposableConfirmedAt: null }).where(eq(schema.targets.id, made.target.id));
    await runScan({ ...deps(), workerStartedAt: systemClock.now() }, made.scanId);
    expect(await proxyLog(made.scanId)).toContain("Write tests: not allowed. The target, its recipes, its recovery check or the reviewed templates were changed after the scan was approved.");
    expect(changes).toEqual([]);
  });

  test("a record is made, written down and removed through the scan's own proxy", async () => {
    const made = await setup("Live clean-up");
    const proxy = await proxyFor(made);
    try {
      await proxy.writes(true);
      const store = canaryStore(db, systemClock, { projectId, targetId: made.target.id, scanId: made.scanId });
      const canary = await createCanary(store, proxy, { recipe: made.recipe, origin: BASE, identity: made.identity });
      expect(canary.state).toBe("created");
      expect(notes.get(canary.id ?? "")).toBe(canary.marker);
      await proxy.writes(false);
      expect(await cleanUpCanaries(deps(), made.scanId, proxy)).toEqual({ removed: 1, left: 0 });
    } finally {
      await cleanupScan(made.scanId, docker);
    }
    expect([...notes.values()]).toEqual(["a person's own note"]);
    expect(await canaries(made.scanId)).toMatchObject([{ state: "removed" }]);
    expect(leftovers()).toBe("");
  });

  test("after a crash the next worker removes what it can prove is Qaphela's, and lists the rest", async () => {
    test.setTimeout(5 * 60_000);
    const made = await setup("Crash");
    const off = await setup("Crash, then not disposable");
    const at = { projectId, targetId: made.target.id, scanId: made.scanId };
    const store = canaryStore(db, systemClock, at);
    const proxy = await proxyFor(made);
    await proxy.writes(true);
    const ids: string[] = [];
    for (let i = 0; i < 3; i++) ids.push((await createCanary(store, proxy, { recipe: made.recipe, origin: BASE, identity: made.identity })).id ?? "");
    const [kept = "", reused = "", already = ""] = ids;
    notes.set(reused, "somebody's new note");
    notes.delete(already);
    // Written down, and then the worker died before the target answered.
    await store.plan({ marker: `qaphela-${"d".repeat(24)}`, recipe: made.recipe, identityId: made.identity.id, identityLabel: "alice" });
    notes.set("300", `qaphela-${"e".repeat(24)}`);
    const other = canaryStore(db, systemClock, { ...at, targetId: off.target.id, scanId: off.scanId });
    await other.plan({ marker: `qaphela-${"e".repeat(24)}`, recipe: off.recipe, identityId: off.identity.id, identityLabel: "alice" });
    await other.settle(`qaphela-${"e".repeat(24)}`, { state: "created", recordId: "300", note: null });
    await db.update(schema.targets).set({ disposableConfirmedAt: null }).where(eq(schema.targets.id, off.target.id));
    for (const id of [made.scanId, off.scanId]) await db.update(schema.scans).set({ status: "running" }).where(eq(schema.scans.id, id));
    changes.length = 0;

    // The proxy container of the dead worker still runs. The new worker clears it and starts its own.
    const child = spawn(process.execPath, ["--import", "tsx", "worker/index.ts"], { env: { ...process.env, DATABASE_URL: url.toString() }, stdio: ["ignore", "pipe", "pipe"] });
    workers.push(child);
    let output = "";
    for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk: Buffer) => (output += chunk.toString()));
    await expect.poll(() => output, { timeout: 120_000 }).toContain("Ready.");
    expect(output).toContain("Test records of 2 interrupted scan(s): 2 removed, 3 left.");

    expect(changes).toEqual([`DELETE /notes/${kept}`]);
    expect([...notes.entries()].sort()).toEqual([["1", "a person's own note"], [reused, "somebody's new note"], ["300", `qaphela-${"e".repeat(24)}`]].sort());
    const rows = await canaries(made.scanId);
    expect(rows.map((row) => [row.recordId, row.state])).toEqual([[kept, "removed"], [reused, "left"], [already, "removed"], [null, "left"]]);
    expect(rows[1]?.note).toContain("does not hold its marker");
    expect(rows[3]?.note).toContain("Look for its marker");
    expect((await canaries(off.scanId))[0]).toMatchObject({ state: "left", note: "The target is not marked as disposable. So nothing was sent to it." });
    expect(output).not.toContain(KEY);
    expect(leftovers()).toBe("");
  });

  test("a target that is down is tried again at the next start", async () => {
    test.setTimeout(3 * 60_000);
    const made = await setup("Down");
    const store = canaryStore(db, systemClock, { projectId, targetId: made.target.id, scanId: made.scanId });
    const marker = `qaphela-${"f".repeat(24)}`;
    notes.set("400", marker);
    await store.plan({ marker, recipe: made.recipe, identityId: made.identity.id, identityLabel: "alice" });
    await store.settle(marker, { state: "created", recordId: "400", note: null });
    app.closeAllConnections();
    await new Promise((resolve) => app.close(resolve));
    expect(await cleanUpCanaries(deps(), made.scanId)).toEqual({ removed: 0, left: 1 });
    expect((await canaries(made.scanId))[0]).toMatchObject({ state: "created", note: expect.stringContaining("tried again") });
    await new Promise<void>((resolve) => void app.listen(PORT, "127.0.0.1", resolve));
    expect(await cleanUpCanaries(deps(), made.scanId)).toEqual({ removed: 1, left: 0 });
    expect(notes.has("400")).toBe(false);
  });
});

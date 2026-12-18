import { type ChildProcess, spawn } from "node:child_process";
import http from "node:http";
import { expect, test } from "@playwright/test";
import { eq } from "drizzle-orm";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { Pool } from "pg";
import { PgBoss } from "pg-boss";
import * as schema from "@/db/schema";
import { ensureLocalUser, LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { QUEUE_OPTIONS, QUEUES } from "@/lib/scan/queue";
import { createScan } from "@/lib/scan/run-scan";
import { leftovers, query } from "./helpers";

/**
 * More than one scan worker, as real processes on a real queue: a scan is never lost, and a running
 * one is never cut off. In a database of its own, so the worker that the other tests use is not asked
 * to step down. No scan may be running elsewhere: a worker clears leftover containers when it starts.
 */

const NAME = "qaphela_worker_test";
const url = new URL(process.env.DATABASE_URL ?? "");
url.pathname = `/${NAME}`;

// Slow to answer, so a scan of it lasts long enough for another worker to start.
const slow = http.createServer((_req, res) => void setTimeout(() => res.writeHead(200, { "content-type": "text/html" }).end("<title>Slow</title>hi"), 1500));

let pool: Pool;
let db: NodePgDatabase<typeof schema>;
let boss: PgBoss;
let projectId = "";
const started: Worker[] = [];

class Worker {
  readonly child: ChildProcess;
  output = "";
  readonly ended: Promise<number | null>;
  constructor() {
    this.child = spawn(process.execPath, ["--import", "tsx", "worker/index.ts"], { env: { ...process.env, DATABASE_URL: url.toString() }, stdio: ["ignore", "pipe", "pipe"] });
    for (const stream of [this.child.stdout, this.child.stderr]) stream?.on("data", (chunk: Buffer) => (this.output += chunk.toString()));
    this.ended = new Promise((resolve) => this.child.on("exit", (code) => resolve(code)));
    started.push(this);
  }
  says(text: string | RegExp, timeout = 30_000) {
    return expect.poll(() => this.output, { timeout }).toMatch(text);
  }
}

const statusOf = async (id: string) => (await db.select({ status: schema.scans.status, error: schema.scans.error }).from(schema.scans).where(eq(schema.scans.id, id)))[0];
const toolsOf = async (id: string) => (await db.select().from(schema.scanSteps).where(eq(schema.scanSteps.scanId, id)).orderBy(schema.scanSteps.position)).map((step) => step.tool);
const send = (scanId: string) => boss.send(QUEUES.scan, { scanId });

async function newScan(name: string): Promise<string> {
  const [target] = await db
    .insert(schema.targets)
    .values({ projectId, name, baseUrl: "http://localhost:4407/", scope: { origins: [{ host: "localhost", port: 4407 }], pathPrefixes: ["/"] }, profile: "recon", createdAt: systemClock.now(), updatedAt: systemClock.now() })
    .returning({ id: schema.targets.id });
  return createScan(db, systemClock, { targetId: target?.id ?? "", userId: LOCAL_USER_ID });
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  await query(`drop database if exists ${NAME} with (force)`);
  await query(`create database ${NAME}`);
  pool = new Pool({ connectionString: url.toString() });
  db = drizzle(pool, { schema });
  await migrate(db, { migrationsFolder: "db/migrations" });
  await ensureLocalUser(db, systemClock);
  const [project] = await db.insert(schema.projects).values({ name: "Workers", createdAt: systemClock.now(), updatedAt: systemClock.now() }).returning({ id: schema.projects.id });
  projectId = project?.id ?? "";
  boss = new PgBoss({ connectionString: url.toString(), supervise: false, schedule: false });
  boss.on("error", () => {});
  await boss.start();
  for (const name of Object.values(QUEUES)) await boss.createQueue(name, QUEUE_OPTIONS);
  await new Promise<void>((resolve) => slow.listen(4407, resolve));
});

test.afterAll(async () => {
  for (const worker of started) worker.child.kill("SIGKILL");
  await Promise.all(started.map((worker) => worker.ended));
  slow.closeAllConnections();
  slow.close();
  await boss?.stop({ graceful: false });
  await pool?.end();
  await query(`drop database if exists ${NAME} with (force)`);
});

test("a newer worker waits for the running scan, then takes over", async () => {
  test.setTimeout(6 * 60_000);
  const old = new Worker();
  await old.says("Ready.");
  const first = await newScan("First");
  await send(first);
  await expect.poll(async () => (await statusOf(first))?.status, { timeout: 30_000 }).toBe("running");

  const fresh = new Worker();
  await old.says("started later is taking over");
  await fresh.says("waiting for it to finish its job");
  // Queued during the handover: it is for the newer one.
  const second = await newScan("Second");
  await send(second);
  expect(await statusOf(first)).toMatchObject({ status: "running" });
  expect(fresh.output).not.toContain("Ready.");

  expect(await old.ended).toBe(0);
  expect(await statusOf(first)).toEqual({ status: "done", error: null });
  await expect.poll(async () => (await statusOf(second))?.status, { timeout: 180_000 }).toBe("done");
  expect(old.output).not.toContain(second);
  // The line is written after the status, so wait for it.
  await fresh.says(`scan ${second} finished`);
  expect(fresh.output).not.toContain("interrupted");
});

test("a worker that missed an update leaves the scan in the queue and ends; the next one runs it", async () => {
  test.setTimeout(6 * 60_000);
  const outdated = started.at(-1) as Worker;
  const id = await newScan("From a newer version");
  const own = await toolsOf(id);
  // What a newer dashboard would do: plan a step that this worker does not have.
  await db.insert(schema.scanSteps).values({ scanId: id, projectId, position: own.length, tool: "from-the-future", title: "Not known yet" });
  await send(id);

  expect(await outdated.ended).toBe(1);
  expect(outdated.output).toContain("This worker is older than the dashboard that queued the scan.");
  expect(await statusOf(id)).toEqual({ status: "queued", error: null });
  expect(await toolsOf(id)).toEqual([...own, "from-the-future"]);

  // Started after the scan was queued, so this one is the newer side: it plans the steps again.
  const current = new Worker();
  await expect.poll(async () => (await statusOf(id))?.status, { timeout: 180_000 }).toBe("done");
  expect(await toolsOf(id)).toEqual(own);
  expect(current.output).toContain(`scan ${id} finished`);
});

test("a worker that died does not block the next one, and its scan is marked", async () => {
  test.setTimeout(3 * 60_000);
  const dying = started.at(-1) as Worker;
  const id = await newScan("Cut off");
  await send(id);
  await expect.poll(async () => (await statusOf(id))?.status, { timeout: 30_000 }).toBe("running");
  dying.child.kill("SIGKILL");
  await dying.ended;

  const next = new Worker();
  await next.says("Ready.");
  expect(await statusOf(id)).toEqual({ status: "failed", error: "The worker stopped while this scan was running." });
  expect(leftovers()).toBe("");
});

test("of three workers started together, one is left", async () => {
  test.setTimeout(2 * 60_000);
  const before = started.at(-1) as Worker;
  const three = [new Worker(), new Worker(), new Worker()];
  expect(await before.ended).toBe(0);
  await expect.poll(() => three.filter((worker) => worker.child.exitCode === null).length, { timeout: 60_000 }).toBe(1);
  const left = three.find((worker) => worker.child.exitCode === null) as Worker;
  await left.says("Ready.");
  expect(three.filter((worker) => worker !== left).map((worker) => worker.child.exitCode)).toEqual([0, 0]);
});

test("a worker whose database connection is cut takes the lease again and goes on", async () => {
  test.setTimeout(3 * 60_000);
  const worker = started.find((one) => one.child.exitCode === null && one.child.signalCode === null) as Worker;
  await pool.query("select pg_terminate_backend(pid) from pg_stat_activity where application_name = 'qaphela-worker' and datname = $1", [NAME]);
  await worker.says("Lost the database connection");
  const id = await newScan("After the cut");
  await send(id);
  await expect.poll(async () => (await statusOf(id))?.status, { timeout: 120_000 }).toBe("done");
  expect(worker.child.exitCode).toBeNull();
});

import { and, desc, eq, inArray, sql } from "drizzle-orm";
import { accessRules, scanIdentities, scans } from "@/db/schema";
import { IMAGES } from "@/lib/docker/images";
import { runContainer } from "@/lib/docker/run";
import type { Subject } from "@/lib/engine/access";
import { testWrites, type WriteRow } from "@/lib/engine/write-tests";
import { canariesOf, canaryStore, cleanUpCanaries, createCanary } from "@/lib/writes/canaries";
import { unsettledOn } from "@/lib/writes/changes";
import { browserName, CHROMIUM, dumpDomCommand } from "@/lib/runners/chromium";
import { inScope } from "@/lib/scope";
import { askAs } from "../ask";
import { cleanDraft } from "../clean-draft";
import { StepError, StepSkip } from "../steps";
import { withRoles } from "./roles";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";

/**
 * Make records of our own and let everybody else try to read, change and delete them (lib/engine/write-tests.ts).
 * Every record is written down before it is made, and removed when the step ends, however it ends.
 *
 * A recipe that names a page is also looked at in a browser (Phase 5): the Chromium of the pinned crawler
 * image, in a container whose only way out is the proxy port of the record's owner. That port only reads,
 * on every profile, so the page's own scripts can change nothing either.
 */
export const writesStep: ToolStep = async (env) => {
  const { db, clock } = env.ctx;
  const { recipes, refused } = env.state.writes;
  if (refused) throw new StepSkip(`Not run: ${refused}`);
  const unsettled = await unsettledOn(db, { targetId: env.targetId, baseUrl: env.baseUrl });
  if (unsettled) throw new StepSkip(`Not run: ${unsettled}`);
  const lost = await env.state.stillContained();
  if (lost) throw new StepSkip(`Not run: ${lost}`);
  const ids = [...env.state.sessions.keys()];
  if (ids.length === 0) throw new StepSkip("Not run: no identity is signed in, so there is nobody to make a record.");

  const [identities, rules] = await Promise.all([
    db.select({ id: scanIdentities.id, label: scanIdentities.label, role: scanIdentities.role, settings: scanIdentities.settings }).from(scanIdentities).where(and(eq(scanIdentities.targetId, env.targetId), inArray(scanIdentities.id, ids))).orderBy(scanIdentities.createdAt),
    db.select().from(accessRules).where(eq(accessRules.targetId, env.targetId)),
  ]);
  // What the last scan had no requests left for goes first, so that every recipe gets its turn.
  const [last] = await db.select({ summary: scans.summary }).from(scans).where(and(eq(scans.targetId, env.targetId), sql`${scans.summary} ? 'writeTests'`)).orderBy(desc(scans.queuedAt)).limit(1);
  const missed = new Set((last?.summary?.writeTests ?? []).filter((row) => row.outcome === "untested").map((row) => row.recipe));
  const inTurn = [...recipes].sort((a, b) => Number(missed.has(b.name)) - Number(missed.has(a.name)));
  const { origin } = new URL(env.baseUrl);
  const subjects = await withRoles(env, [
    { id: null, label: "Signed out", role: "", markers: [] },
    ...identities.map((i) => ({ id: i.id, label: i.label, role: i.role, markers: i.settings.markers ?? [], username: i.settings.username, checkUrl: origin + i.settings.checkPath })),
  ] satisfies Subject[]);
  const store = canaryStore(db, clock, { projectId: env.projectId, targetId: env.targetId, scanId: env.scanId });
  const going = () => {
    if (env.signal.aborted) throw new StepError("Cancelled.");
  };

  /** Before the first recipe it was just asked. Before each of the others it is asked again. */
  let checkedFor: string | null = null;
  const contained = async (recipe: string) => {
    const before = checkedFor;
    if (before === recipe) return;
    const gone = before === null ? null : await env.state.stillContained();
    if (gone) throw new StepError(`Stopped before the next recipe: ${gone} What was made is removed.`);
    checkedFor = recipe;
  };

  /** Asked once, when the first page is loaded. */
  let browser: string | null = null;
  const browse = async (as: string, url: string) => {
    going();
    const proxyUrl = env.state.sessions.get(as);
    browser ??= browserName((await runContainer({ scanId: env.scanId, image: IMAGES.katana.ref, entrypoint: [CHROMIUM], cmd: ["--version"], timeoutMs: 30_000, signal: env.signal }, env.docker)).stdout);
    if (!proxyUrl || !/^https?:\/\//.test(url) || !inScope(env.scope, url).allowed) return { dom: null, browser };
    // The page is the target's and is read by nothing but the check for the mark. It is not written to the log.
    const run = await runContainer(
      { scanId: env.scanId, network: env.network, image: IMAGES.katana.ref, entrypoint: [CHROMIUM], cmd: dumpDomCommand({ url, proxyUrl }), env: { HOME: "/tmp" }, memoryMb: 2048, cpus: 2, pidsLimit: 1024, tmpfsMb: 512, timeoutMs: 60_000, maxStdoutBytes: 4 * 1024 * 1024, signal: env.signal },
      env.docker,
    );
    going();
    return { dom: run.timedOut || run.exitCode !== 0 ? null : run.stdout, browser };
  };

  const mark = egressMark(env);
  let result: Awaited<ReturnType<typeof testWrites>>;
  let cleaned = { removed: 0, left: 0 };
  try {
    await env.proxy.writes(true);
    result = await testWrites({
      origin,
      recipes: inTurn,
      subjects,
      mayRead: (route, subject) => rules.some((rule) => rule.route === route && rule.identityId === subject && rule.expected === "allow"),
      create: async (recipe, identity, render) => {
        going();
        await contained(recipe.id);
        return createCanary(store, env.proxy, { recipe, origin, identity, ...(render ? { render } : {}) });
      },
      browse,
      remove: async (marker) => {
        going();
        const done = await env.proxy.removeCanary(marker);
        if (done.gone) await store.settle(marker, { state: "removed", note: null });
        return { gone: done.gone === true, ...(done.problem ? { problem: done.problem } : {}) };
      },
      send: async (ask) => {
        going();
        return env.proxy.write(ask);
      },
      ask: (as, url) => askAs(env, as, url),
      alive: async (id) => {
        going();
        return env.proxy.verify(id);
      },
    });
  } finally {
    await env.proxy.writes(false).catch(() => {});
    cleaned = await cleanUpCanaries({ db, clock, docker: env.docker }, env.scanId, env.proxy).catch((error) => {
      // The scan tries once more when it ends, and the next worker after that.
      console.error("[writes] cleanup", error);
      return cleaned;
    });
  }
  going();

  env.state.writeTests = result.rows;
  for (const note of result.notes) env.log.system(note);
  for (const row of result.rows) env.log.system(`${row.request}, ${row.owner}'s record, as ${row.as ?? "a visitor"}: ${OUTCOME[row.outcome]}. ${row.detail}`);

  // It cannot happen: the ledger decides it. If it ever does, the scan must say so.
  const canaries = await canariesOf(db, env.scanId);
  const own = new Set(canaries.map((one) => one.recordId));
  const strange = (await egressSince(env, mark)).filter((entry) => entry.decision === "allow" && (entry.kind === "write" ? entry.op !== "create" && entry.record !== "none" && !own.has(entry.record ?? "") : entry.kind !== "login" && !READS.includes(entry.method)));
  if (strange.length > 0) throw new StepError(`This step sent ${plural(strange.length, "request")} about a record that the scan did not make. That is a fault in Qaphela. Please do not use this scan.`);

  const stored = await env.store(result.findings.map(({ draft, as }) => ({ ...cleanDraft(draft), seenAs: as })));
  const count = (outcome: WriteRow["outcome"]) => result.rows.filter((row) => row.outcome === outcome).length;
  const removed = canaries.filter((one) => one.state === "removed").length;
  const there = canaries.filter((one) => one.state !== "removed" && one.state !== "not_made").length;
  const open = count("unclear") + count("untested");
  const pages = result.rows.filter((row) => row.action === "render" && row.outcome !== "untested").length;
  return {
    summary:
      `Tested ${plural(recipes.length, "recipe")} in ${plural(result.rows.length, "attempt")}: ${count("broken")} got through, ${count("held")} did not.` +
      (pages > 0 ? ` ${plural(pages, "page was", "pages were")} loaded in a browser to see how it shows a record's text.` : "") +
      (count("ask") > 0 ? ` ${plural(count("ask"), "attempt")} by an administrator worked, which a person has to judge.` : "") +
      (open > 0 ? ` ${plural(open, "attempt")} proved nothing.` : "") +
      ` ${plural(removed, "test record")} removed, ${there} left. ${storedSentence(stored)}`,
    value: undefined,
  };
};

/** What only reads, by the proxy's own rule. A browser that loads a page can ask with any of them, and the port it goes through lets no other out. */
const READS = ["GET", "HEAD", "OPTIONS", "CONNECT"];
const OUTCOME: Record<WriteRow["outcome"], string> = { broken: "got through", held: "did not get through", ask: "got through, for a person to judge", unclear: "says nothing", untested: "not tested" };

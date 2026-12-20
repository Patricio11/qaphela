import { randomBytes, randomInt } from "node:crypto";
import { eq, inArray } from "drizzle-orm";
import { findings, observations } from "@/db/schema";
import { IMAGES } from "@/lib/docker/images";
import { runContainer } from "@/lib/docker/run";
import { addressesGiven, addressesNamed, addressLine, gitFolderOf, hashIn, headOf, judgeSource, looksLikeObject, madeUpObject, objectPath, packedHash, type SourceSeen } from "@/lib/engine/link-tests";
import { cookieProbeUrl, cookiesRead, declaredBy, scriptAt, sessionIn } from "@/lib/engine/path-facts";
import type { Facts } from "@/lib/engine/types";
import { type Candidate, judgeFile, judgeScript, judgeSql, linkDraft, planVerification, type SqlAnswer, type SqlAsk, sqlAsks, type Stored, TOOL, verdictDraft, type Verdict } from "@/lib/engine/verify";
import { browserName, CHROMIUM, dumpDomCommand } from "@/lib/runners/chromium";
import { inScope } from "@/lib/scope";
import { askAs } from "../ask";
import { commitInSource } from "../source-commit";
import { StepError, StepSkip } from "../steps";
import { plural, type ToolStep } from "../tool-env";

/**
 * The verification stage (lib/engine/verify.ts): what the scanners of this scan reported is tested again
 * by a second method. A file is fetched once more and looked at by its form. A page with a script in
 * its address is loaded in a browser, on a Deep scan only, with the script changed into a harmless mark.
 * Everything goes through the proxy, as a visitor.
 */
/** No more .git folders of one scan are compared with the source than this. */
const MOST_FOLDERS = 2;

/** What the first tool said of a finding, not what the rating made of it: an observation of the stage is rated when it is stored. */
function keptOf(stored: typeof findings.$inferSelect): Stored {
  const { fingerprint, title, category, cwe, confidence, location, description, remediation, references, cvssVector } = stored;
  const [severity, severityReasons] = [stored.baseSeverity ?? stored.severity, stored.baseSeverityReasons ?? stored.severityReasons];
  return { fingerprint, title, category, cwe, severity, severityReasons, confidence, location, description, remediation, references, ...(cvssVector ? { cvssVector } : {}) };
}

/**
 * Asks a .git folder that the site hands out which commit it is at, looks for that commit in the source
 * that was scanned, and fetches the object of the commit and, as a control, one that cannot exist. Five reads at most, as a visitor. Nothing of
 * what comes back is kept but the commit.
 */
async function sourceSeen(env: Parameters<ToolStep>[0], folder: string): Promise<SourceSeen> {
  const none = (why: string): SourceSeen => ({ folder, hash: null, why, inSource: null, object: null });
  const head = await askAs(env, null, `${folder}HEAD`);
  if (head.blocked) return none(head.blocked);
  const at = head.status >= 200 && head.status < 300 ? headOf(head.body) : null;
  if (at === null) return none("the folder did not say which commit it is at");
  let hash = "hash" in at ? at.hash : null;
  if ("ref" in at) {
    const branch = await askAs(env, null, `${folder}${at.ref}`);
    hash = branch.status >= 200 && branch.status < 300 ? hashIn(branch.body) : null;
    if (hash === null) {
      const packed = await askAs(env, null, `${folder}packed-refs`);
      hash = packed.status >= 200 && packed.status < 300 ? packedHash(packed.body, at.ref) : null;
    }
    if (hash === null) return none("the folder names a branch and did not hand out the commit of it");
  }
  if (hash === null) return none("the folder did not say which commit it is at");
  const inSource = env.state.repoPath ? await commitInSource(env.state.repoPath, hash) : null;
  if (!inSource) return { folder, hash, inSource, object: null };
  const object = looksLikeObject(await askAs(env, null, `${folder}${objectPath(hash)}`));
  if (!object) return { folder, hash, inSource, object };
  // The control: an object that cannot exist has to be refused, or the answer above says nothing.
  const control = await askAs(env, null, `${folder}${madeUpObject(randomBytes(20).toString("hex"))}`);
  return { folder, hash, inSource, object, control: !control.blocked && (control.status < 200 || control.status >= 300) };
}

export const verifyStep: ToolStep = async (env) => {
  const { db } = env.ctx;
  const inside = (url: string) => /^https?:\/\//.test(url) && inScope(env.scope, url).allowed;

  // What this scan saw, with the rules that said it. A test of an earlier scan is no report of this one.
  const said = await db
    .select({ findingId: observations.findingId, ruleId: observations.ruleId, tool: observations.tool, identity: observations.identity })
    .from(observations)
    .where(eq(observations.scanId, env.scanId));
  const reports = said.filter((one) => one.tool !== TOOL);
  const ids = [...new Set(reports.map((one) => one.findingId))];
  const rows = ids.length === 0 ? [] : await db.select().from(findings).where(inArray(findings.id, ids));
  const candidates: Candidate[] = rows.map((row) => {
    const own = reports.filter((one) => one.findingId === row.id);
    return { fingerprint: row.fingerprint, location: row.location, rules: [...new Set(own.map((one) => one.ruleId))].sort(), signedInOnly: own.every((one) => one.identity !== null) };
  });

  const crawled = env.state.siteMap.filter((one) => one.method === "GET" && !one.identity && inside(one.url)).map((one) => one.url);
  const plan = planVerification(candidates, {
    scripts: env.profile === "deep",
    numbers: () => [randomInt(10_007, 99_991), randomInt(10_007, 99_991)],
    // What the crawl saw as a visitor, for the value a page shows something for. Nothing else is taken from
    // the crawl: this step asks only where a finding is, so it is not in HANDED_THE_CRAWL (lib/engine/diff.ts).
    crawled,
  });
  for (const line of plan.left) env.log.system(line);

  // For attack paths: what the findings of this scan give and need, by the table of their rules.
  const declares = (row: (typeof rows)[number], side: "gives" | "needs", kind: string) =>
    reports.some((one) => one.findingId === row.id && (declaredBy(one.ruleId, row.location)?.[side] ?? []).some((fact) => fact.kind === kind));
  // A link through the source is tested when this scan saw both ends of one: a .git folder that is handed out, and something in the source.
  const folders = rows.some((row) => declares(row, "needs", "source")) ? rows.filter((row) => declares(row, "gives", "source") && gitFolderOf(row.location.value) !== null && inside(row.location.value)).slice(0, MOST_FOLDERS) : [];
  if (plan.probes.length === 0 && folders.length === 0) throw new StepSkip("Not run: the scanners reported nothing that a second method is built for. Such a finding says \"not verified\".");

  let browser = "Chromium";
  if (plan.probes.some((probe) => probe.method === "script")) {
    const version = await runContainer({ scanId: env.scanId, image: IMAGES.katana.ref, entrypoint: [CHROMIUM], cmd: ["--version"], timeoutMs: 30_000, signal: env.signal }, env.docker);
    browser = browserName(version.stdout);
  }

  const counts = { verified: 0, refuted: 0, undecided: 0 };
  const drafts = [];
  for (const probe of plan.probes) {
    if (env.signal.aborted) throw new StepError("Cancelled.");
    const stored = rows.find((row) => row.fingerprint === probe.fingerprint);
    if (!stored) continue;
    let verdict: Verdict;
    let facts: Facts | undefined;
    const load = (url: string) =>
      runContainer(
        {
          scanId: env.scanId,
          network: env.network,
          image: IMAGES.katana.ref,
          entrypoint: [CHROMIUM],
          cmd: dumpDomCommand({ url, proxyUrl: env.proxy.proxyUrl }),
          env: { HOME: "/tmp" },
          memoryMb: 2048,
          cpus: 2,
          pidsLimit: 1024,
          tmpfsMb: 512,
          timeoutMs: 60_000,
          maxStdoutBytes: 4 * 1024 * 1024,
          signal: env.signal,
        },
        env.docker,
      );
    if (!inside(probe.url)) {
      verdict = { reason: "A second method could not tell: the address is outside the scope.", evidence: [`GET ${probe.url}`, "Not sent."] };
    } else if (probe.method === "file") {
      const answer = await askAs(env, null, probe.url);
      verdict = judgeFile(probe, answer);
      // A specification that is handed out: which addresses does it name where this scan found something?
      if (verdict.verification === "verified" && probe.form === "openapi") {
        const origin = new URL(probe.url).origin;
        const patterns = addressesNamed(answer.body, origin);
        const given = patterns === null ? [] : addressesGiven(patterns, origin, rows.filter((row) => declares(row, "needs", "address")).map((row) => row.location), crawled);
        if (given.length > 0) facts = { gives: given };
        verdict = { ...verdict, evidence: [...verdict.evidence, addressLine(patterns, given)] };
      }
    } else if (probe.method === "sql") {
      // Two rounds of the same reads, as a visitor: the value alone, and with a condition that is true and one that is not.
      const asks = sqlAsks(probe) ?? [];
      const answers = new Map<SqlAsk["id"], [SqlAnswer, SqlAnswer]>();
      const first: SqlAnswer[] = [];
      for (const ask of asks) first.push(await askAs(env, null, ask.url));
      for (const [index, ask] of asks.entries()) {
        if (env.signal.aborted) throw new StepError("Cancelled.");
        const one = first[index];
        if (one) answers.set(ask.id, [one, await askAs(env, null, ask.url)]);
      }
      // The pages are the target's and are only compared with each other. None is kept or written to the log.
      verdict = judgeSql(probe, asks, answers);
    } else {
      // The page is the target's and is read by nothing but the check for the mark. It is not written to the log.
      const run = await load(probe.url);
      if (env.signal.aborted) throw new StepError("Cancelled.");
      verdict = judgeScript(probe, run.timedOut || run.exitCode !== 0 ? null : run.stdout, browser);
      // The script runs. For attack paths, the same page once more: which cookies can a script of it read?
      // The browser is a visitor's and new, so they are cookies the target gave to this one page load. Only names are kept.
      const again = verdict.verification === "verified" ? cookieProbeUrl(probe.url, probe.param) : null;
      if (again !== null) {
        const second = await load(again);
        if (env.signal.aborted) throw new StepError("Cancelled.");
        const names = cookiesRead(second.timedOut || second.exitCode !== 0 ? null : second.stdout);
        const origin = new URL(probe.url).origin;
        facts = { gives: [scriptAt(origin)], ...(names && names.length > 0 ? { shown: names.map((name) => sessionIn(origin, name)) } : {}) };
        verdict = {
          ...verdict,
          evidence: [...verdict.evidence, names === null ? "Loaded once more, to see which cookies the script can read: the browser could not tell." : names.length === 0 ? "Loaded once more: the script could read no cookie of the page." : `Loaded once more: the script could read the ${names.length === 1 ? "cookie" : "cookies"} ${names.join(", ")}. No value was kept.`],
        };
      }
    }
    counts[verdict.verification ?? "undecided"] += 1;
    const where = new URL(probe.url);
    env.log.system(`${probe.rule} at ${where.pathname}: ${verdict.reason}`);
    drafts.push(verdictDraft(keptOf(stored), probe, verdict, facts));
  }

  // The tests of links: is the repository that the site hands out the source that was scanned?
  let shown = 0;
  for (const row of folders) {
    if (env.signal.aborted) throw new StepError("Cancelled.");
    const seen = judgeSource(await sourceSeen(env, gitFolderOf(row.location.value) as string));
    if (seen.shown) shown += 1;
    env.log.system(`${new URL(row.location.value).pathname}: ${seen.reason}`);
    drafts.push(linkDraft(keptOf(row), "same-source", seen));
  }

  await env.store(drafts);
  const tested = counts.verified + counts.refuted + counts.undecided;
  const links = folders.length > 0 ? ` Tested ${plural(folders.length, "link")} of an attack path: ${shown} shown.` : "";
  return {
    summary: `Tested ${plural(tested, "finding")} of the scanners again by a second method: ${counts.verified} verified, ${counts.refuted} not found again, ${counts.undecided} could not be told.${links}${plan.left.length > 0 ? ` ${plural(plan.left.length, "more was", "more were")} not tested. The log says why.` : ""}`,
    value: undefined,
  };
};

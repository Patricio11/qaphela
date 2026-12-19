import { randomInt } from "node:crypto";
import { eq, inArray } from "drizzle-orm";
import { findings, observations } from "@/db/schema";
import { IMAGES } from "@/lib/docker/images";
import { runContainer } from "@/lib/docker/run";
import { type Candidate, judgeFile, judgeScript, planVerification, type Stored, TOOL, verdictDraft, type Verdict } from "@/lib/engine/verify";
import { browserName, CHROMIUM, dumpDomCommand } from "@/lib/runners/chromium";
import { inScope } from "@/lib/scope";
import { askAs } from "../ask";
import { StepError, StepSkip } from "../steps";
import { plural, type ToolStep } from "../tool-env";

/**
 * The verification stage (lib/engine/verify.ts): what the scanners of this scan reported is tested again
 * by a second method. A file is fetched once more and looked at by its form. A page with a script in
 * its address is loaded in a browser, on a Deep scan only, with the script changed into a harmless mark.
 * Everything goes through the proxy, as a visitor.
 */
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

  const plan = planVerification(candidates, { scripts: env.profile === "deep", numbers: () => [randomInt(10_007, 99_991), randomInt(10_007, 99_991)] });
  for (const line of plan.left) env.log.system(line);
  if (plan.probes.length === 0) throw new StepSkip("Not run: the scanners reported nothing that a second method is built for. Such a finding says \"not verified\".");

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
    if (!inside(probe.url)) {
      verdict = { reason: "A second method could not tell: the address is outside the scope.", evidence: [`GET ${probe.url}`, "Not sent."] };
    } else if (probe.method === "file") {
      verdict = judgeFile(probe, await askAs(env, null, probe.url));
    } else {
      // The page is the target's and is read by nothing but the check for the mark. It is not written to the log.
      const run = await runContainer(
        {
          scanId: env.scanId,
          network: env.network,
          image: IMAGES.katana.ref,
          entrypoint: [CHROMIUM],
          cmd: dumpDomCommand({ url: probe.url, proxyUrl: env.proxy.proxyUrl }),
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
      if (env.signal.aborted) throw new StepError("Cancelled.");
      verdict = judgeScript(probe, run.timedOut || run.exitCode !== 0 ? null : run.stdout, browser);
    }
    counts[verdict.verification ?? "undecided"] += 1;
    const where = new URL(probe.url);
    env.log.system(`${probe.rule} at ${where.pathname}: ${verdict.reason}`);
    const { fingerprint, title, category, cwe, confidence, location, description, remediation, references, cvssVector } = stored;
    // What the first tool said, not what the rating made of it: the verdict is rated when it is stored.
    const [severity, severityReasons] = [stored.baseSeverity ?? stored.severity, stored.baseSeverityReasons ?? stored.severityReasons];
    const kept: Stored = { fingerprint, title, category, cwe, severity, severityReasons, confidence, location, description, remediation, references, ...(cvssVector ? { cvssVector } : {}) };
    drafts.push(verdictDraft(kept, probe, verdict));
  }

  await env.store(drafts);
  const tested = counts.verified + counts.refuted + counts.undecided;
  return {
    summary: `Tested ${plural(tested, "finding")} of the scanners again by a second method: ${counts.verified} verified, ${counts.refuted} not found again, ${counts.undecided} could not be told.${plan.left.length > 0 ? ` ${plural(plan.left.length, "more was", "more were")} not tested. The log says why.` : ""}`,
    value: undefined,
  };
};

import { promises as fs } from "node:fs";
import path from "node:path";
import { IMAGES } from "@/lib/docker/images";
import { normaliseOpengrep } from "@/lib/engine/normalisers/opengrep";
import { PACK_LABELS, PACKS, type PickedPack } from "@/lib/engine/stack";
import { opengrepCommand, PACK_RULES, parseOpengrep } from "@/lib/runners/opengrep";
import { SKIPPED_DIRS } from "@/lib/runners/trivy";
import { StepError } from "../steps";
import { packsFor } from "../stack";
import { plural, storedSentence, type ToolStep } from "../tool-env";
import { runOverSource, sourceFolder } from "./deps";

/**
 * Which framework packs to run (lib/scan/stack.ts). Where the running target was not looked at, as in a
 * retest of a finding of the source, every pack runs: a rule that found something must be able to find it again.
 */
async function pickPacks(env: Parameters<ToolStep>[0]): Promise<PickedPack[]> {
  const picked = await packsFor(env);
  if (picked) return picked;
  env.log.system("The running target was not looked at before this step, so the rules of every framework run.");
  return PACKS.map((pack) => ({ pack, label: PACK_LABELS[pack], why: ["The running target was not looked at before this step, so the rules of every framework ran."], source: false }));
}

/**
 * The source rules: Opengrep with Qaphela's own rules, over the source folder of the project. It reads
 * the folder without a network and read-only, runs nothing of it, and sends nothing to the target.
 */
export const opengrepStep: ToolStep = async (env) => {
  const folder = await sourceFolder(env, "its code read by the source rules");
  const own = await fs.stat(/* turbopackIgnore: true */ path.join(folder, ".semgrepignore")).then(
    () => true,
    () => false,
  );
  if (own) env.log.system("The source has its own .semgrepignore. Opengrep follows it, so what it leaves out is not read here.");

  const picked = await pickPacks(env);
  for (const one of picked) env.log.system(`The rules for ${one.label} run too: ${one.why.join(" ")}${one.source ? "" : " The source folder shows no sign of it, so it may be another application than the one that runs."}`);
  if (picked.length === 0) env.log.system("No sign of Next.js or Laravel was seen, in the source or on the running target, so only the general rules run.");

  const result = await runOverSource(env, folder, { image: IMAGES.opengrep.ref, cmd: opengrepCommand(picked.map((one) => one.pack)), minutes: 15, withoutDatabases: true });
  if (result.stdoutTruncated) throw new StepError("Opengrep's report was too large to read.", result.exitCode);
  const report = result.exitCode === 0 ? parseOpengrep(result.stdout) : null;
  if (!report) throw new StepError(result.timedOut ? "Opengrep did not finish within fifteen minutes and was stopped." : `Opengrep exited with code ${result.exitCode} and wrote no report that can be used.`, result.exitCode);
  for (const error of report.errors.slice(0, 20)) env.log.system(`Not read to its end: ${error}`);

  // Other people's code and what was built: as for the packages and the secrets, it is not the project's own.
  const matches = report.matches.filter((one) => !one.file.split("/").some((part) => SKIPPED_DIRS.includes(part)));
  const drafts = normaliseOpengrep(matches);
  const stored = await env.store(drafts);
  // Which packs ran is kept with the scan: a pack that found nothing ran all the same.
  env.state.packs = picked.map((one) => ({ ...env.state.packs?.find((known) => known.pack === one.pack), pack: one.pack, label: one.label, why: one.why, rules: PACK_RULES[one.pack].length, found: drafts.filter((draft) => PACK_RULES[one.pack].includes(draft.ruleId.replace(/^opengrep:/, ""))).length }));
  return {
    summary: `Read ${plural(report.scanned, "file")} of the source with Qaphela's own rules for JavaScript, TypeScript and PHP${picked.length > 0 ? `, and with the rules for ${picked.map((one) => one.label).join(" and ")}` : ""}: ${plural(drafts.length, "place")} found.${report.errors.length > 0 ? ` ${plural(report.errors.length, "file")} could not be read to the end.` : ""} A line with a nosemgrep comment is not reported. ${storedSentence(stored)}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};

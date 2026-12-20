import { promises as fs } from "node:fs";
import path from "node:path";
import { IMAGES } from "@/lib/docker/images";
import { normaliseOpengrep } from "@/lib/engine/normalisers/opengrep";
import { opengrepCommand, parseOpengrep } from "@/lib/runners/opengrep";
import { SKIPPED_DIRS } from "@/lib/runners/trivy";
import { StepError } from "../steps";
import { plural, storedSentence, type ToolStep } from "../tool-env";
import { runOverSource, sourceFolder } from "./deps";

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

  const result = await runOverSource(env, folder, { image: IMAGES.opengrep.ref, cmd: opengrepCommand(), minutes: 15, withoutDatabases: true });
  if (result.stdoutTruncated) throw new StepError("Opengrep's report was too large to read.", result.exitCode);
  const report = result.exitCode === 0 ? parseOpengrep(result.stdout) : null;
  if (!report) throw new StepError(result.timedOut ? "Opengrep did not finish within fifteen minutes and was stopped." : `Opengrep exited with code ${result.exitCode} and wrote no report that can be used.`, result.exitCode);
  for (const error of report.errors.slice(0, 20)) env.log.system(`Not read to its end: ${error}`);

  // Other people's code and what was built: as for the packages and the secrets, it is not the project's own.
  const matches = report.matches.filter((one) => !one.file.split("/").some((part) => SKIPPED_DIRS.includes(part)));
  const drafts = normaliseOpengrep(matches);
  const stored = await env.store(drafts);
  return {
    summary: `Read ${plural(report.scanned, "file")} of the source with Qaphela's own rules for JavaScript, TypeScript and PHP: ${plural(drafts.length, "place")} found.${report.errors.length > 0 ? ` ${plural(report.errors.length, "file")} could not be read to the end.` : ""} A line with a nosemgrep comment is not reported. ${storedSentence(stored)}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};

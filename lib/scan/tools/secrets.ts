import { promises as fs } from "node:fs";
import path from "node:path";
import { IMAGES } from "@/lib/docker/images";
import { runContainer } from "@/lib/docker/run";
import { normaliseScriptLeaks, normaliseSourceLeaks } from "@/lib/engine/normalisers/secrets";
import { GITLEAKS_ENV, gitleaksScriptsCommand, gitleaksSourceCommand, MOST_SCRIPTS, parseGitleaks, SCRIPTS_DIR } from "@/lib/runners/gitleaks";
import { REPO_DIR, SKIPPED_DIRS } from "@/lib/runners/trivy";
import { inScope } from "@/lib/scope";
import { cleanUrl } from "@/lib/traffic/clean";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";
import { runOverSource, sourceFolder } from "./deps";

/**
 * The secrets steps: keys, tokens and passwords that were written where others can read them.
 * The value of a secret never comes out of the container, and Qaphela never tries one.
 */

const exists = (file: string) =>
  fs.stat(/* turbopackIgnore: true */ file).then(
    () => true,
    () => false,
  );

/** The source folder and its history. It is read without a network, and nothing is sent to the target. */
export const gitleaksStep: ToolStep = async (env) => {
  const folder = await sourceFolder(env, "it read for secrets");
  const history = await exists(path.join(/* turbopackIgnore: true */ folder, ".git"));
  env.log.system(history ? "The source folder has a git history. Every commit is read, not only the files as they are today." : "The source folder has no git history. Its files are read as they lie.");
  for (const own of [".gitleaksignore", ".gitleaks.toml"]) {
    if (await exists(path.join(/* turbopackIgnore: true */ folder, own))) env.log.system(`The source has its own ${own}. gitleaks follows it, so what it leaves out is not reported here.`);
  }

  const result = await runOverSource(env, folder, { image: IMAGES.gitleaks.ref, cmd: gitleaksSourceCommand(history), env: GITLEAKS_ENV, minutes: 15, withoutDatabases: true });
  if (result.stdoutTruncated) throw new StepError("gitleaks' report was too large to read.", result.exitCode);
  const leaks = result.exitCode === 0 ? parseGitleaks(result.stdout, REPO_DIR) : null;
  if (!leaks) throw new StepError(result.timedOut ? "gitleaks did not finish within fifteen minutes and was stopped." : `gitleaks exited with code ${result.exitCode} and wrote no report that can be used.`, result.exitCode);

  // Other people's code and what was built: as for the packages, it is not the project's own.
  const own = leaks.filter((one) => !one.file.split("/").some((part) => SKIPPED_DIRS.includes(part)));
  if (own.length < leaks.length) env.log.system(`Left out ${plural(leaks.length - own.length, "match", "matches")} in folders of other people's code or of built files.`);
  const drafts = normaliseSourceLeaks(own, history);
  const stored = await env.store(drafts);
  return {
    summary: `${history ? "Read every commit of the source" : "Read the files of the source"} for secrets: ${plural(drafts.length, "place")} found. No value was read or tried. ${storedSentence(stored)}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};

/** The scripts the target sends to a visitor's browser. They are fetched through the proxy, with GET only. */
export const scriptSecretsStep: ToolStep = async (env) => {
  const urls = [...new Set(env.state.siteMap.filter((one) => one.kind === "script" && one.method === "GET" && /^https?:\/\//.test(one.url) && inScope(env.scope, one.url).allowed).map((one) => one.url))].sort();
  if (urls.length === 0) throw new StepSkip("Not run: the crawl found no script that the target sends to a browser.");
  const read = urls.slice(0, MOST_SCRIPTS);
  if (read.length < urls.length) env.log.system(`The crawl found ${urls.length} scripts. The first ${MOST_SCRIPTS} are read.`);

  const mark = egressMark(env);
  const { entrypoint, cmd } = gitleaksScriptsCommand(read);
  // On the scan's network, so the proxy is its only way out. Its report is not logged, only what it says about itself.
  const result = await runContainer(
    {
      scanId: env.scanId,
      network: env.network,
      image: IMAGES.gitleaks.ref,
      entrypoint,
      cmd,
      env: { http_proxy: env.proxy.proxyUrl, https_proxy: env.proxy.proxyUrl },
      memoryMb: 1024,
      tmpfsMb: 320,
      timeoutMs: 10 * 60_000,
      signal: env.signal,
      onLog: (stream, line) => (stream === "stderr" ? env.log.sink(stream, line) : undefined),
    },
    env.docker,
  );
  if (env.signal.aborted) throw new StepError("Cancelled.");
  const sent = (await egressSince(env, mark)).filter((entry) => entry.kind === "http");
  const written = sent.filter((entry) => entry.decision === "allow" && entry.method !== "GET");
  if (written.length > 0) throw new StepError(`This step sent ${written.length} request(s) that were not reads. That is a fault in Qaphela. Please do not use this scan.`);
  const leaks = result.exitCode === 0 ? parseGitleaks(result.stdout, SCRIPTS_DIR) : null;
  if (!leaks) throw new StepError(result.timedOut ? "Reading the scripts did not finish within ten minutes and was stopped." : `gitleaks exited with code ${result.exitCode} and wrote no report that can be used.`, result.exitCode);

  // `3.js` is the third address. An address can carry a token of its own, which is taken out.
  const urlOf = (file: string) => {
    const n = /^(\d+)\.js$/.exec(file)?.[1];
    const url = n ? read[Number(n) - 1] : undefined;
    return url ? cleanUrl(url) : undefined;
  };
  const drafts = normaliseScriptLeaks(leaks, urlOf);
  const stored = await env.store(drafts);
  const answered = sent.filter((entry) => entry.decision === "allow").length;
  return {
    summary: `Fetched ${plural(read.length, "script")} that the target sends to a browser, with ${plural(answered, "read")}, and looked for secrets: ${plural(drafts.length, "place")} found. No value was read or tried. ${storedSentence(stored)}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};

import { promises as fs } from "node:fs";
import path from "node:path";
import { IMAGES } from "@/lib/docker/images";
import { type LogSink, runContainer, type RunResult } from "@/lib/docker/run";
import { saveImage } from "@/lib/docker/save-image";
import { buildImportIndex, type ImportIndex, isReadForImports, MOST_FILE_BYTES, withImports } from "@/lib/engine/imports";
import { imagePlace } from "@/lib/engine/diff";
import type { ObservationDraft } from "@/lib/engine/types";
import { normaliseImagePackages, normaliseOsv, normaliseTrivyConfig, normaliseTrivyPackages, ratedBy, repositoryOf, withHigher } from "@/lib/engine/normalisers/deps";
import { lockfilesIn, OSV_ENV, osvCommand, parseOsvOutput } from "@/lib/runners/osv-scanner";
import { parseSbom, SYFT_ENV, syftCommand } from "@/lib/runners/syft";
import { DB_DIR, parseTrivyOutput, REPO_DIR, SKIPPED_DIRS, trivyCommand, trivyImageCommand } from "@/lib/runners/trivy";
import { sayWhen, VULN_DB_VOLUME } from "@/lib/runners/vuln-db";
import { storeSbom } from "../sbom";
import { StepError, StepSkip } from "../steps";
import { plural, storedSentence, type ToolEnv, type ToolStep } from "../tool-env";
import { type DbRun, ensureOsvDbs, ensureTrivyDb } from "../vuln-db";

/**
 * The supply chain steps: what is known about the packages that the source folder's lockfiles name.
 * They send nothing to the target. They read the source folder, read-only, in a container without a
 * network.
 */

const noSource = (what: string) => `Not run: the project has no source folder. Add one to the project to have ${what}.`;
const MOST_FILES = 200_000;
const DEEPEST = 12;

/** The source folder as Docker is given it, or why not. */
export async function sourceFolder(env: ToolEnv, what = "its packages checked"): Promise<string> {
  if (!env.state.repoPath) throw new StepSkip(noSource(what));
  const real = await fs.realpath(/* turbopackIgnore: true */ env.state.repoPath).catch(() => null);
  if (!real || !(await fs.stat(real).catch(() => null))?.isDirectory()) throw new StepError("The project's source folder is not there any more.");
  return real;
}

/** Every file of the project by its relative path, without what is other people's code or was built. Links are not followed. */
export async function filesOf(root: string): Promise<{ files: string[]; cut: boolean }> {
  const files: string[] = [];
  const skipped = new Set(SKIPPED_DIRS);
  let cut = false;
  const walk = async (relative: string, depth: number): Promise<void> => {
    const entries = await fs.readdir(/* turbopackIgnore: true */ path.join(root, relative), { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      if (files.length >= MOST_FILES) return void (cut = true);
      const next = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (skipped.has(entry.name) || entry.name.startsWith(".")) continue;
        if (depth >= DEEPEST) cut = true;
        else await walk(next, depth + 1);
      } else if (entry.isFile()) files.push(next);
    }
  };
  await walk("", 0);
  return { files, cut };
}

const MOST_IMPORT_FILES = 20_000;

/**
 * What the files of the source import, read once for a scan. Only the names of packages and the paths
 * of the files are kept. A file that is too large is passed over, and that is said.
 */
function importsOf(env: ToolEnv, folder: string): Promise<ImportIndex> {
  env.state.imports ??= (async () => {
    const { files } = await filesOf(folder);
    const wanted = files.filter(isReadForImports);
    const texts: { path: string; text: string }[] = [];
    let passed = 0;
    for (const relative of wanted.slice(0, MOST_IMPORT_FILES)) {
      const file = path.join(folder, relative);
      const size = (await fs.stat(/* turbopackIgnore: true */ file).catch(() => null))?.size;
      if (size === undefined || size > MOST_FILE_BYTES) passed++;
      else texts.push({ path: relative, text: await fs.readFile(/* turbopackIgnore: true */ file, "utf8").catch(() => "") });
    }
    passed += Math.max(0, wanted.length - MOST_IMPORT_FILES);
    const index = buildImportIndex(texts);
    env.log.system(`Read what the source imports: ${plural(index.scriptFiles, "JavaScript or TypeScript file")} and ${plural(index.phpFiles, "PHP file")}.${passed > 0 ? ` ${plural(passed, "file")} too large or too many, and not read.` : ""} Only npm and Composer packages are looked up.`);
    return index;
  })();
  return env.state.imports;
}

/** How many of these findings are of a package the source imports, does not import, or cannot be told for. */
function sayImports(drafts: ObservationDraft[]): string {
  const packages = drafts.filter((one) => one.location.kind === "package");
  if (packages.length === 0) return "";
  const yes = packages.filter((one) => one.imported?.state === "imported").length;
  const no = packages.filter((one) => one.imported?.state === "not-imported").length;
  const unknown = packages.length - yes - no;
  return ` Of these, ${yes} in packages the source imports and ${no} in packages it does not import by name${unknown > 0 ? `; for ${unknown} it could not be told` : ""}.`;
}

const dbRun = (env: ToolEnv): DbRun => ({ docker: env.docker, clock: env.ctx.clock, scanId: env.scanId, signal: env.signal, onLog: env.log.sink, say: (line) => env.log.system(line) });

/** Run a scanner over the source folder: no network, the folder and the databases read-only. Its report is not logged, only what it says about itself. */
export async function runOverSource(env: ToolEnv, folder: string, options: { image: string; cmd: string[]; env?: Record<string, string>; minutes: number; withoutDatabases?: boolean }): Promise<RunResult> {
  const errorsOnly: LogSink = (stream, line) => (stream === "stderr" ? env.log.sink(stream, line) : undefined);
  const result = await runContainer(
    {
      scanId: env.scanId,
      image: options.image,
      cmd: options.cmd,
      env: options.env,
      readOnlyMounts: [{ hostPath: folder, containerPath: REPO_DIR }],
      ...(options.withoutDatabases ? {} : { volumes: [{ name: VULN_DB_VOLUME, containerPath: DB_DIR }] }),
      memoryMb: 2048,
      cpus: 2,
      tmpfsMb: 512,
      timeoutMs: options.minutes * 60_000,
      maxStdoutBytes: 128 * 1024 * 1024,
      signal: env.signal,
      onLog: errorsOnly,
    },
    env.docker,
  );
  if (env.signal.aborted) throw new StepError("Cancelled.");
  return result;
}

/**
 * The list of the packages (SBOM). It is given the source folder and nothing else: no network, no database.
 * The document is stored with the scan. It makes no finding: the two steps after it do that.
 */
export const syftStep: ToolStep = async (env) => {
  const folder = await sourceFolder(env);
  const result = await runOverSource(env, folder, { image: IMAGES.syft.ref, cmd: syftCommand(), env: SYFT_ENV, minutes: 10, withoutDatabases: true });
  if (result.stdoutTruncated) throw new StepError("The list of packages was too large to read.", result.exitCode);
  const sbom = result.exitCode === 0 ? parseSbom(result.stdout) : null;
  if (!sbom) throw new StepError(result.timedOut ? "syft did not finish within ten minutes and was stopped." : `syft exited with code ${result.exitCode} and wrote no list of packages.`, result.exitCode);

  const perFile = new Map<string, number>();
  for (const one of sbom.packages) for (const file of one.files) perFile.set(file, (perFile.get(file) ?? 0) + 1);
  for (const [file, packages] of [...perFile].sort(([a], [b]) => a.localeCompare(b))) env.log.system(`Read ${file}: ${plural(packages, "package")}.`);
  if (sbom.packages.length === 0) {
    // An empty list is not kept: it would say that the project is made of nothing.
    return { summary: "No file that names packages was found in the source folder, so no list of packages was stored.", exitCode: result.exitCode, value: undefined };
  }
  await storeSbom(env.ctx.db, env.ctx.clock, { scanId: env.scanId, projectId: env.projectId }, sbom);
  return {
    summary: `${plural(sbom.packages.length, "package")} listed from ${plural(sbom.files.length, "file")}. Stored with this scan as a CycloneDX ${sbom.specVersion} document, which can be saved from the scan's page.`,
    exitCode: result.exitCode,
    value: undefined,
  };
};

export const trivyStep: ToolStep = async (env) => {
  const folder = await sourceFolder(env);
  const db = await ensureTrivyDb(dbRun(env));
  if (!db) throw new StepError("Trivy's database of advisories is not there and could not be fetched. This computer needs the internet for that, once a day. The packages were not checked.");
  env.log.system(`Trivy's database of advisories was made ${sayWhen(db.updatedAt)} and fetched ${sayWhen(db.downloadedAt)}. The scan itself has no network.`);

  const result = await runOverSource(env, folder, { image: IMAGES.trivy.ref, cmd: trivyCommand(), minutes: 10 });
  if (result.stdoutTruncated) throw new StepError("Trivy's report was too large to read.", result.exitCode);
  const report = parseTrivyOutput(result.stdout);
  if (!report) throw new StepError(result.timedOut ? "Trivy did not finish within ten minutes and was stopped." : `Trivy exited with code ${result.exitCode} and wrote no report.`, result.exitCode);

  for (const one of report.files) env.log.system(`Read ${one.file} (${one.type})${one.packages === null ? "" : `: ${plural(one.packages, "package")}`}.`);
  const packages = withImports(normaliseTrivyPackages(report), await importsOf(env, folder));
  const config = normaliseTrivyConfig(report);
  env.state.rated = ratedBy(packages);
  const stored = await env.store([...packages, ...config]);
  const read = report.files.length === 0 ? "No lockfile that Trivy reads was found, so no package was checked." : `${plural(report.files.length, "lockfile")} read, ${plural(packages.length, "known vulnerability", "known vulnerabilities")} in their packages.`;
  return { summary: `${read} ${plural(config.length, "configuration problem")} in Dockerfiles and infrastructure files. Advisories as of ${sayWhen(db.updatedAt)}.${sayImports(packages)} ${storedSentence(stored)}`, exitCode: result.exitCode, value: undefined };
};

/** The container images that the project names. Each is saved from Docker and read without a network. */
export const trivyImageStep: ToolStep = async (env) => {
  const images = env.state.images ?? [];
  if (images.length === 0) throw new StepSkip("Not run: the project names no container image. Add one to the project to have its packages checked.");
  const db = await ensureTrivyDb(dbRun(env));
  if (!db) throw new StepError("Trivy's database of advisories is not there and could not be fetched. This computer needs the internet for that, once a day. The images were not checked.");
  const said: string[] = [];
  const drafts: ObservationDraft[] = [];
  const unread = new Set<string>();
  const notChecked = (image: string, why: string) => {
    unread.add(image);
    env.log.system(`Not checked: the image ${image}, because ${why}.`);
    said.push(`Not checked: the image ${image}, because ${why}.`);
  };
  for (const image of images) {
    const saved = await saveImage(env.docker, image, env.signal);
    if (env.signal.aborted) {
      if (saved.ok) await saved.remove();
      throw new StepError("Cancelled.");
    }
    if (!saved.ok) {
      notChecked(image, saved.why);
      continue;
    }
    try {
      env.log.system(`Saved ${image} (${saved.id.slice(0, 19)}) from Docker, to be read without a network.`);
      const result = await runContainer(
        {
          scanId: env.scanId,
          image: IMAGES.trivy.ref,
          cmd: trivyImageCommand(`/image/${saved.file}`),
          env: { TMPDIR: "/tmp" },
          readOnlyMounts: [{ hostPath: saved.folder, containerPath: "/image" }],
          volumes: [{ name: VULN_DB_VOLUME, containerPath: DB_DIR }],
          memoryMb: 4096,
          cpus: 2,
          tmpfsMb: 2048,
          timeoutMs: 15 * 60_000,
          maxStdoutBytes: 128 * 1024 * 1024,
          signal: env.signal,
          onLog: (stream, line) => (stream === "stderr" ? env.log.sink(stream, line) : undefined),
        },
        env.docker,
      );
      if (env.signal.aborted) throw new StepError("Cancelled.");
      const report = result.stdoutTruncated ? null : parseTrivyOutput(result.stdout);
      if (!report) {
        const why = result.timedOut ? "Trivy did not finish within fifteen minutes" : `Trivy exited with code ${result.exitCode} and wrote no whole report`;
        notChecked(image, why);
        continue;
      }
      const found = normaliseImagePackages(report, image);
      drafts.push(...found);
      said.push(`${image}: ${plural(report.files.reduce((sum, one) => sum + (one.packages ?? 0), 0), "package")}, ${plural(found.length, "known vulnerability", "known vulnerabilities")}.`);
    } finally {
      await saved.remove();
    }
  }
  if (unread.size === images.length) throw new StepError(said.join(" "));
  // Two tags of one image share their findings, so the image was looked at only when each named tag of it was.
  const missed = new Set([...unread].map(repositoryOf));
  env.looked([...new Set(images.map(repositoryOf))].filter((one) => !missed.has(one)).map(imagePlace));
  const stored = await env.store(drafts);
  return { summary: `${said.join(" ")} Java archives in an image are not checked. Advisories as of ${sayWhen(db.updatedAt)}. ${storedSentence(stored)}`, value: undefined };
};

export const osvStep: ToolStep = async (env) => {
  const folder = await sourceFolder(env);
  const { files, cut } = await filesOf(folder);
  if (cut) env.log.system("The source folder is very large or very deep. Not every folder was looked into for lockfiles.");
  const found = lockfilesIn(files);
  if (found.length === 0) throw new StepSkip("Not run: no lockfile that OSV-Scanner reads was found in the source folder.");

  const fetched = await ensureOsvDbs(dbRun(env), [...new Set(found.map((one) => one.ecosystem))].sort());
  const lockfiles = found.filter((one) => fetched[one.ecosystem]);
  const without = found.filter((one) => !fetched[one.ecosystem]);
  for (const one of without) env.log.system(`Not checked, because the OSV database for ${one.ecosystem} is not there: ${one.path}.`);
  if (lockfiles.length === 0) throw new StepError("The OSV databases are not there and could not be fetched. This computer needs the internet for that, once a day. The packages were not checked.");
  const oldest = [...new Set(lockfiles.map((one) => fetched[one.ecosystem] as string))].sort()[0] as string;
  env.log.system(`The OSV databases were fetched ${sayWhen(oldest)} or later. The scan itself has no network.`);

  const result = await runOverSource(env, folder, { image: IMAGES.osvScanner.ref, cmd: osvCommand(lockfiles), env: OSV_ENV, minutes: 10 });
  if (result.stdoutTruncated) throw new StepError("OSV-Scanner's report was too large to read.", result.exitCode);
  const report = parseOsvOutput(result.stdout);
  // It exits with 1 when it found something. Anything else without a report is a failure.
  if (!report || (result.exitCode !== 0 && result.exitCode !== 1)) throw new StepError(result.timedOut ? "OSV-Scanner did not finish within ten minutes and was stopped." : `OSV-Scanner exited with code ${result.exitCode}.`, result.exitCode);

  const read = new Set(report.files.map((one) => one.file));
  for (const one of report.files) env.log.system(`Read ${one.file}: ${plural(one.packages, "package")} with a known vulnerability.`);
  const drafts = withImports(withHigher(normaliseOsv(report), env.state.rated ?? new Map()), await importsOf(env, folder));
  const stored = await env.store(drafts);
  const missing = without.length > 0 ? ` ${plural(without.length, "lockfile")} could not be checked: see the log.` : "";
  return {
    summary: `${plural(lockfiles.length, "lockfile")} checked, ${plural(drafts.length, "known vulnerability", "known vulnerabilities")} in ${read.size} of them.${missing} Advisories as fetched ${sayWhen(oldest)}.${sayImports(drafts)} ${storedSentence(stored)}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};

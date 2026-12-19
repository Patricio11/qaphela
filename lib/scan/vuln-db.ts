import type Docker from "dockerode";
import type { Clock } from "@/lib/clock";
import { IMAGES } from "@/lib/docker/images";
import { type LogSink, runContainer } from "@/lib/docker/run";
import { OSV_ENV, osvFetchScript } from "@/lib/runners/osv-scanner";
import { DB_DIR, trivyFetchCommand } from "@/lib/runners/trivy";
import { type EpssList, parseEpss } from "@/lib/engine/epss";
import { type KevList, parseKev } from "@/lib/engine/kev";
import { type DbState, EPSS_FETCH_SCRIPT, epssReadScript, isStale, KEV_FETCH_SCRIPT, KEV_READ_SCRIPT, parseDbState, sayWhen, STATE_SCRIPT, VULN_DB_VOLUME } from "@/lib/runners/vuln-db";

/**
 * Keeps the databases of advisories in their volume, and fetches what is older than a day.
 *
 * The fetch is the one container of Qaphela that reaches the internet and is not held by a scan's
 * proxy. It is given nothing of the project and nothing of the target: only the volume. What it asks
 * for is the same for everybody, the whole database, so the request says nothing about the project.
 * The scan that reads the project afterwards has no network.
 */

export interface DbRun {
  docker: Docker;
  clock: Clock;
  scanId: string;
  signal?: AbortSignal;
  /** The tools' own lines, for the step's log. */
  onLog?: LogSink;
  say(line: string): void;
}

const FETCH_MINUTES = 30;
const volume = (writable: boolean) => [{ name: VULN_DB_VOLUME, containerPath: DB_DIR, writable }];
/** Only what a tool says about itself goes to the log, never its report. */
const errorsOnly = (run: DbRun): LogSink => (stream, line) => (stream === "stderr" ? run.onLog?.(stream, line) : undefined);

export async function readDbState(run: DbRun): Promise<DbState> {
  const result = await runContainer({ scanId: run.scanId, image: IMAGES.osvScanner.ref, entrypoint: ["sh", "-c"], cmd: [STATE_SCRIPT], volumes: volume(false), role: "vuln-db", timeoutMs: 60_000, signal: run.signal }, run.docker);
  return parseDbState(result.stdout);
}

const fetchOptions = (run: DbRun) => ({
  scanId: run.scanId,
  // Root inside the container, with every capability dropped: the volume's folders are root's.
  user: "0:0",
  network: "bridge",
  volumes: volume(true),
  role: "vuln-db",
  memoryMb: 1024,
  tmpfsMb: 512,
  timeoutMs: FETCH_MINUTES * 60_000,
  signal: run.signal,
  onLog: errorsOnly(run),
});

/**
 * Trivy's database, current. Returns when it was made and fetched, or null when there is none and it
 * could not be fetched. An older one is used when the fetch fails, and that is said.
 */
export async function ensureTrivyDb(run: DbRun): Promise<DbState["trivy"]> {
  const before = (await readDbState(run)).trivy;
  if (!isStale(before?.downloadedAt, run.clock.now())) return before;
  run.say(before ? "Trivy's database of advisories is older than a day. Fetching it again." : "Fetching Trivy's database of advisories. The first time this takes a few minutes.");
  const fetched = await runContainer({ ...fetchOptions(run), image: IMAGES.trivy.ref, cmd: trivyFetchCommand() }, run.docker);
  const after = (await readDbState(run)).trivy;
  if (fetched.exitCode !== 0 || !after) run.say(after ? "It could not be fetched. The older one is used." : "It could not be fetched.");
  return after;
}

/**
 * The OSV databases of these ecosystems, current. Returns when each that is there was fetched. One
 * that could not be fetched and was never there is missing from the answer.
 */
export async function ensureOsvDbs(run: DbRun, ecosystems: string[]): Promise<Record<string, string>> {
  const before = (await readDbState(run)).osv;
  const stale = ecosystems.filter((one) => isStale(before[one], run.clock.now()));
  if (stale.length === 0) return before;
  run.say(`Fetching the OSV database for ${stale.join(", ")}. The first time this takes a few minutes.`);
  await runContainer({ ...fetchOptions(run), image: IMAGES.osvScanner.ref, entrypoint: ["sh", "-c"], cmd: [osvFetchScript(stale)], env: OSV_ENV }, run.docker);
  const after = (await readDbState(run)).osv;
  for (const one of stale) {
    if (!after[one]) run.say(`The OSV database for ${one} could not be fetched.`);
    else if (isStale(after[one], run.clock.now())) run.say(`The OSV database for ${one} could not be fetched. The older one is used.`);
  }
  return after;
}

/**
 * CISA's catalogue of known exploited vulnerabilities, current. Null when it is not there and could not
 * be fetched, or cannot be read: then no finding is marked, and none loses its mark.
 */
export async function loadKev(run: DbRun): Promise<KevList | null> {
  let fetched = (await readDbState(run)).kev;
  if (isStale(fetched, run.clock.now())) {
    const before = fetched;
    await runContainer({ ...fetchOptions(run), image: IMAGES.osvScanner.ref, entrypoint: ["sh", "-c"], cmd: [KEV_FETCH_SCRIPT], timeoutMs: 3 * 60_000 }, run.docker);
    fetched = (await readDbState(run)).kev;
    if (!fetched) {
      run.say("CISA's catalogue of known exploited vulnerabilities could not be fetched. No finding is marked with it in this scan.");
      return null;
    }
    if (fetched === before) run.say("CISA's catalogue of known exploited vulnerabilities could not be fetched. The older copy is used.");
  }
  const read = await runContainer({ scanId: run.scanId, image: IMAGES.osvScanner.ref, entrypoint: ["sh", "-c"], cmd: [KEV_READ_SCRIPT], volumes: volume(false), role: "vuln-db", timeoutMs: 60_000, maxStdoutBytes: 64 * 1024 * 1024, signal: run.signal }, run.docker);
  const list = read.stdoutTruncated ? null : parseKev(read.stdout);
  if (!list) {
    run.say("CISA's catalogue of known exploited vulnerabilities could not be read. No finding is marked with it in this scan.");
    return null;
  }
  run.say(`Compared with CISA's catalogue of known exploited vulnerabilities, as released ${sayWhen(list.released)}: ${list.entries.size} entries${fetched ? `, fetched ${sayWhen(fetched)}` : ""}.`);
  return list;
}

/**
 * The file of EPSS scores, current. Returns when it was fetched, or null when it is not there and
 * could not be fetched: then no finding is given a score, and none loses one.
 */
export async function ensureEpss(run: DbRun): Promise<string | null> {
  const before = (await readDbState(run)).epss;
  if (!isStale(before, run.clock.now())) return before;
  await runContainer({ ...fetchOptions(run), image: IMAGES.osvScanner.ref, entrypoint: ["sh", "-c"], cmd: [EPSS_FETCH_SCRIPT], timeoutMs: 5 * 60_000 }, run.docker);
  const after = (await readDbState(run)).epss;
  if (!after) run.say("The EPSS scores of FIRST could not be fetched. No finding is rated by them in this scan.");
  else if (after === before) run.say("The EPSS scores of FIRST could not be fetched. The older copy is used.");
  return after;
}

/**
 * What the file says of these CVE numbers. The search runs in a container without a network, and only
 * the lines of these numbers leave it. Null when the file cannot be read.
 */
export async function readEpss(run: DbRun, cves: string[]): Promise<EpssList | null> {
  const read = await runContainer({ scanId: run.scanId, image: IMAGES.osvScanner.ref, entrypoint: ["sh", "-c"], cmd: [epssReadScript(cves)], volumes: volume(false), role: "vuln-db", timeoutMs: 60_000, maxStdoutBytes: 4 * 1024 * 1024, signal: run.signal }, run.docker);
  const list = read.stdoutTruncated ? null : parseEpss(read.stdout);
  if (!list) run.say("The EPSS scores of FIRST could not be read. No finding is rated by them in this step.");
  else run.say(`Compared with the EPSS scores of FIRST for ${list.date}: ${list.scores.size} of the CVE numbers named here have a score.`);
  return list;
}

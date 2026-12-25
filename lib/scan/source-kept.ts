import { createHash } from "node:crypto";
import { promises as nodeFs } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { Clock } from "@/lib/clock";
import type { Allowance } from "@/lib/engine/source-changes";
import { readSource, type SourceReading } from "./source-routes";
import { firstChange, type Witness } from "./source-witness";

/**
 * The reading of a source folder, kept while nothing that was read has changed.
 *
 * A scan reads the source before its first request, and a large one over a network path takes minutes.
 * The reading is kept in a file, with everything the reader asked the folder: every file it looked at or
 * opened, with its size and the time it was changed, every folder it listed, with the names in it, and
 * every address it resolved. Before a kept reading is used, each of those is asked again. One answer that
 * differs, a file that is new in a listed folder, or one that is gone, and the source is read again. So
 * a file that the reader never asked about cannot change the reading, and one that it did ask about
 * cannot change unseen, with one exception that is said at `STILL_SETTLING_MS` in `source-witness.ts`.
 *
 * A kept reading is also bound to the code that made it: a hash of the readers themselves, the version of
 * the package and a number that a person can raise. Where the code cannot be found to be hashed, nothing
 * is kept. What is kept is what the reader returned: routes, what they change and where, and no text of
 * a file beyond the few words of a call that the page of a scan shows too.
 */

/** Raise it to set every kept reading aside, whatever the hash of the code says. */
export const READER_VERSION = 1;

/** Set to 1, a scan reads the source again and keeps the new reading. */
export const FRESH_ENV = "QAPHELA_SOURCE_FRESH";
/** Another folder for the kept readings than the one in the temporary folder of this computer. */
export const FOLDER_ENV = "QAPHELA_SOURCE_KEPT";

/** The files whose code decides what a reading says. */
const CODE_OF_THE_READERS = ["lib/engine", "lib/scan/source-routes.ts", "lib/scan/source-kept.ts", "lib/scan/source-witness.ts", "scanner-images/egress-proxy/guard.ts"];
const KEPT_FOR_ONE_FOLDER = 4;

/** A hash of the code of the readers, or null where it is not there to be read: then nothing is kept. */
export async function codeOfTheReaders(root = process.cwd()): Promise<string | null> {
  const hash = createHash("sha256");
  let files = 0;
  const add = async (at: string): Promise<void> => {
    const info = await nodeFs.stat(at);
    if (info.isDirectory()) {
      for (const name of (await nodeFs.readdir(at)).sort()) await add(path.join(at, name));
    } else if (/\.ts$/.test(at)) {
      hash.update(`${path.relative(root, at).replaceAll("\\", "/")}\n`).update((await nodeFs.readFile(at, "utf8")).replace(/\r/g, ""));
      files++;
    }
  };
  try {
    for (const one of CODE_OF_THE_READERS) await add(path.join(/* turbopackIgnore: true */ root, one));
    const about = JSON.parse(await nodeFs.readFile(path.join(/* turbopackIgnore: true */ root, "package.json"), "utf8")) as { version?: string };
    return files === 0 ? null : hash.update(`\n${about.version ?? ""}\n${READER_VERSION}`).digest("hex");
  } catch {
    return null;
  }
}

/** Only what JSON gives back as it was: a Map, a Set or a date in a reading would come back as something else. */
function plainOnly(value: unknown): boolean {
  if (value === null || ["string", "number", "boolean", "undefined"].includes(typeof value)) return typeof value !== "number" || Number.isFinite(value);
  if (Array.isArray(value)) return value.every(plainOnly);
  if (typeof value !== "object" || Object.getPrototypeOf(value) !== Object.prototype) return false;
  return Object.values(value as Record<string, unknown>).every(plainOnly);
}

interface KeptFile {
  /** What it is a reading of, in the open, so that a file that was moved or mixed up is not believed. */
  root: string;
  code: string;
  inputs: string;
  readAt: string;
  witness: [string, string][];
  reading: SourceReading;
}

export type Kept =
  /** `readAt`: when the reading that was used again was made. `asked`: how many questions were asked again. */
  | { reused: true; readAt: string; asked: number }
  /** `why`: why the source was read. `kept`: whether the new reading is kept, and if not, `whyNot`. */
  | { reused: false; why: string; kept: boolean; whyNot?: string };

export interface KeptOptions {
  /** Where the readings are kept. */
  folder?: string;
  /** Read again, whatever is kept. */
  fresh?: boolean;
  /** The hash of the readers' code, for a test. Null: it cannot be told, so nothing is kept. */
  code?: string | null;
}

const short = (text: string) => createHash("sha256").update(text).digest("hex").slice(0, 24);

/** One sentence for the log of a scan. */
export function sayKept(kept: Kept): string {
  if (kept.reused) return `The source was not read again: the reading of ${kept.readAt} was used, after ${kept.asked} question(s) about its files and folders were answered as they were then. Set ${FRESH_ENV}=1 for the worker to have it read again.`;
  return `The source was read: ${kept.why}. ${kept.kept ? "The reading is kept for the next scan, for as long as no file or folder that was read changes." : `The reading is not kept: ${kept.whyNot ?? "it could not be written"}.`}`;
}

/**
 * `readSource`, or its kept reading where every question the reader asked is still answered the same.
 * The reading that comes back from a kept file is the one that was made then, for the same folder, the
 * same allowances of a person, the same path of the target and the same code. `clock`: the time of this
 * computer, which the times of the files are held against, so in a test it has to be the real one.
 */
export async function readSourceKept(clock: Clock, repoPath: string, allowances: Allowance[] = [], targetPath = "/", also: { sends?: boolean } = {}, options: KeptOptions = {}): Promise<{ reading: SourceReading; kept: Kept }> {
  const fresh = options.fresh ?? process.env[FRESH_ENV] === "1";
  const folder = options.folder ?? process.env[FOLDER_ENV] ?? path.join(tmpdir(), "qaphela-source-readings");
  const read = async (why: string, keep: ((witness: Witness, began: Date, reading: SourceReading) => Promise<string | null>) | null, whyNot?: string): Promise<{ reading: SourceReading; kept: Kept }> => {
    const witness: Witness = new Map();
    const began = clock.now();
    const reading = await readSource(repoPath, allowances, targetPath, keep ? { ...also, witness } : also);
    const failed = keep ? await keep(witness, began, reading) : (whyNot ?? "it could not be written");
    return { reading, kept: failed === null ? { reused: false, why, kept: true } : { reused: false, why, kept: false, whyNot: failed } };
  };

  const root = await nodeFs.realpath(/* turbopackIgnore: true */ repoPath).catch(() => null);
  if (root === null) return read("the folder is not there", null, "there is nothing to keep");
  const code = options.code === undefined ? await codeOfTheReaders() : options.code;
  if (code === null) return read("the code of the readers is not there to compare a kept reading with", null, "it could not be told later whether the same code made it");

  const inputs = short(JSON.stringify([allowances, targetPath, also.sends === true]));
  const file = path.join(folder, `${short(root)}-${short(`${code} ${inputs}`)}.json`);
  const keep = async (witness: Witness, began: Date, reading: SourceReading): Promise<string | null> => {
    if (!plainOnly(reading)) return "it holds something that a file cannot give back as it was";
    const kept: KeptFile = { root, code, inputs, readAt: began.toISOString(), witness: [...witness], reading };
    try {
      await nodeFs.mkdir(folder, { recursive: true, mode: 0o700 });
      // Written beside it and then moved, so that a scan never meets half a file.
      const part = `${file}.${process.pid}.part`;
      await nodeFs.writeFile(part, JSON.stringify(kept), { mode: 0o600 });
      await nodeFs.rename(part, file);
      // The older readings of this folder: other allowances, other code. A few are left, the rest go.
      const mine = (await nodeFs.readdir(folder)).filter((name) => name.startsWith(`${short(root)}-`) && name.endsWith(".json") && path.join(folder, name) !== file);
      const aged = await Promise.all(mine.map(async (name) => ({ name, at: (await nodeFs.stat(path.join(folder, name)).catch(() => null))?.mtimeMs ?? 0 })));
      for (const one of aged.sort((a, b) => b.at - a.at).slice(KEPT_FOR_ONE_FOLDER - 1)) await nodeFs.rm(path.join(folder, one.name), { force: true });
      return null;
    } catch (error) {
      return `the file could not be written (${(error as NodeJS.ErrnoException).code ?? "error"})`;
    }
  };

  if (fresh) return read(`${FRESH_ENV} is set`, keep);
  const text = await nodeFs.readFile(file, "utf8").catch(() => null);
  if (text === null) return read("no reading of this folder was kept for these allowances and this code", keep);
  let kept: KeptFile;
  try {
    kept = JSON.parse(text) as KeptFile;
    const whole = kept.root === root && kept.code === code && kept.inputs === inputs && Array.isArray(kept.witness) && kept.witness.length > 0 && kept.witness.every((one) => Array.isArray(one) && typeof one[0] === "string" && typeof one[1] === "string") && Number.isFinite(Date.parse(kept.readAt)) && typeof kept.reading === "object" && kept.reading !== null && Array.isArray(kept.reading.routes) && Array.isArray(kept.reading.changes);
    if (!whole) throw new Error("not whole");
  } catch {
    return read("the kept reading could not be read back, so it was set aside", keep);
  }
  const changed = await firstChange(kept.witness, Date.parse(kept.readAt));
  if (changed !== null) return read(`${path.relative(root, changed).replaceAll("\\", "/") || "the folder"} has changed since the reading of ${kept.readAt}, or was changed too shortly before it to be sure`, keep);
  return { reading: kept.reading, kept: { reused: true, readAt: kept.readAt, asked: kept.witness.length } };
}

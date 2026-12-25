import { createHash } from "node:crypto";
import { type Dirent, promises as nodeFs, type Stats } from "node:fs";

/**
 * What a reader of the source asked its folder, and what it was told: the witness of a reading. A kept
 * reading is used again only while every question is still answered the same (`source-kept.ts`).
 */

/**
 * A file that was changed this shortly before the reading began can be changed again within the same
 * tick of its clock and keep its size, and the two could not be told apart. Such a file counts as
 * changed until a later reading. The clock of a file server may differ from this computer's by more:
 * that is the one way left in which a change could go unseen, together with a tool that sets the time
 * of a file back after writing it.
 */
export const STILL_SETTLING_MS = 3_000;

const AT_ONCE = 24;

type Asked = "lstat" | "stat" | "readFile" | "readdir" | "realpath";
const ASKED = new Set<string>(["lstat", "stat", "readFile", "readdir", "realpath"]);

/** What the reader asked the folder, and what it was told, each as one short line. */
export type Witness = Map<string, string>;

const codeOf = (error: unknown): string => `!${(error as NodeJS.ErrnoException | null)?.code ?? "error"}`;
/** Of a file its size and the time it was changed. Of anything else only what it is: the time of a folder moves with every file in it. */
const sayStats = (info: Stats): string => (info.isFile() ? `file ${info.size} ${info.mtimeMs}` : info.isDirectory() ? "folder" : info.isSymbolicLink() ? "link" : "other");
const sayEntries = (entries: (Dirent | string)[]): string =>
  createHash("sha256")
    .update(entries.map((entry) => (typeof entry === "string" ? entry : `${entry.name}:${entry.isDirectory() ? "d" : entry.isFile() ? "f" : "o"}`)).sort().join("\n"))
    .digest("hex")
    .slice(0, 32);

/** What one question is told now, in the words of the witness. */
async function answerNow(asked: Asked, file: string, plain: boolean): Promise<string> {
  try {
    if (asked === "lstat") return sayStats(await nodeFs.lstat(file));
    if (asked === "stat" || asked === "readFile") return sayStats(await nodeFs.stat(file));
    if (asked === "realpath") return await nodeFs.realpath(file);
    return sayEntries(plain ? await nodeFs.readdir(file) : await nodeFs.readdir(file, { withFileTypes: true }));
  } catch (error) {
    return codeOf(error);
  }
}

const keyOf = (asked: Asked, file: string, plain = false) => `${asked}${plain ? "-names" : ""} ${file}`;

/**
 * The file functions of Node, with every question of the reader written down. A file that is opened
 * is asked for its size and time before it is read, so that what is written down is never newer than
 * what was read.
 */
export function witnessed(real: typeof nodeFs, witness: Witness): typeof nodeFs {
  return new Proxy(real, {
    get(target, name) {
      const value: unknown = Reflect.get(target, name);
      if (typeof name !== "string" || !ASKED.has(name) || typeof value !== "function") return value;
      const asked = name as Asked;
      return async (...args: unknown[]) => {
        const file = String(args[0]);
        const plain = asked === "readdir" && !(args[1] as { withFileTypes?: boolean } | undefined)?.withFileTypes;
        const key = keyOf(asked, file, plain);
        if (asked === "readFile" && !witness.has(key)) witness.set(key, await answerNow("readFile", file, false));
        try {
          const result: unknown = await (value as (...given: unknown[]) => Promise<unknown>).apply(target, args);
          if (asked === "lstat" || asked === "stat") witness.set(key, sayStats(result as Stats));
          else if (asked === "realpath") witness.set(key, String(result));
          else if (asked === "readdir") witness.set(key, sayEntries(result as (Dirent | string)[]));
          return result;
        } catch (error) {
          // A file that is there and could not be opened is written down as that, and nothing asked later reads the same: the source is then read again every time. One that is not there stays "not there".
          if (asked !== "readFile") witness.set(key, codeOf(error));
          else if (!witness.get(key)?.startsWith("!")) witness.set(key, `not opened ${codeOf(error)}`);
          throw error;
        }
      };
    },
  });
}

/** The first question that is answered differently now, or null. `readAt`: when the kept reading began. */
export async function firstChange(witness: [string, string][], readAt: number): Promise<string | null> {
  let changed: string | null = null;
  let next = 0;
  const one = async (): Promise<void> => {
    while (changed === null && next < witness.length) {
      const [key, was] = witness[next++] as [string, string];
      const [how = "", ...rest] = key.split(" ");
      const file = rest.join(" ");
      const plain = how.endsWith("-names");
      const asked = (plain ? how.slice(0, -"-names".length) : how) as Asked;
      const settling = /^file \d+ ([\d.]+)$/.exec(was);
      if (settling && Number(settling[1]) > readAt - STILL_SETTLING_MS) changed ??= file;
      else if ((await answerNow(asked, file, plain)) !== was) changed ??= file;
    }
  };
  await Promise.all(Array.from({ length: AT_ONCE }, one));
  return changed;
}

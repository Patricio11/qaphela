import { promises as fs } from "node:fs";
import path from "node:path";
import { redactSecrets } from "@/lib/engine/redact";
import { maskSensitive } from "@/lib/engine/sensitive";

/**
 * The lines around a finding of the source, for the AI layer (ROADMAP.md, Phase 7). A tool stores the
 * flagged lines only, and whether a value is cleaned before it gets there stands above them.
 *
 * Source holds secrets that no page of a target shows, so more is kept back than elsewhere: only files
 * of program code are read, never a file of settings or keys, never one in which a secret was found (the
 * caller says which), and every written value that is named like a secret or looks like one is masked.
 */

const CODE = new Set([".php", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".py", ".rb", ".java", ".kt", ".go", ".cs"]);
/** Names of files and folders where values live and not logic. */
const SETTINGS = /(^|\/)(\.env[^/]*|config|configs|environments|secrets?|certs?|keys?)(\/|$)|(params|credentials|secrets?|\.local)[^/]*$/i;
const BEFORE = 60;
const AFTER = 40;
const FILE_MAX = 1_000_000;
export const SOURCE_MAX = 8000;

export interface SourceLines {
  path: string;
  startLine: number;
  text: string;
  cut: boolean;
}

/** May lines of this file be sent at all? The path is relative to the source folder. */
export function sendable(file: string): boolean {
  const clean = file.replace(/\\/g, "/");
  return CODE.has(path.posix.extname(clean).toLowerCase()) && !SETTINGS.test(clean) && !clean.split("/").includes("..");
}

/** A written value that is named like a secret, or is long and random enough to be one. */
export function maskSource(text: string): string {
  return maskSensitive(redactSecrets(text))
    .replace(/((?:pass(?:word|wd)?|pwd|secret|token|key|salt|credential|auth)[\w\]\[.>-]*['"]?\s*(?:=>|=|:|,)\s*)(['"])(?:(?!\2)[^\\\n]|\\.){3,}\2/gi, "$1$2****$2")
    .replace(/(['"])(?=[A-Za-z0-9+/_=-]*\d)(?=[A-Za-z0-9+/_=-]*[A-Za-z])[A-Za-z0-9+/_=-]{24,}\1/g, "$1****$1");
}

/** The lines around one line of a file of the source. Null: nothing of it may be, or can be, read. */
export async function sourceAround(repoPath: string, file: string, line: number): Promise<SourceLines | null> {
  if (!sendable(file)) return null;
  try {
    const root = await fs.realpath(/* turbopackIgnore: true */ repoPath);
    // A link in the source must not lead out of it.
    const real = await fs.realpath(/* turbopackIgnore: true */ path.join(/* turbopackIgnore: true */ root, file));
    const within = path.relative(root, real);
    if (within.startsWith("..") || path.isAbsolute(within) || !sendable(within)) return null;
    const stat = await fs.stat(/* turbopackIgnore: true */ real);
    if (!stat.isFile() || stat.size > FILE_MAX) return null;
    const lines = (await fs.readFile(/* turbopackIgnore: true */ real, "utf8")).split(/\r?\n/);
    if (line < 1 || line > lines.length) return null;
    const first = Math.max(1, line - BEFORE);
    // Cleaned as one text, so that a value that runs over lines is still seen.
    const text = maskSource(lines.slice(first - 1, line + AFTER).join("\n"));
    return { path: file, startLine: first, text: text.slice(0, SOURCE_MAX), cut: text.length > SOURCE_MAX };
  } catch {
    return null;
  }
}

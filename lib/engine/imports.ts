import type { ImportedUse, ObservationDraft } from "./types";

/**
 * Whether the source itself imports a package that has a known vulnerability. Pure: it is given the
 * texts of the files.
 *
 * This is about names, not about calls. "Imported" says that a file of the source names the package.
 * "Not imported" says that none does: the package can still run, as a part of another package that is
 * imported. So a finding of a package that is not imported is listed lower, and is never hidden.
 * Where it cannot be told, nothing is said.
 */

/** Files whose imports are read as JavaScript or TypeScript. */
export const SCRIPT_FILE = /\.(?:[cm]?[jt]sx?|vue|svelte)$/i;
export const PHP_FILE = /\.php$/i;
const COMPOSER_LOCK = /(?:^|\/)composer\.lock$/;

/** A text of a file that is larger than this is not read. */
export const MOST_FILE_BYTES = 1024 * 1024;
const MOST_FILES_SHOWN = 5;

/** `lodash/fp` and `@scope/name/sub` are the packages `lodash` and `@scope/name`. Null: not a package. */
export function packageOfSpecifier(specifier: string): string | null {
  const clean = specifier.trim();
  if (!/^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+(?:\/|$)/i.test(clean) || clean.startsWith(".")) return null;
  const parts = clean.split("/");
  return (clean.startsWith("@") ? parts.slice(0, 2).join("/") : (parts[0] as string)).toLowerCase();
}

const SPECIFIERS = [
  // import x from "p", export { x } from "p"
  /\bfrom\s*["']([^"'\n]+)["']/g,
  // import "p"
  /\bimport\s*["']([^"'\n]+)["']/g,
  // import("p"), require("p"), require.resolve("p")
  /\b(?:import|require(?:\.resolve)?)\s*\(\s*["'`]([^"'`\n]+)["'`]/g,
];

/** The packages a JavaScript or TypeScript file names, each once. A name in a comment counts too. */
export function packagesOfScript(text: string): string[] {
  const found = new Set<string>();
  for (const pattern of SPECIFIERS) {
    for (const match of text.matchAll(pattern)) {
      const name = packageOfSpecifier(match[1] ?? "");
      if (name) found.add(name);
    }
  }
  return [...found].sort();
}

/** Every name with a namespace that a PHP file writes, in lower case and without a leading backslash: `guzzlehttp\client`. */
export function namesOfPhp(text: string): string[] {
  const found = new Set<string>();
  for (const match of text.matchAll(/\\?[A-Za-z_][A-Za-z0-9_]*(?:\\[A-Za-z_][A-Za-z0-9_]*)+/g)) found.add(match[0].replace(/^\\/, "").toLowerCase());
  // `use GuzzleHttp;` and `use GuzzleHttp\{Client, Pool};` name a namespace of one part.
  for (const match of text.matchAll(/\buse\s+(?:function\s+|const\s+)?\\?([A-Za-z_][A-Za-z0-9_]*)\s*(?:;|\\\{|\s+as\b)/g)) found.add((match[1] as string).toLowerCase());
  return [...found].sort();
}

/**
 * The namespaces each package of a composer.lock says its classes are in (`autoload`, PSR-4 and PSR-0),
 * in lower case and without the backslash at the end. A package that names none is not in the answer:
 * for that one it cannot be told.
 */
export function namespacesOfComposerLock(text: string): Map<string, string[]> {
  const found = new Map<string, string[]>();
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return found;
  }
  const root = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  for (const list of [root.packages, root["packages-dev"]]) {
    if (!Array.isArray(list)) continue;
    for (const one of list as Record<string, unknown>[]) {
      if (!one || typeof one !== "object" || typeof one.name !== "string") continue;
      const autoload = one.autoload && typeof one.autoload === "object" ? (one.autoload as Record<string, unknown>) : {};
      const names = new Set<string>();
      for (const kind of ["psr-4", "psr-0"]) {
        const map = autoload[kind];
        if (!map || typeof map !== "object") continue;
        for (const key of Object.keys(map)) {
          // PSR-0 also knows `Twig_`: a prefix of class names without a namespace. Those are not read here.
          const name = key.replace(/\\+$/, "").toLowerCase();
          if (/^[a-z_][a-z0-9_]*(?:\\[a-z_][a-z0-9_]*)*$/.test(name) && !name.endsWith("_")) names.add(name);
        }
      }
      if (names.size > 0) found.set(one.name.toLowerCase(), [...names].sort());
    }
  }
  return found;
}

export interface ImportIndex {
  /** npm package to the script files that name it. */
  scripts: Map<string, string[]>;
  scriptFiles: number;
  /** A name with a namespace to the PHP files that write it. */
  php: Map<string, string[]>;
  phpFiles: number;
  /** Composer package to its namespaces. */
  namespaces: Map<string, string[]>;
}

const add = (map: Map<string, string[]>, key: string, file: string) => void map.set(key, [...(map.get(key) ?? []), file]);

/** Read the files of the source: its scripts, its PHP files and its composer.lock files. Others are passed over. */
export function buildImportIndex(files: { path: string; text: string }[]): ImportIndex {
  const index: ImportIndex = { scripts: new Map(), scriptFiles: 0, php: new Map(), phpFiles: 0, namespaces: new Map() };
  for (const file of [...files].sort((a, b) => a.path.localeCompare(b.path))) {
    if (SCRIPT_FILE.test(file.path)) {
      index.scriptFiles++;
      for (const name of packagesOfScript(file.text)) add(index.scripts, name, file.path);
    } else if (PHP_FILE.test(file.path)) {
      index.phpFiles++;
      for (const name of namesOfPhp(file.text)) add(index.php, name, file.path);
    } else if (COMPOSER_LOCK.test(file.path)) {
      for (const [name, spaces] of namespacesOfComposerLock(file.text)) index.namespaces.set(name, [...new Set([...(index.namespaces.get(name) ?? []), ...spaces])].sort());
    }
  }
  return index;
}

/** Which files the index has to be given, of all the files of the source. */
export const isReadForImports = (path: string) => SCRIPT_FILE.test(path) || PHP_FILE.test(path) || COMPOSER_LOCK.test(path);

/**
 * Whether the source imports this package. Null when it cannot be told: an ecosystem that is not read,
 * a source without a file of that language, or a Composer package that names no namespace.
 */
export function importOf(index: ImportIndex, ecosystem: string, name: string): ImportedUse | null {
  const key = name.toLowerCase();
  const answer = (files: string[]): ImportedUse => {
    const all = [...new Set(files)].sort();
    return all.length > 0 ? { state: "imported", files: all.slice(0, MOST_FILES_SHOWN), fileCount: all.length } : { state: "not-imported", files: [], fileCount: 0 };
  };
  if (ecosystem.toLowerCase() === "npm") return index.scriptFiles === 0 ? null : answer(index.scripts.get(key) ?? []);
  if (ecosystem.toLowerCase() === "packagist") {
    const spaces = index.namespaces.get(key);
    if (index.phpFiles === 0 || !spaces) return null;
    const files: string[] = [];
    for (const [written, where] of index.php) if (spaces.some((space) => written === space || written.startsWith(`${space}\\`))) files.push(...where);
    return answer(files);
  }
  return null;
}

/** What a finding says about it, as one of its reasons. */
export function sayImported(name: string, use: ImportedUse): string {
  if (use.state === "not-imported") return `No file of the source imports ${name} by name, so this is listed below the findings of the same severity. It can still run, as a part of another package: it is not hidden, and its severity is not changed.`;
  const more = use.fileCount - use.files.length;
  return `The source imports ${name}: ${use.files.join(", ")}${more > 0 ? `, and ${more} more` : ""}. Whether it uses the part that has the flaw is not known.`;
}

/** Say of each finding of a package whether the source imports it. One for which it cannot be told is left as it is. */
export function withImports(drafts: ObservationDraft[], index: ImportIndex): ObservationDraft[] {
  return drafts.map((draft) => {
    if (draft.location.kind !== "package") return draft;
    const use = importOf(index, draft.location.ecosystem ?? "", draft.location.value);
    if (!use) return draft;
    return { ...draft, imported: use, severityReasons: [...draft.severityReasons, sayImported(draft.location.value, use)] };
  });
}

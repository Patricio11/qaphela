import { type Dirent, promises as fs } from "node:fs";
import path from "node:path";
import { nextBasePath, nextRoutes, type SourceFile, type SourceRoute } from "@/lib/engine/routes";
import { changingRoutes, guardedRoutes, maskSource } from "@/lib/engine/source-changes";
import type { SourceChange } from "@/scanner-images/egress-proxy/guard";

/**
 * Reads the routes of a project's repository, and which of them change something when they are only
 * opened. The folder is one a person chose for the project. The Next.js route trees are walked, and from
 * there the files that they import. Links are not followed out of the folder, packages are not read, and
 * nothing is run: the files are opened as text, up to a size.
 */

const ROOTS = ["app", "src/app", "pages", "src/pages"];
const MAX_FILES = 5000;
const MAX_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_DEPTH = 20;
const CODE = /\.(tsx?|jsx?|mjs|mdx?)$/;
const EXTENSIONS = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs"];

export interface SourceReading {
  routes: SourceRoute[];
  /** For the guard in the proxy. */
  changes: SourceChange[];
  /** Files that belong to a route and were not read: too large, or not readable. */
  unread: string[];
  /** The folder has more files than are looked at, so routes can be missing. */
  cut: boolean;
}

type Aliases = [prefix: string, folders: string[]][];

/** `paths` of a tsconfig.json, which may hold comments. Without one, `@/` is what Next.js sets up. */
function aliasesOf(config: string | null): Aliases {
  const usual: Aliases = [["@/", ["", "src/"]]];
  if (config === null) return usual;
  try {
    const { compilerOptions = {} } = JSON.parse(maskSource(config).text.replace(/,(?=\s*[}\]])/g, "")) as { compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> } };
    const base = compilerOptions.baseUrl ?? ".";
    const found = Object.entries(compilerOptions.paths ?? {}).map(([from, to]): Aliases[number] => [from.replace(/\*$/, ""), to.map((folder) => path.posix.join(base, folder.replace(/\*$/, "")))]);
    return found.length > 0 ? found.sort(([a], [b]) => b.length - a.length) : usual;
  } catch {
    return usual;
  }
}

export async function readSource(repoPath: string): Promise<SourceReading> {
  const at = (relative: string) => path.join(/* turbopackIgnore: true */ repoPath, relative);
  const root = await fs.realpath(/* turbopackIgnore: true */ repoPath).catch(() => null);
  if (root === null) return { routes: [], changes: [], unread: [], cut: false };
  const unread = new Set<string>();
  let total = 0;

  /** Null: there is no such file, or it is not one to read. */
  const readText = async (relative: string): Promise<string | null> => {
    try {
      const info = await fs.lstat(at(relative));
      if (!info.isFile()) return null;
      const real = path.relative(root, await fs.realpath(at(relative)));
      if (real.startsWith("..") || path.isAbsolute(real)) return null;
      if (info.size > MAX_BYTES || total + info.size > MAX_TOTAL_BYTES) {
        unread.add(relative);
        return null;
      }
      const text = await fs.readFile(at(relative), "utf8");
      total += info.size;
      return text;
    } catch (error) {
      if (!["ENOENT", "ENOTDIR"].includes((error as NodeJS.ErrnoException).code ?? "")) unread.add(relative);
      return null;
    }
  };

  const files = new Map<string, SourceFile>();
  let seen = 0;
  let cut = false;
  const walk = async (relative: string, depth: number): Promise<void> => {
    let entries: Dirent[];
    try {
      entries = await fs.readdir(at(relative), { withFileTypes: true });
    } catch {
      return;
    }
    if (depth > MAX_DEPTH) return void (cut = true);
    for (const entry of entries) {
      if (++seen > MAX_FILES) return void (cut = true);
      const name = `${relative}/${entry.name}`;
      // isDirectory and isFile are false for a link, so a link out of the repository leads nowhere.
      if (entry.isDirectory() && entry.name !== "node_modules") await walk(name, depth + 1);
      else if (entry.isFile() && CODE.test(entry.name)) {
        const route = /(^|\/)(route|page)\.[a-z]+$/.test(name) || /^(src\/)?pages\//.test(name);
        files.set(name, { path: name, text: route ? ((await readText(name)) ?? "") : "" });
      }
    }
  };
  for (const folder of ROOTS) await walk(folder, 0);
  let basePath = "";
  for (const config of ["next.config.ts", "next.config.mjs", "next.config.js"]) basePath ||= nextBasePath((await readText(config)) ?? "");
  const routes = nextRoutes([...files.values()], basePath);

  const aliases = aliasesOf((await readText("tsconfig.json")) ?? (await readText("jsconfig.json")));
  const opened = new Map<string, Promise<SourceFile | null>>();
  const open = async (relative: string): Promise<SourceFile | null> => {
    // `./orders.js` is how a TypeScript module may name `./orders.ts`.
    for (const name of new Set([relative, relative.replace(/\.jsx?$/, "")])) {
      for (const extension of EXTENSIONS) {
        const file = name + extension;
        if (!CODE.test(file)) continue;
        const text = await readText(file);
        if (text !== null) return { path: file, text };
      }
    }
    return null;
  };
  const load = async (specifier: string, from: string): Promise<SourceFile | null> => {
    const alias = aliases.find(([prefix]) => specifier.startsWith(prefix));
    const places = /^\.{1,2}(\/|$)/.test(specifier) ? [path.posix.join(path.posix.dirname(from), specifier)] : (alias?.[1].map((folder) => path.posix.join(folder, specifier.slice(alias[0].length))) ?? []);
    for (const place of places) {
      if (place.startsWith("..") || path.posix.isAbsolute(place) || /(^|\/)node_modules\//.test(place)) continue;
      const known = opened.get(place) ?? open(place);
      opened.set(place, known);
      const file = await known;
      if (file) return file;
    }
    return null;
  };
  const changing = await changingRoutes(routes, files, load);
  const why = new Map(changing.map((one) => [one.route, one.why]));
  return {
    routes: routes.map((route) => ({ ...route, ...(why.has(route) ? { changes: why.get(route) } : {}) })),
    changes: guardedRoutes(changing, routes),
    unread: [...unread].sort(),
    cut,
  };
}

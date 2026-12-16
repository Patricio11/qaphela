import { type Dirent, promises as fs } from "node:fs";
import path from "node:path";
import { readLaravel } from "@/lib/engine/laravel-changes";
import { nextBasePath, nextRoutes, type SourceFile, type SourceRoute } from "@/lib/engine/routes";
import { type Allowance, guardFor, isAllowed, type Place, readPlaces } from "@/lib/engine/source-changes";
import { EVERYWHERE, rewritesOf } from "@/lib/engine/source-paths";
import { maskSource } from "@/lib/engine/source-text";
import type { SourceChange } from "@/scanner-images/egress-proxy/guard";

/**
 * Reads the routes of a project's repository, and which of them change something when they are only
 * opened. The folder is one a person chose for the project. The Next.js route trees are walked, and from
 * there the files that they import, also from the repository's own packages. Links are not followed out
 * of the folder, installed packages are not read, and nothing is run: the files are opened as text, up to
 * a size. Of a Laravel app, all its own PHP and its Blade templates are read.
 */

const ROOTS = ["app", "src/app", "pages", "src/pages"];
const MAX_FILES = 5000;
const MAX_PHP = 15_000;
const MAX_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_DEPTH = 20;
const CODE = /\.(tsx?|jsx?|mjs|mdx?)$/;
const EXTENSIONS = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs"];

export interface SourceReading {
  routes: SourceRoute[];
  /** For the guard in the proxy. */
  changes: SourceChange[];
  /** Routes, layouts and middleware, with what each does on a GET. */
  places: Place[];
  /** What a person allowed and was applied, and what no longer fits the source and was not. */
  allowed: Allowance[];
  lapsed: Allowance[];
  /** Addresses that lead to somewhere that was not read. `middleware`: it sends requests on by itself. */
  rewrites: { elsewhere: number; unclear: number; middleware: boolean };
  /** Only of a Laravel app. */
  laravel?: LaravelFacts;
  /** Files that belong to a route and were not read: too large, or not readable. */
  unread: string[];
  /** The folder has more files than are looked at, so routes can be missing. */
  cut: boolean;
}

export interface LaravelFacts {
  /** Route definitions that could not be understood. */
  missed: string[];
  /** Routes that are answered by a class that is not in the repository. */
  elsewhere: number;
  /** Installed packages that add routes of their own, which are not in the list. */
  packages: string[];
  /** More routes change something than the proxy can be told one by one, so every address is refused. */
  crowded: boolean;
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

type FilesOf = (rest: string) => string[];

/** The packages that live in the repository itself (npm, Yarn and pnpm workspaces), by name, with the files that an import of one may mean. */
async function ownPackages(readText: (file: string) => Promise<string | null>, foldersIn: (folder: string) => Promise<string[]>): Promise<Map<string, FilesOf>> {
  const parsed = (text: string | null): Record<string, unknown> => {
    try {
      const value: unknown = JSON.parse(text ?? "{}");
      return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
    } catch {
      return {};
    }
  };
  const { workspaces } = parsed(await readText("package.json"));
  const listed = Array.isArray(workspaces) ? workspaces : ((workspaces as { packages?: unknown } | undefined)?.packages ?? []);
  const pnpm = /^packages:[ \t]*\n((?:[ \t]*(?:-.*|#.*)?\n?)*)/m.exec(((await readText("pnpm-workspace.yaml")) ?? "").replace(/\r/g, ""))?.[1] ?? "";
  const globs = [...(Array.isArray(listed) ? listed : []), ...[...pnpm.matchAll(/^\s*-\s*["']?([^"'\s#]+)/gm)].map((match) => match[1])];
  const found = new Map<string, FilesOf>();
  for (const glob of globs.slice(0, 50)) {
    if (typeof glob !== "string" || glob.startsWith("!")) continue;
    const base = path.posix.normalize(glob.replace(/\/?\*{0,2}$/, "") || ".");
    if (base.startsWith("..") || path.posix.isAbsolute(base) || base.includes("*")) continue;
    for (const folder of glob.endsWith("*") ? (await foldersIn(base)).slice(0, 200).map((name) => path.posix.join(base, name)) : [base]) {
      const about = parsed(await readText(`${folder}/package.json`));
      if (typeof about.name !== "string") continue;
      const entry = [about.source, about.exports, (about.exports as Record<string, unknown> | null | undefined)?.["."], about.module, about.main].filter((one): one is string => typeof one === "string");
      // What is built is often not there, or not readable. The source is tried first.
      found.set(about.name, (rest) => (rest ? [`src/${rest}`, rest] : ["src/index", "index", ...entry]).map((file) => path.posix.join(folder, file)));
    }
  }
  return found;
}

/** Where the PHP of a Laravel app stands, besides what composer.json says. */
const LARAVEL_FOLDERS = ["app", "bootstrap", "config", "routes", "src", "Modules", "modules", "packages", "domain"];
const LARAVEL_SKIPPED = new Set(["node_modules", "vendor", "storage", "tests", "Tests", "cache", "public", "lang", "stubs"]);
const ADDS_ROUTES = new Set("laravel/fortify laravel/jetstream laravel/ui laravel/horizon laravel/telescope laravel/nova laravel/pulse laravel/passport laravel/cashier laravel/folio laravel/mcp filament/filament livewire/livewire backpack/crud opcodesio/log-viewer rap2hpoutre/laravel-log-viewer barryvdh/laravel-debugbar knuckleswtf/scribe darkaonline/l5-swagger unisharp/laravel-filemanager tightenco/ziggy".split(" "));
const MOST_TOLD = 80_000;

/** Every address is guarded with `/index.php` before it as well: that is the same page where the web server does not hide it. */
function withIndex(changes: SourceChange[], folder: string): SourceChange[] {
  const all = changes.find((one) => one.route === EVERYWHERE.route && one.rest === "any" && !one.except);
  if (all) return [all];
  const put = (start: string) => changes.map((one): SourceChange => {
    const moved = (route: string) => (route === "/" ? start || "/" : start + route);
    return { ...one, route: moved(one.route), ...(one.except ? { except: one.except.map((other) => ({ ...other, route: moved(other.route) })) } : {}) };
  });
  return [...(folder === "" ? changes : put(folder)), ...put(`${folder}/index.php`)];
}

/** `targetPath`: the path of the target's own address. A Laravel app can live below it without knowing. */
export async function readSource(repoPath: string, allowances: Allowance[] = [], targetPath = "/"): Promise<SourceReading> {
  const at = (relative: string) => path.join(/* turbopackIgnore: true */ repoPath, relative);
  const root = await fs.realpath(/* turbopackIgnore: true */ repoPath).catch(() => null);
  if (root === null) return { routes: [], changes: [], places: [], allowed: [], lapsed: [], rewrites: { elsewhere: 0, unclear: 0, middleware: false }, unread: [], cut: false };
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

  const composer = await readText("composer.json");
  const isLaravel = /"laravel\/(?:framework|laravel)"/.test(composer ?? "");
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
  const php = isLaravel ? await readPhpFiles() : null;
  async function readPhpFiles(): Promise<{ code: SourceFile[]; views: Map<string, SourceFile>; packages: string[] }> {
    let about: { require?: Record<string, unknown>; autoload?: { "psr-4"?: Record<string, unknown>; files?: unknown } } = {};
    try {
      about = JSON.parse(composer ?? "{}") as typeof about;
    } catch {
      unread.add("composer.json");
    }
    const given = [...Object.values(about.autoload?.["psr-4"] ?? {}).flat(), ...(Array.isArray(about.autoload?.files) ? about.autoload.files.map((file) => path.posix.dirname(String(file))) : [])];
    const folders = new Set([...LARAVEL_FOLDERS, ...given.map((one) => path.posix.normalize(String(one)).replace(/\/$/, ""))].filter((one) => one !== "." && !one.startsWith("..") && !path.posix.isAbsolute(one) && !/^(?:database|tests|vendor)(?:\/|$)/.test(one)));
    const [code, views] = [new Map<string, SourceFile>(), new Map<string, SourceFile>()];
    let counted = 0;
    const gather = async (relative: string, into: Map<string, SourceFile>, depth: number): Promise<void> => {
      const entries = await fs.readdir(at(relative), { withFileTypes: true }).catch((): Dirent[] => []);
      if (depth > MAX_DEPTH) return void (cut = true);
      for (const entry of entries) {
        const name = `${relative}/${entry.name}`;
        if (entry.isDirectory() && (into === views || !LARAVEL_SKIPPED.has(entry.name))) await gather(name, into, depth + 1);
        else if (entry.isFile() && entry.name.endsWith(".php") && !into.has(name)) {
          if (into === code && entry.name.endsWith(".blade.php")) continue;
          if (++counted > MAX_PHP) return void (cut = true);
          const text = await readText(name);
          if (text !== null) into.set(name, { path: name, text });
        }
      }
    };
    // Windows does not tell `Modules` from `modules`.
    const real = new Set((await fs.readdir(/* turbopackIgnore: true */ repoPath).catch((): string[] => [])));
    for (const folder of folders) if (real.has(folder.split("/")[0] ?? "")) await gather(folder, code, 0);
    await gather("resources/views", views, 0);
    return { code: [...code.values()], views, packages: Object.keys(about.require ?? {}).filter((name) => ADDS_ROUTES.has(name)) };
  }
  let config = "";
  for (const name of ["next.config.ts", "next.config.mjs", "next.config.js"]) config ||= (await readText(name)) ?? "";
  const basePath = nextBasePath(config);
  const ofNext = nextRoutes([...files.values()], basePath);
  const laravel = php ? readLaravel(php.code, php.views) : null;
  const routes = [...ofNext, ...(laravel?.routes ?? [])];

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
  const own = await ownPackages(readText, async (folder) => (await fs.readdir(at(folder), { withFileTypes: true }).catch((): Dirent[] => [])).flatMap((entry) => (entry.isDirectory() ? [entry.name] : [])));
  const load = async (specifier: string, from: string): Promise<SourceFile | null> => {
    const alias = aliases.find(([prefix]) => specifier.startsWith(prefix));
    const name = /^(?:@[^/]+\/)?[^/]+/.exec(specifier)?.[0] ?? "";
    const inPackage = own.get(name)?.(specifier.slice(name.length + 1)) ?? [];
    const places = /^\.{1,2}(\/|$)/.test(specifier) ? [path.posix.join(path.posix.dirname(from), specifier)] : [...(alias?.[1].map((folder) => path.posix.join(folder, specifier.slice(alias[0].length))) ?? []), ...inPackage];
    for (const place of places) {
      if (place.startsWith("..") || path.posix.isAbsolute(place) || /(^|\/)node_modules\//.test(place)) continue;
      const known = opened.get(place) ?? open(place);
      opened.set(place, known);
      const file = await known;
      if (file) return file;
    }
    return null;
  };
  const places = [...(await readPlaces(ofNext, files, load, basePath)), ...(laravel?.places ?? [])];
  const rewrites = rewritesOf(config, basePath);
  const refused = places.filter((place) => place.writes.length > 0 && !isAllowed(place, allowances));
  const { changes: found, why } = guardFor(refused, routes, rewrites, laravel && ofNext.length === 0 ? laravel.wins : undefined);
  const base = targetPath.replace(/\/+$/, "").replace(/\/index\.php$/, "");
  const first = base.split("/")[1];
  // A path that one of its routes starts with is a part of the app, and not the folder that it lives in.
  const folder = first === undefined || routes.some((route) => route.template.split("/")[1] === first) ? "" : base;
  // The proxy can take less than everything: see `fitChanges`, which leaves out reasons and exceptions.
  const tooMuch = (list: SourceChange[]) => Buffer.byteLength(JSON.stringify(list.map(({ route, rest }) => ({ route, rest, why: "see the scan page" })))) > MOST_TOLD;
  let changes = laravel ? withIndex(found, folder) : found;
  if (laravel && tooMuch(changes)) changes = [...changes.slice(0, found.length), { route: `${folder}/index.php/{path}`, rest: "any", why: "it may be a route that its source changes something on" }];
  const crowded = laravel !== null && tooMuch(changes);
  if (crowded) changes = [{ ...EVERYWHERE, why: "the source has more routes that change something than the proxy can be told" }];
  const middleware = places.filter((place) => place.patterns && CODE.test(place.file));
  const sendsOn = await Promise.all(middleware.map(async ({ file }) => /\.\s*rewrite\s*\(/.test(maskSource((await load(`./${path.posix.basename(file)}`, file))?.text ?? "").code)));
  const still = (one: Allowance) => places.some((place) => place.place === one.place && isAllowed(place, [one]));
  return {
    routes: routes.map((route) => ({ ...route, ...(laravel ? { template: folder === "" ? route.template : folder + (route.template === "/" ? "" : route.template) } : {}), ...(why.has(route) ? { changes: why.get(route) } : {}) })),
    changes,
    places,
    allowed: allowances.filter(still),
    lapsed: allowances.filter((one) => !still(one)),
    rewrites: { elsewhere: rewrites.elsewhere, unclear: rewrites.unclear, middleware: sendsOn.includes(true) },
    ...(laravel && php ? { laravel: { missed: laravel.missed, elsewhere: laravel.elsewhere, packages: php.packages, crowded } } : {}),
    unread: [...unread].sort(),
    cut,
  };
}

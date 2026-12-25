import { type Dirent, promises as nodeFs } from "node:fs";
import { isBuiltin } from "node:module";
import path from "node:path";
import { readLaravel } from "@/lib/engine/laravel-changes";
import type { GuardedRoute } from "@/lib/engine/laravel-gap";
import { nextBasePath, nextRoutes, type SourceFile, type SourceRoute } from "@/lib/engine/routes";
import { type Allowance, guardFor, isAllowed, packageOf, type Place, Reader, readPlaces } from "@/lib/engine/source-changes";
import { EVERYWHERE, rewritesOf } from "@/lib/engine/source-paths";
import { maskSource } from "@/lib/engine/source-text";
import { readYii } from "@/lib/engine/yii-changes";
import type { YiiGuarded } from "@/lib/engine/yii-gap";
import type { SourceChange } from "@/scanner-images/egress-proxy/guard";
import { type Witness, witnessed } from "./source-witness";

/**
 * Reads the routes of a project's repository, and which of them change something when they are only
 * opened. The folder is one a person chose for the project. The Next.js route trees are walked, and from
 * there the files that they import, also from the repository's own packages and from installed ones.
 * Links are not followed out of the folder, and nothing is run: the files are opened as text, up to
 * a size. Of a Laravel or Yii app, all its own PHP and its templates are read.
 */

const ROOTS = ["app", "src/app", "pages", "src/pages"];
const MAX_FILES = 5000;
const MAX_PHP = 15_000;
const MAX_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_DEPTH = 20;
const CODE = /\.(tsx?|jsx?|mjs|mdx?)$/;
/** For all installed packages together, and for one file of them, which is often a whole library. */
const MAX_PACKAGE_TOTAL = 32 * 1024 * 1024;
const MAX_PACKAGE_FILE = 1024 * 1024;
const PACKAGE_EXTENSIONS = ["", ".js", ".mjs", ".cjs", "/index.js", "/index.mjs", "/index.cjs"];
/**
 * What these do is told by the name of what is called in them, which is read in the application's own code:
 * the framework, what talks to a database, to other systems or by mail, and sign-in libraries. Their own code
 * can do everything, whatever it is asked for.
 */
const BY_NAME = /^(?:next|react|react-dom|react-server-dom-[\w-]+|scheduler|vue|svelte|typescript|webpack|esbuild|sharp|@?prisma|@prisma\/.+|\.prisma|drizzle-orm|typeorm|mongoose|mongodb|knex|kysely|sequelize|@mikro-orm\/.+|pg|pg-[\w-]+|postgres|mysql2?|better-sqlite3|sqlite3?|@libsql\/.+|@neondatabase\/.+|@planetscale\/.+|ioredis|redis|@redis\/.+|@upstash\/.+|@vercel\/.+|firebase|firebase-admin|@firebase\/.+|@google-cloud\/.+|@supabase\/.+|@aws-sdk\/.+|aws-sdk|@azure\/.+|stripe|axios|got|ky|undici|node-fetch|nodemailer|resend|twilio|@sendgrid\/.+|mailgun\.js|next-auth|@auth\/.+|better-auth|@clerk\/.+|@sentry\/.+|@opentelemetry\/.+)$/;
/** The same for PHP. */
const PHP_BY_NAME = /^(?:php|ext-.+|laravel\/(?:framework|tinker|sail|pint|telescope|horizon|pulse|octane|reverb|scout|prompts|serializable-closure)|illuminate\/.+|symfony\/.+|doctrine\/.+|guzzlehttp\/.+|psr\/.+|league\/.+|monolog\/.+|nesbot\/.+|ramsey\/.+|aws\/.+|stripe\/.+|google\/.+|sentry\/.+|predis\/.+|phpoffice\/.+|nikic\/.+|phpunit\/.+|yiisoft\/.+|twilio\/.+|mongodb\/.+)$/;
const MAX_PACKAGE_PHP = 6000;
const EXTENSIONS = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs"];

export interface SourceReading {
  routes: SourceRoute[];
  /** For the guard in the proxy. */
  changes: SourceChange[];
  /** Level 2, only where it was asked for and only of a Yii app so far: routes that send a message or ask another system when something is sent to them. */
  sends?: SourceChange[];
  /** Routes, layouts and middleware, with what each does on a GET. */
  places: Place[];
  /** What a person allowed and was applied, and what no longer fits the source and was not. */
  allowed: Allowance[];
  lapsed: Allowance[];
  /** Addresses that lead to somewhere that was not read. `middleware`: it sends requests on by itself. */
  rewrites: { elsewhere: number; unclear: number; middleware: boolean };
  /** Of a Laravel or Yii app: the folder below the address of the target that it lives in, or "". */
  folder?: string;
  /** Only of a Laravel app. */
  laravel?: LaravelFacts;
  /** Every route of a Laravel app with the middleware that stands before its handler. */
  guarded?: GuardedRoute[];
  /** Every action of a Yii app with the filters that stand before it. */
  yiiGuarded?: YiiGuarded[];
  /** The same of a Yii app. `apps`: the folders that each hold an application, where there are several. */
  yii?: LaravelFacts & { apps: string[] };
  /** Files that belong to a route and were not read: too large, or not readable. */
  unread: string[];
  /** Installed packages whose code was followed, and those of them where something that is called could not be. */
  packages: { read: string[]; unread: string[] };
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

/** The files that an import of a package may mean, the likeliest first: what its `exports` say for a server, and else its main file. */
function entriesOf(about: Record<string, unknown>, rest: string): string[] {
  const picked = (value: unknown, star = ""): string[] => {
    if (typeof value === "string") return [value.replaceAll("*", star)];
    if (Array.isArray(value)) return value.flatMap((one) => picked(one, star));
    if (value === null || typeof value !== "object") return [];
    const by = value as Record<string, unknown>;
    return ["react-server", "node", "import", "module", "require", "default"].flatMap((name) => (Object.hasOwn(by, name) ? picked(by[name], star) : []));
  };
  const { exports } = about;
  const listed = exports !== null && typeof exports === "object" && Object.keys(exports).some((name) => name.startsWith(".")) ? (exports as Record<string, unknown>) : exports === undefined ? null : { ".": exports };
  const wanted = rest === "" ? "." : `./${rest}`;
  if (listed) {
    if (Object.hasOwn(listed, wanted)) return picked(listed[wanted]);
    for (const [name, value] of Object.entries(listed)) {
      const [before = "", after] = name.split("*");
      if (after !== undefined && wanted.startsWith(before) && wanted.endsWith(after) && wanted.length >= before.length + after.length) return picked(value, wanted.slice(before.length, wanted.length - after.length));
    }
    return [];
  }
  return rest === "" ? [...[about.module, about.main].filter((one): one is string => typeof one === "string"), "index"] : [rest];
}

/** Where the PHP of a Laravel app stands, besides what composer.json says. */
const LARAVEL_FOLDERS = ["app", "bootstrap", "config", "routes", "src", "Modules", "modules", "packages", "domain"];
const LARAVEL_SKIPPED = new Set(["node_modules", "vendor", "storage", "tests", "Tests", "cache", "public", "lang", "stubs"]);
const ADDS_ROUTES = new Set("laravel/fortify laravel/jetstream laravel/ui laravel/horizon laravel/telescope laravel/nova laravel/pulse laravel/passport laravel/cashier laravel/folio laravel/mcp filament/filament livewire/livewire backpack/crud opcodesio/log-viewer rap2hpoutre/laravel-log-viewer barryvdh/laravel-debugbar knuckleswtf/scribe darkaonline/l5-swagger unisharp/laravel-filemanager tightenco/ziggy".split(" "));
/** More than this, and every address is refused. A list that is too long for the settings of the proxy goes to it by a command (`placeChanges`). */
const MOST_TOLD = 3_000_000;

/** A Yii app stands in any folder, and its views among them. Here is what holds no page of it. */
const YII_SKIPPED = new Set(["node_modules", "vendor", "runtime", "tests", "test", "migrations", "messages", "environments", "web", "public"]);

/** Every address is guarded with `/index.php` before it as well: that is the same page where the web server does not hide it. */
function withIndex(changes: SourceChange[], folder: string): SourceChange[] {
  const all = changes.find((one) => one.route === EVERYWHERE.route && one.rest === "any" && !one.except);
  if (all) return [all];
  const put = (start: string) => changes.map((one): SourceChange => {
    const moved = (route: string) => (route === "/" ? start || "/" : start + route);
    const { query, ...rest } = one;
    // A parameter names the page without the folder. Once is enough for it.
    return { ...rest, ...(query && start === "" ? { query } : {}), route: moved(one.route), ...(one.except ? { except: one.except.map((other) => ({ ...other, route: moved(other.route) })) } : {}) };
  });
  const named = changes.flatMap(({ route, query, why }) => (query && folder !== "" ? [{ route, query, why }] : []));
  return [...named, ...(folder === "" ? changes : put(folder)), ...put(`${folder}/index.php`)];
}

/**
 * `targetPath`: the path of the target's own address. A Laravel app can live below it without knowing.
 * `witness`: every question that is asked of the folder is written down in it, with its answer, for a reading that is kept (`source-kept.ts`).
 */
export async function readSource(repoPath: string, allowances: Allowance[] = [], targetPath = "/", also: { sends?: boolean; witness?: Witness } = {}): Promise<SourceReading> {
  // Every file and folder is asked through this one, and nowhere else in this function: a question that went past it could change unseen under a kept reading.
  const fs = also.witness ? witnessed(nodeFs, also.witness) : nodeFs;
  const at = (relative: string) => path.join(/* turbopackIgnore: true */ repoPath, relative);
  const root = await fs.realpath(/* turbopackIgnore: true */ repoPath).catch(() => null);
  if (root === null) return { routes: [], changes: [], places: [], allowed: [], lapsed: [], rewrites: { elsewhere: 0, unclear: 0, middleware: false }, unread: [], packages: { read: [], unread: [] }, cut: false };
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
  const isYii = !isLaravel && /"yiisoft\/yii2"\s*:/.test(composer ?? "");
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
  const php = isLaravel || isYii ? await readPhpFiles() : null;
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
        const name = relative === "" ? entry.name : `${relative}/${entry.name}`;
        if (isYii && into !== views && entry.isDirectory() && (YII_SKIPPED.has(entry.name) || entry.name.startsWith("."))) continue;
        if (entry.isDirectory() && isYii) await gather(name, entry.name === "views" ? views : into, depth + 1);
        else if (entry.isDirectory() && (into === views || !LARAVEL_SKIPPED.has(entry.name))) await gather(name, into, depth + 1);
        else if (entry.isFile() && entry.name.endsWith(".php") && !into.has(name)) {
          if (into === code && entry.name.endsWith(".blade.php")) continue;
          if (++counted > MAX_PHP) return void (cut = true);
          const text = await readText(name);
          if (text !== null) into.set(name, { path: name, text });
        }
      }
    };
    if (isYii) {
      await gather("", code, 0);
      return { code: [...code.values()], views, packages: [] };
    }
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
  const [packagesRead, packagesUnread] = [new Set<string>(), new Set<string>()];
  let packageBytes = 0;
  const laravel = php && isLaravel ? readLaravel(php.code, php.views, await installedPhp()) : null;
  const yii = php && isYii ? readYii(php.code, php.views, await installedPhp(), undefined, also) : null;
  const ofPhp = laravel ?? yii;
  for (const name of ofPhp?.packagesRead ?? []) packagesRead.add(name);
  const routes = [...ofNext, ...(ofPhp?.routes ?? [])];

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
  /** A file of an installed package, by its path in the repository. Links stay inside it: pnpm makes one for every package. */
  const openInstalled = async (relative: string): Promise<SourceFile | null> => {
    for (const extension of PACKAGE_EXTENSIONS) {
      if (!/\.[cm]?js$/.test(relative + extension)) continue;
      const full = await fs.realpath(at(relative + extension)).catch(() => null);
      const real = full === null ? "" : path.relative(root, full).replaceAll("\\", "/");
      const info = full === null || real.startsWith("..") || path.isAbsolute(real) ? null : await fs.stat(full).catch(() => null);
      const name = packageOf(real);
      if (full === null || !info?.isFile() || name === null) continue;
      const fits = info.size <= MAX_PACKAGE_FILE && packageBytes + info.size <= MAX_PACKAGE_TOTAL;
      if (fits) packageBytes += info.size;
      const text = fits ? await fs.readFile(full, "utf8").catch(() => null) : null;
      if (text === null) {
        packagesUnread.add(name);
        return null;
      }
      packagesRead.add(name);
      return { path: real, text };
    }
    return null;
  };
  /** The classes of the packages that the app itself asks for, by where composer looks for them. Their text only: one is read as PHP when the app comes to it. */
  async function installedPhp(): Promise<Map<string, SourceFile>> {
    const classes = new Map<string, SourceFile>();
    const json = async (file: string): Promise<Record<string, unknown>> => {
      try {
        const value: unknown = JSON.parse((await fs.readFile(at(file), "utf8")));
        return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : {};
      } catch {
        return {};
      }
    };
    const entries = (value: unknown) => (value !== null && typeof value === "object" ? Object.entries(value) : []);
    let counted = 0;
    for (const [name] of entries((await json("composer.json")).require)) {
      if (!/^[\w.-]+\/[\w.-]+$/.test(name) || name.includes("..") || PHP_BY_NAME.test(name)) continue;
      const home = `vendor/${name}`;
      const gather = async (relative: string, space: string, depth: number): Promise<void> => {
        for (const entry of depth > MAX_DEPTH ? [] : await fs.readdir(at(relative), { withFileTypes: true }).catch((): Dirent[] => [])) {
          if (entry.isDirectory()) {
            if (!/^(?:tests?|node_modules|vendor)$/i.test(entry.name)) await gather(`${relative}/${entry.name}`, `${space}${entry.name}\\`, depth + 1);
            continue;
          }
          if (!entry.isFile() || !entry.name.endsWith(".php")) continue;
          const file = `${relative}/${entry.name}`;
          const size = (await fs.stat(at(file)).catch(() => null))?.size ?? Infinity;
          if (++counted > MAX_PACKAGE_PHP || size > MAX_BYTES || packageBytes + size > MAX_PACKAGE_TOTAL) {
            packagesUnread.add(name);
            continue;
          }
          packageBytes += size;
          const text = await fs.readFile(at(file), "utf8").catch(() => null);
          if (text !== null) classes.set(`${space}${entry.name.slice(0, -4)}`.toLowerCase(), { path: file, text });
        }
      };
      // A package that is a link, as to a folder beside the app, can lead out of the repository.
      const real = path.relative(root as string, await fs.realpath(at(home)).catch(() => ".."));
      if (real.startsWith("..") || path.isAbsolute(real)) continue;
      for (const [space, folders] of entries(((await json(`${home}/composer.json`)).autoload as Record<string, unknown> | undefined)?.["psr-4"])) {
        for (const folder of [folders].flat()) {
          const place = path.posix.join(home, String(folder)).replace(/\/$/, "");
          if (place === home || place.startsWith(`${home}/`)) await gather(place, space, 0);
        }
      }
    }
    return classes;
  }
  const once = (key: string, read: () => Promise<SourceFile | null>) => {
    const known = opened.get(key) ?? read();
    opened.set(key, known);
    return known;
  };
  const installed = async (specifier: string, from: string): Promise<SourceFile | null> => {
    if (specifier.startsWith(".")) return once(`installed ${path.posix.join(path.posix.dirname(from), specifier)}`, () => openInstalled(path.posix.join(path.posix.dirname(from), specifier)));
    const name = /^(?:@[^/]+\/)?[^/]+/.exec(specifier)?.[0] ?? "";
    if (!/^(?:@[\w.-]+\/)?[\w.-]+$/.test(name) || name.startsWith(".") || isBuiltin(specifier) || BY_NAME.test(name)) return null;
    // The nearest folder of packages above the file, as Node looks for it.
    for (let folder = path.posix.dirname(from); ; folder = path.posix.dirname(folder)) {
      const home = path.posix.join(folder, "node_modules", name);
      const found = await once(`package ${home} ${specifier}`, async () => {
        const text = await fs.readFile(at(`${home}/package.json`), "utf8").catch(() => null);
        if (text === null) return null;
        let about: Record<string, unknown> = {};
        try {
          about = JSON.parse(text) as Record<string, unknown>;
        } catch {
          // Then only its usual file can be tried.
        }
        for (const entry of entriesOf(about ?? {}, specifier.slice(name.length + 1))) {
          const place = path.posix.join(home, entry);
          const file = place.startsWith(`${home}/`) ? await openInstalled(place) : null;
          if (file) return file;
        }
        return null;
      });
      if (found) return found;
      if (folder === "." || folder === "/" || folder === "") return null;
    }
  };
  const load = async (specifier: string, from: string): Promise<SourceFile | null> => {
    if (packageOf(from) !== null) return installed(specifier, from);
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
    return specifier.startsWith(".") || own.has(name) || alias?.[0] ? null : installed(specifier, from);
  };
  const reader = new Reader(load);
  const places = [...(await readPlaces(ofNext, files, load, basePath, reader)), ...(ofPhp?.places ?? [])];
  for (const name of reader.lost) packagesUnread.add(name);
  const rewrites = rewritesOf(config, basePath);
  const refused = places.filter((place) => place.writes.length > 0 && !isAllowed(place, allowances));
  const { changes: found, why } = guardFor(refused, routes, rewrites, ofPhp && ofNext.length === 0 ? ofPhp.wins : undefined);
  const base = targetPath.replace(/\/+$/, "").replace(/\/index\.php$/, "");
  const first = base.split("/")[1];
  // A path that one of its routes starts with is a part of the app, and not the folder that it lives in.
  const folder = first === undefined || routes.some((route) => route.template.split("/")[1] === first) ? "" : base;
  // The proxy can take less than everything: see `fitChanges`, which leaves out reasons and exceptions.
  const tooMuch = (list: SourceChange[]) => Buffer.byteLength(JSON.stringify(list.map(({ route, rest, query }) => ({ route, rest, query, why: "see the scan page" })))) > MOST_TOLD;
  let changes = ofPhp ? withIndex(found, folder) : found;
  // `/index.php` alone is the front page, and in Yii every page that a parameter names.
  if (ofPhp && tooMuch(changes)) changes = [...changes.filter((one) => !one.route.startsWith(`${folder}/index.php/`)), { route: `${folder}/index.php/{path}`, rest: laravel ? "any" : "some", why: "it may be a route that its source changes something on" }];
  const crowded = ofPhp !== null && tooMuch(changes);
  if (crowded) changes = [{ ...EVERYWHERE, why: "the source has more routes that change something than the proxy can be told" }];
  // No allowance takes from this list: it is about what leaves the application, and a person opens such a path by name on the target page.
  let sends = yii && also.sends ? withIndex(guardFor(yii.sent, routes, rewrites, ofNext.length === 0 ? yii.wins : undefined).changes, folder) : undefined;
  if (sends && tooMuch(sends)) sends = [{ ...EVERYWHERE, why: "the source has more routes that send something on than the proxy can be told" }];
  const middleware = places.filter((place) => place.patterns && CODE.test(place.file));
  const sendsOn = await Promise.all(middleware.map(async ({ file }) => /\.\s*rewrite\s*\(/.test(maskSource((await load(`./${path.posix.basename(file)}`, file))?.text ?? "").code)));
  const listed = routes.filter((route) => !yii?.unlisted.has(route));
  const addressOf = (route: SourceRoute) => (yii && !ofNext.includes(route) ? yii.shown(route, folder) : laravel && folder !== "" ? folder + (route.template === "/" ? "" : route.template) : route.template);
  const still = (one: Allowance) => places.some((place) => place.place === one.place && isAllowed(place, [one]));
  return {
    routes: listed.map((route) => ({ ...route, template: addressOf(route), ...(why.has(route) ? { changes: why.get(route) } : {}) })),
    changes,
    ...(sends ? { sends } : {}),
    // Other names of a page are guarded, and not counted.
    places: yii ? places.map((place) => ({ ...place, routes: place.routes.filter((route) => !yii.unlisted.has(route)) })) : places,
    allowed: allowances.filter(still),
    lapsed: allowances.filter((one) => !still(one)),
    rewrites: { elsewhere: rewrites.elsewhere, unclear: rewrites.unclear, middleware: sendsOn.includes(true) },
    ...(ofPhp ? { folder } : {}),
    ...(laravel ? { guarded: laravel.guarded } : {}),
    ...(laravel && php ? { laravel: { missed: laravel.missed, elsewhere: laravel.elsewhere, packages: php.packages, crowded } } : {}),
    ...(yii ? { yiiGuarded: yii.guarded(folder) } : {}),
    ...(yii ? { yii: { missed: yii.missed, elsewhere: yii.elsewhere, packages: yii.modules, crowded, apps: yii.apps } } : {}),
    unread: [...unread].sort(),
    packages: { read: [...packagesRead].sort(), unread: [...packagesUnread].sort() },
    cut,
  };
}

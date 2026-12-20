/**
 * The stack detector (ROADMAP.md, Phase 6): which framework is the target built on, by what the
 * source says and by what the running target showed? Pure: it is handed texts and names.
 *
 * A pack is a set of checks for one framework. It is picked when one sign of its framework was seen,
 * and every sign is said, so that a person can see why a pack ran. A sign of the source counts for
 * more than one of the running target, and both are kept apart: the folder may be another
 * application than the one that runs.
 */

export const PACKS = ["nextjs", "laravel"] as const;
export type Pack = (typeof PACKS)[number];
export const PACK_LABELS: Record<Pack, string> = { nextjs: "Next.js", laravel: "Laravel" };

export interface StackSigns {
  /** The text of each `package.json` and `composer.json` of the project's own, by its path. */
  manifests: Record<string, string>;
  /** The paths of the project's own files. */
  files: string[];
  /** What httpx named, the headers of the first answer with names in small letters, and the paths the crawl came to. All absent on a scan without them. */
  technologies?: string[];
  headers?: Record<string, string>;
  paths?: string[];
}

export interface PickedPack {
  pack: Pack;
  label: string;
  /** What was seen, each as a sentence. `source`: at least one sign is of the source folder. */
  why: string[];
  source: boolean;
}

const parsed = (text: string): Record<string, unknown> => {
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  } catch {
    return {};
  }
};
const names = (value: unknown): string[] => (value && typeof value === "object" && !Array.isArray(value) ? Object.keys(value) : []);
const folderOf = (file: string) => (file.includes("/") ? file.slice(0, file.lastIndexOf("/")) : "");
const inFolder = (folder: string) => (folder === "" ? "" : ` in ${folder}`);

function fromSource(signs: StackSigns): Record<Pack, string[]> {
  const found: Record<Pack, string[]> = { nextjs: [], laravel: [] };
  for (const [file, text] of Object.entries(signs.manifests).sort(([a], [b]) => a.localeCompare(b))) {
    const manifest = parsed(text);
    if (file.endsWith("package.json") && [...names(manifest.dependencies), ...names(manifest.devDependencies)].includes("next")) found.nextjs.push(`${file} names the package next.`);
    if (file.endsWith("composer.json") && names(manifest.require).includes("laravel/framework")) found.laravel.push(`${file} names the package laravel/framework.`);
  }
  for (const file of [...signs.files].sort()) {
    if (/(^|\/)next\.config\.(js|mjs|cjs|ts)$/.test(file)) found.nextjs.push(`The source has a ${file}.`);
    // `artisan` alone is in many PHP projects that copied it. With the folder of the framework's own start file it is Laravel.
    if (/(^|\/)artisan$/.test(file) && signs.files.includes(`${folderOf(file) === "" ? "" : `${folderOf(file)}/`}bootstrap/app.php`)) found.laravel.push(`The source has artisan and bootstrap/app.php${inFolder(folderOf(file))}.`);
  }
  return found;
}

function fromTarget(signs: StackSigns): Record<Pack, string[]> {
  const found: Record<Pack, string[]> = { nextjs: [], laravel: [] };
  const technologies = signs.technologies ?? [];
  const headers = signs.headers ?? {};
  const paths = signs.paths ?? [];
  if (technologies.some((one) => /^next\.js\b/i.test(one))) found.nextjs.push("httpx named Next.js on the running target.");
  if (/next\.js/i.test(headers["x-powered-by"] ?? "")) found.nextjs.push("The running target answers with the header x-powered-by: Next.js.");
  if (paths.some((one) => /^\/_next\/(static|image|data)\b/.test(one))) found.nextjs.push("The pages of the running target link to addresses under /_next/.");
  if (technologies.some((one) => /^laravel\b/i.test(one))) found.laravel.push("httpx named Laravel on the running target.");
  const cookies = headers["set-cookie"] ?? "";
  if (/\blaravel_session=/i.test(cookies)) found.laravel.push("The running target sets the cookie laravel_session.");
  // Laravel names its session cookie after the application. The pair with XSRF-TOKEN is its own.
  else if (/\bXSRF-TOKEN=/.test(cookies) && /\b[a-z0-9_]+_session=/.test(cookies)) found.laravel.push("The running target sets the cookie XSRF-TOKEN and a session cookie, as Laravel does.");
  return found;
}

/** The packs to run, in the order of `PACKS`. Empty: no sign of a framework that has a pack. */
export function detectStack(signs: StackSigns): PickedPack[] {
  const source = fromSource(signs);
  const target = fromTarget(signs);
  return PACKS.flatMap((pack) => {
    const why = [...source[pack], ...target[pack]];
    return why.length > 0 ? [{ pack, label: PACK_LABELS[pack], why: why.slice(0, 6), source: source[pack].length > 0 }] : [];
  });
}

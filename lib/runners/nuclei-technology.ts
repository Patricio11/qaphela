import { NUCLEI_FAMILIES } from "./nuclei-families";

/**
 * Send less (ROADMAP, Phase 5): on the Standard profile a template about one product runs only when the
 * scan saw a sign of that product. An Express app is not asked for the paths of a WordPress plugin.
 *
 * A table that a person wrote. A product is in it only when it cannot easily hide: where it runs, its
 * pages link to paths of its own, or its answers name it. Spring Boot, Laravel and Symfony are left out
 * on purpose: an API built on one of them shows nothing by which to know it, so their templates always
 * run. So does every template with the tag `kev`, whatever product it names, and every template of the
 * Deep profile.
 *
 * Which template belongs to which product is in nuclei-families.ts, written by `npm run nuclei:families`
 * from the tags in the image. A template that is in no list always runs, so a list that is out of date
 * sends more and never less.
 */
export interface Family {
  /** The key in nuclei-families.ts. */
  name: string;
  label: string;
  /** A template with one of these tags is about this product. */
  tags: string[];
  /** A technology as httpx names it. */
  technology: RegExp;
  /** The path and query of an address in the site map. */
  path: RegExp;
  /** A header of the answer to the first request, as "name: value" with the name in small letters. */
  header?: RegExp;
}

export const FAMILIES: Family[] = [
  {
    name: "wordpress",
    label: "WordPress",
    tags: ["wordpress", "wp", "wp-plugin", "wp-theme"],
    technology: /^(wordpress|woocommerce)\b/i,
    path: /\/(wp-content|wp-includes|wp-json|wp-admin)(\/|$)|\/(wp-login|xmlrpc)\.php/i,
    header: /^link: .*api\.w\.org|^x-pingback: /i,
  },
  {
    name: "drupal",
    label: "Drupal",
    tags: ["drupal"],
    technology: /^drupal\b/i,
    path: /\/sites\/(default|all)\/|\/core\/(misc|themes|modules|assets)\/|\/misc\/drupal\.js/i,
    header: /^x-generator: drupal|^x-drupal-/i,
  },
  {
    name: "joomla",
    label: "Joomla",
    tags: ["joomla"],
    technology: /^joomla\b/i,
    path: /\/media\/(jui|system)\/|\/components\/com_|[?&]option=com_/i,
    header: /^x-content-encoded-by: joomla/i,
  },
  {
    name: "aem",
    label: "Adobe Experience Manager",
    tags: ["aem"],
    technology: /^adobe experience manager\b/i,
    path: /\/etc\.clientlibs\/|\/etc\/designs\/|\/content\/dam\/|\/libs\/(granite|cq)\//i,
  },
  {
    name: "sharepoint",
    label: "SharePoint",
    tags: ["sharepoint"],
    technology: /sharepoint/i,
    path: /\/(_layouts|_vti_bin|_catalogs|sitepages)\//i,
    header: /^(microsoftsharepointteamservices|sprequestguid|x-sharepointhealthscore): /i,
  },
];

/** A template with one of these tags is in no family: a flaw that is known to be exploited is always looked for. */
export const ALWAYS_TAGS = ["kev"];

/** The family of a template by its tags, or null. One that fits two families is in neither. */
export function familyOfTags(tags: string[]): Family | null {
  if (ALWAYS_TAGS.some((tag) => tags.includes(tag))) return null;
  const fits = FAMILIES.filter((family) => family.tags.some((tag) => tags.includes(tag)));
  return fits.length === 1 ? fits[0]! : null;
}

/** What a scan saw of the target before nuclei ran. */
export interface Seen {
  /** As httpx reports them: "Express", "WordPress:6.2". */
  technologies: string[];
  /** Of the answers httpx got, names in small letters. */
  headers: Record<string, string>;
  /** The addresses of the site map. */
  urls: string[];
}

const pathOf = (url: string): string | null => {
  try {
    const parsed = new URL(url);
    return parsed.pathname + parsed.search;
  } catch {
    return null;
  }
};

/** The sign of this product that the scan saw, in words for the log. Null: none. */
export function signOf(family: Family, seen: Seen): string | null {
  const technology = seen.technologies.find((name) => family.technology.test(name));
  if (technology) return `httpx named ${technology.replace(":", " ")}`;
  if (family.header) {
    const header = Object.entries(seen.headers).find(([name, value]) => family.header!.test(`${name}: ${value}`));
    if (header) return `the header ${header[0]}`;
  }
  for (const url of seen.urls) {
    const path = pathOf(url);
    if (path !== null && family.path.test(path)) return `the address ${path.slice(0, 80)}`;
  }
  return null;
}

export interface Choice<T> {
  run: T[];
  /** Products of which no sign was seen, with how many templates did not run for it. */
  skipped: { label: string; templates: number }[];
  /** Products of which a sign was seen, with the sign. */
  found: { label: string; templates: number; sign: string }[];
}

/**
 * The templates to run, of those that may run. `seen` null means that nothing is known of the target, and
 * then everything runs. `families` is the generated list; a test may give its own.
 */
export function chooseByTechnology<T extends { path: string }>(templates: T[], seen: Seen | null, families: Record<string, string[]> = NUCLEI_FAMILIES): Choice<T> {
  if (seen === null) return { run: templates, skipped: [], found: [] };
  const out = new Set<string>();
  const skipped: Choice<T>["skipped"] = [];
  const found: Choice<T>["found"] = [];
  const there = new Set(templates.map((one) => one.path));
  for (const family of FAMILIES) {
    const own = (families[family.name] ?? []).filter((path) => there.has(path));
    if (own.length === 0) continue;
    const sign = signOf(family, seen);
    if (sign !== null) found.push({ label: family.label, templates: own.length, sign });
    else {
      skipped.push({ label: family.label, templates: own.length });
      for (const path of own) out.add(path);
    }
  }
  return { run: templates.filter((one) => !out.has(one.path)), skipped, found };
}

import { fingerprint } from "@/lib/engine/fingerprint";
import type { Pack } from "@/lib/engine/stack";
import type { Category, Confidence, ObservationDraft, Severity } from "@/lib/engine/types";
import type { ConfigAnswer } from "./config";

/**
 * The live checks of the framework packs (ROADMAP.md, Phase 6): what a Next.js or a Laravel
 * application hands out when it was put on a server the way it runs on a developer's computer.
 *
 * They are checks of how the target is set up, so they run in that step and report under its name,
 * and only for a framework of which the scan saw a sign (lib/engine/stack.ts). Every check is one GET
 * of a fixed address that only this framework has. An answer counts only when it has the form of the
 * thing itself: an application that answers 200 with its front page for any address has no Telescope.
 * Nothing that is found is used, and of a log or a list of packages nothing is kept but a count.
 *
 * Not here, and why: whether a server action can be called without a session. That needs a POST, and
 * calling an action does what the action does. It is no read.
 */

const TOOL = "config";

export interface FrameworkInput {
  baseUrl: string;
  packs: readonly Pack[];
  ask: (url: string) => Promise<ConfigAnswer>;
  /** The target is on this computer or a local name: a development copy. */
  local: boolean;
}

export interface FrameworkResult {
  drafts: ObservationDraft[];
  requests: number;
  /** How many checks were asked for each pack, and how many of them found something. */
  ran: Partial<Record<Pack, { checks: number; found: number }>>;
}

interface Seen {
  /** What the answer shows, for the evidence. Never a value of the answer. */
  shows: string;
  /** More for the description. */
  more?: string;
}

interface Check {
  pack: Pack;
  rule: string;
  /** Below the folder of the target, without a leading slash. */
  path: string;
  title: string;
  category: Category;
  cwe: string;
  severity: Severity;
  confidence: Confidence;
  /** A tool for development: on a local address it is there on purpose. */
  development: boolean;
  why: string;
  remediation: string;
  /** Null: the answer is not the thing. */
  read: (answer: ConfigAnswer) => Seen | null;
}

const header = (answer: ConfigAnswer, name: string): string => {
  const value = answer.headers[name];
  return Array.isArray(value) ? value.join(", ") : (value ?? "");
};
const ok = (answer: ConfigAnswer) => !answer.blocked && answer.status >= 200 && answer.status < 300;
const isHtml = (answer: ConfigAnswer) => /html/i.test(header(answer, "content-type")) || /^\s*<(?:!doctype|html)\b/i.test(answer.body);
const count = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** `{"can_execute_commands":true}`: what Ignition answers at its health check, and it answers only in debug mode. */
export function ignitionHealth(body: string): boolean | null {
  const found = /^\s*\{\s*"can_execute_commands"\s*:\s*(true|false)\s*\}\s*$/.exec(body);
  return found ? found[1] === "true" : null;
}

/** The page of a Laravel dashboard: its own element, and its own scripts or settings. */
export function looksLikeDashboard(body: string, name: "telescope" | "horizon"): boolean {
  const title = name === "telescope" ? "Telescope" : "Horizon";
  return new RegExp(`id=["']${name}["']`).test(body) && new RegExp(`/vendor/${name}/|window\\.${title}\\s*=|${title}\\.(?:basePath|path)`).test(body);
}

/** Lines as Laravel writes them into its log: `[2026-01-02 03:04:05] production.ERROR: ...`. How many, or 0. */
export function laravelLogLines(body: string): number {
  if (/^\s*</.test(body)) return 0;
  return (body.match(/^\[\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d[^\]]{0,12}\] [\w.-]{1,40}\.(?:DEBUG|INFO|NOTICE|WARNING|ERROR|CRITICAL|ALERT|EMERGENCY): /gm) ?? []).length;
}

/** How many packages Composer's own list of what is installed names, or 0 when the text is not that list. */
export function composerInstalled(body: string): number {
  if (!/^\s*[{[]/.test(body) || !/"packages"\s*:|"version_normalized"\s*:/.test(body)) return 0;
  return (body.match(/"name"\s*:\s*"[\w.-]+\/[\w.-]+"/g) ?? []).length;
}

/** The list of pages that a Next.js development server writes, and a built application does not have at this address. */
export function looksLikeDevManifest(body: string): boolean {
  return !/^\s*</.test(body) && /self\.__BUILD_MANIFEST\s*=/.test(body);
}

export const FRAMEWORK_CHECKS: readonly Check[] = [
  {
    pack: "laravel",
    rule: "laravel-debug",
    path: "_ignition/health-check",
    title: "Laravel runs in debug mode",
    category: "config",
    cwe: "CWE-489",
    severity: "high",
    confidence: "high",
    development: true,
    why: "In debug mode an error page of Laravel shows the code around the fault, the settings of the application and its database queries to whoever caused the error.",
    remediation: "Set APP_DEBUG to false where others can reach the application, and clear the cached configuration. Install the error page of development (Ignition) only as a development package.",
    read: (answer) => {
      const runs = ok(answer) ? ignitionHealth(answer.body) : null;
      return runs === null ? null : { shows: `The answer is the health check of Ignition, the error page of Laravel, which answers only in debug mode. It says can_execute_commands: ${runs}.` };
    },
  },
  {
    pack: "laravel",
    rule: "laravel-telescope",
    path: "telescope",
    title: "Laravel Telescope is open to visitors",
    category: "info_leak",
    cwe: "CWE-200",
    severity: "high",
    confidence: "high",
    development: true,
    why: "Telescope records every request of the application with its headers and its body, every database query, every mail and every job. Whoever can open it reads what the users of the application sent, their session cookies among it.",
    remediation: "Do not install Telescope where others can reach the application, or allow only named people in the gate of its service provider. Remove what it has recorded.",
    read: (answer) => (ok(answer) && isHtml(answer) && looksLikeDashboard(answer.body, "telescope") ? { shows: "The answer is the page of Telescope: its own element and its own scripts are in it." } : null),
  },
  {
    pack: "laravel",
    rule: "laravel-horizon",
    path: "horizon",
    title: "Laravel Horizon is open to visitors",
    category: "info_leak",
    cwe: "CWE-200",
    severity: "medium",
    confidence: "high",
    development: true,
    why: "Horizon shows the jobs of the application's queues with what each was given to work on, and lets a visitor run a failed job again.",
    remediation: "Allow only named people in the gate of Horizon's service provider. Outside a local environment Horizon refuses everybody that the gate does not name.",
    read: (answer) => (ok(answer) && isHtml(answer) && looksLikeDashboard(answer.body, "horizon") ? { shows: "The answer is the page of Horizon: its own element and its own scripts are in it." } : null),
  },
  {
    pack: "laravel",
    rule: "laravel-log",
    path: "storage/logs/laravel.log",
    title: "The log of the application can be downloaded",
    category: "info_leak",
    cwe: "CWE-532",
    severity: "high",
    confidence: "high",
    development: false,
    why: "The log of a Laravel application holds its errors with their stack traces, and often the values that were in play: queries, addresses of users, tokens. It also says that the server hands out the folder of the project and not only its public folder.",
    remediation: "Point the web server at the folder public of the project, so that nothing above it has an address. Then look through the log for what it gave away, and replace every secret in it.",
    read: (answer) => {
      const lines = ok(answer) ? laravelLogLines(answer.body) : 0;
      return lines === 0 ? null : { shows: `The answer has ${count(lines, "line")} of the form that Laravel writes into its log${answer.truncated ? ", in the part of it that was read" : ""}. The text was not kept.` };
    },
  },
  {
    pack: "laravel",
    rule: "laravel-vendor",
    path: "vendor/composer/installed.json",
    title: "The folder of installed packages is served",
    category: "config",
    cwe: "CWE-552",
    severity: "medium",
    confidence: "high",
    development: false,
    why: "The folder vendor has an address, so the server hands out the folder of the project and not only its public folder. The list tells a visitor the exact version of every package, and scripts of packages that were never meant to be called can be called.",
    remediation: "Point the web server at the folder public of the project, so that vendor, storage and the file of settings have no address.",
    read: (answer) => {
      const packages = ok(answer) ? composerInstalled(answer.body) : 0;
      return packages === 0 ? null : { shows: `The answer is Composer's list of what is installed. It names ${count(packages, "package")}${answer.truncated ? " in the part of it that was read" : ""}. The list was not kept.` };
    },
  },
  {
    pack: "nextjs",
    rule: "next-dev-server",
    path: "_next/static/development/_buildManifest.js",
    title: "The target is a Next.js development server",
    category: "config",
    cwe: "CWE-489",
    severity: "medium",
    confidence: "high",
    development: true,
    why: "A development server of Next.js hands out the source of the application as it was written, shows its errors with the code around them, and is not built to be reached by others.",
    remediation: "Build the application (next build) and run the build (next start) where others can reach it. Run next dev only on a developer's own computer.",
    read: (answer) => (ok(answer) && looksLikeDevManifest(answer.body) ? { shows: "The answer is the list of pages that a development server of Next.js writes. A built application has none at this address." } : null),
  },
];

const LOCAL = "Lowered to Info: the target is on a local address, where a development copy shows this on purpose. On an address that others can reach it would not be Info.";

export async function checkFramework(input: FrameworkInput): Promise<FrameworkResult> {
  const base = new URL(input.baseUrl);
  // The folder the target lives in, and the root of the site where that is another one.
  const roots = [...new Set([new URL("./", base).toString(), `${base.origin}/`])];
  const drafts: ObservationDraft[] = [];
  const ran: FrameworkResult["ran"] = {};
  let requests = 0;
  for (const check of FRAMEWORK_CHECKS) {
    if (!input.packs.includes(check.pack)) continue;
    const count = (ran[check.pack] ??= { checks: 0, found: 0 });
    count.checks++;
    for (const root of roots) {
      const url = `${root}${check.path}`;
      requests++;
      const answer = await input.ask(url);
      const seen = answer.blocked ? null : check.read(answer);
      if (!seen) continue;
      const lowered = input.local && check.development;
      const ruleId = `${TOOL}:${check.rule}`;
      count.found++;
      drafts.push({
        tool: TOOL,
        ruleId,
        toolSeverity: null,
        fingerprint: fingerprint({ kind: "url", category: check.category, ruleFamily: ruleId, url, method: "GET" }),
        title: check.title,
        category: check.category,
        cwe: check.cwe,
        severity: lowered ? "info" : check.severity,
        severityReasons: [check.why, ...(lowered ? [LOCAL] : [])],
        confidence: check.confidence,
        location: { kind: "url", value: url, method: "GET" },
        description: `${url} answered ${answer.status}. ${seen.shows}`,
        remediation: check.remediation,
        references: [`https://cwe.mitre.org/data/definitions/${check.cwe.slice(4)}.html`],
        evidence: { kind: "text", text: [`GET ${url}`, `Status: ${answer.status}`, seen.shows].join("\n") },
      });
      break;
    }
  }
  return { drafts, requests, ran };
}

import { routeTemplate } from "./fingerprint";
import type { FindingLocation } from "./types";

/**
 * When two findings are one weakness that two tools each reported in their own words.
 *
 * Findings with one fingerprint are one finding already. This is for the rest: ZAP names a cookie,
 * nuclei says "a cookie" at the front page, testssl speaks of the host and ZAP of an address. No
 * fingerprint can be the same for those, so the list showed the weakness two or three times.
 *
 * Nothing here is worked out from titles or from words that look alike. A pair is the same only when
 * both rules stand in one line of the table below, which a person wrote and can read. A rule that is
 * not in the table is never joined to anything.
 *
 * The finding that is kept in front is the "leader". The others are still stored, with their evidence
 * and their own severity, and are shown under the leader. Nothing is deleted and no severity changes.
 */

/** How well a tool says it. A lower number leads. */
const RANK: Record<string, number> = {
  // Our own checks say what they asked and what came back, and why the severity is what it is.
  headers: 0,
  session: 0,
  config: 0,
  // It knows that the page is a payment page, and names every such script of it.
  "payment-pages": 0,
  // ZAP names the address and the parameter.
  zap: 1,
  httpx: 2,
  testssl: 2,
  // nuclei's templates for these say that something is so, at the first address they tried.
  nuclei: 3,
  // For the lines about a file of the source. The check that knows the routes and the middleware says more than a rule over one file.
  routes: 0,
  opengrep: 1,
};

interface Line {
  /** A short name, for the tests and for the page. */
  weakness: string;
  /** What the weakness is, in words a person reads under "the same weakness". */
  label: string;
  /** The rules that report it. A ZAP rule also stands for its numbered forms (`zap:10054-1`). */
  rules: string[];
  /**
   * What must also be equal, besides the weakness and the server:
   *   site    nothing, there is one for the whole site
   *   name    the parameter, which is the name of the cookie. A finding that names none is covered by any that does.
   *   party   the parameter, which is the party that serves a script. A finding that names none stands behind every one that
   *           names one, and never behind another that names none: two of those are two pages, and nothing says they are one.
   *   route   the route of the address
   *   folder  the folder that holds `.git`. An address outside a `.git` folder is not compared at all.
   *   file    the file of the source. Such a line is about findings in the source, and about no server.
   */
  same: "site" | "name" | "party" | "route" | "folder" | "file";
}

export const LINES: readonly Line[] = [
  { weakness: "cookie-httponly", label: "a cookie that scripts can read", same: "name", rules: ["headers:cookie-httponly", "session:cookie-httponly", "zap:10010", "nuclei:cookies-without-httponly"] },
  { weakness: "cookie-secure", label: "a cookie that is also sent without encryption", same: "name", rules: ["headers:cookie-secure", "session:cookie-secure", "zap:10011", "nuclei:cookies-without-secure"] },
  { weakness: "cookie-samesite", label: "a cookie that other sites can send along", same: "name", rules: ["headers:cookie-samesite", "session:cookie-samesite", "zap:10054", "nuclei:missing-cookie-samesite-strict"] },
  { weakness: "hsts", label: "no Strict-Transport-Security header", same: "site", rules: ["headers:hsts", "zap:10035", "testssl:HSTS"] },
  { weakness: "server-version", label: "the Server header gives the exact version", same: "site", rules: ["zap:10036", "httpx:server-header"] },
  { weakness: "git-folder", label: "the .git folder can be downloaded", same: "folder", rules: ["config:git-folder", "zap:40035", "nuclei:git-config"] },
  { weakness: "env-file", label: "a file of settings can be downloaded", same: "route", rules: ["config:env-file", "zap:40034", "zap:40035"] },
  { weakness: "laravel-debug", label: "Laravel in debug mode", same: "site", rules: ["config:laravel-debug", "nuclei:laravel-debug-enabled"] },
  { weakness: "next-handler-open", label: "a route handler that changes something without a check of the caller", same: "file", rules: ["routes:next-middleware-gap", "opengrep:next-handler-without-check"] },
  { weakness: "script-not-pinned", label: "a script of another party that the page names no hash of", same: "route", rules: ["payment-pages:script-not-pinned", "zap:90003"] },
  // For the whole site and by the party that serves the script, which is the parameter of our finding. ZAP names the page and no party, so its finding of any page stands behind ours.
  { weakness: "script-not-pinned-elsewhere", label: "a script of another party that the page names no hash of", same: "party", rules: ["payment-pages:script-not-pinned-elsewhere", "zap:90003"] },
  { weakness: "directory-listing", label: "a folder lists its files", same: "route", rules: ["config:directory-listing", "zap:10033", "zap:0"] },
];

/** What is needed of a finding. Nothing of what it says, only which rules reported it and where. */
export interface Reported {
  id: string;
  location: FindingLocation;
  /** Every rule that has reported it, as `tool:rule` is stored on its observations. */
  rules: { tool: string; ruleId: string }[];
  /** When it was first stored. Of two that say it equally well, the older leads. */
  createdAt: number;
  /** When the last scan that saw it was started. A finding never stands behind one that was seen less lately. */
  lastSeenAt: number;
}

export interface SameWeakness {
  /** The finding that goes behind. */
  findingId: string;
  /** The finding it stands behind. */
  leaderId: string;
  weakness: string;
  label: string;
}

function ruleIs(ruleId: string, rule: string): boolean {
  if (ruleId === rule) return true;
  return rule.startsWith("zap:") && ruleId.startsWith(`${rule}-`) && /^\d+$/.test(ruleId.slice(rule.length + 1));
}

const DEFAULT_PORT: Record<string, string> = { "http:": "80", "https:": "443" };

/** The server a finding is about, as `host:port`. Null for a file or a package, which no line is about. */
export function serverOf(location: FindingLocation): string | null {
  if (location.kind === "host") return `${location.value.toLowerCase()}:${location.port ?? ""}`;
  if (location.kind !== "url") return null;
  try {
    const url = new URL(location.value);
    return `${url.hostname}:${url.port || DEFAULT_PORT[url.protocol] || ""}`;
  } catch {
    return null;
  }
}

function pathOf(location: FindingLocation): string | null {
  if (location.kind !== "url") return null;
  try {
    return new URL(location.value).pathname;
  } catch {
    return null;
  }
}

/** The part that must be equal for this line. Null: the finding cannot be compared on it. */
function partOf(line: Line, location: FindingLocation): string | null {
  // A file is compared only on a line about files, and an address never on one.
  if (line.same === "file" || location.kind === "file") return line.same === "file" && location.kind === "file" ? location.value.replace(/\\/g, "/").replace(/^\.?\/+/, "") : null;
  if (line.same === "site" || line.same === "name" || line.same === "party") return "";
  const path = pathOf(location);
  if (path === null) return null;
  if (line.same === "route") return routeTemplate(path);
  // `/.gitignore` is not in a `.git` folder. An address that gets to one through a fault of the
  // server's paths (`//static../.git/config`) has another folder than `/.git`, so it is not joined.
  const at = /\/\.git(?:\/|$)/.exec(path);
  return at ? path.slice(0, at.index) : null;
}

interface Placed extends Reported {
  rank: number;
  name: string;
}

/**
 * Which findings stand behind which. One that stands behind others is never itself a leader, so
 * there are no chains.
 */
export function sameWeakness(findings: readonly Reported[]): SameWeakness[] {
  const groups = new Map<string, { line: Line; members: Placed[] }>();
  for (const finding of findings) {
    // A finding in a file of the source is about no server: all of them stand in one place, the source.
    const server = finding.location.kind === "file" ? "the source" : serverOf(finding.location);
    if (server === null) continue;
    for (const line of LINES) {
      // A tool this file does not rank is joined to nothing, also under a rule name that is in the table.
      const ranks = finding.rules.filter((one) => line.rules.some((rule) => ruleIs(one.ruleId, rule))).flatMap((one) => RANK[one.tool] ?? []);
      if (ranks.length === 0) continue;
      const part = partOf(line, finding.location);
      if (part === null) continue;
      const key = `${line.weakness}\n${server}\n${part}`;
      const group = groups.get(key) ?? { line, members: [] };
      group.members.push({ ...finding, rank: Math.min(...ranks), name: finding.location.kind === "url" ? (finding.location.param ?? "") : "" });
      groups.set(key, group);
    }
  }

  const out: SameWeakness[] = [];
  for (const { line, members } of groups.values()) {
    members.sort((a, b) => a.rank - b.rank || a.createdAt - b.createdAt || a.id.localeCompare(b.id));
    const leaders: Placed[] = [];
    for (const one of members) {
      const before = leaders.filter((leader) => {
        if (leader.lastSeenAt < one.lastSeenAt) return false;
        if (line.same === "party") return leader.name !== "" && (one.name === "" || leader.name === one.name);
        if (line.same !== "name") return true;
        // A finding that names no cookie is covered by any that names one. Two names are two cookies.
        return one.name === "" ? true : leader.name === one.name;
      });
      if (before.length === 0) leaders.push(one);
      for (const leader of before) out.push({ findingId: one.id, leaderId: leader.id, weakness: line.weakness, label: line.label });
    }
  }
  return out.sort((a, b) => a.findingId.localeCompare(b.findingId) || a.leaderId.localeCompare(b.leaderId));
}

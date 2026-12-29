import { type Category, type Evidence, type FindingLocation, type LinkState, type RestsOn, type Verification } from "./types";

/**
 * Impact on the finding page (ROADMAP.md, Phase 5). Pure: no database and no network.
 *
 * Two things. A person labels what matters on a target by route: payments, personal data, admin.
 * Here it is traced which findings reach such a route: a finding that is at one, and a finding that
 * leads to one through attack paths (`paths.ts`). Nothing else is a reach. Qaphela never guesses
 * what a route is for, and no label moves a severity.
 *
 * And the words of the page that no tool supplies: how the finding was found, how a weakness of its
 * kind can be abused in general, how to see it again without changing anything, and how to check a
 * fix. Each comes from a table that a person wrote, or from the evidence as it was stored.
 */

export const LABEL_KINDS = ["payments", "personal_data", "admin"] as const;
export type LabelKind = (typeof LABEL_KINDS)[number];

export const LABEL_WORD: Record<LabelKind, string> = { payments: "Payments", personal_data: "Personal data", admin: "Admin" };

/** What a person said matters: everything at this route and under it. */
export interface RouteLabel {
  id: string;
  kind: LabelKind;
  /** A path: `/checkout`, `/orders/{id}/pay`. A part in braces, or `*`, stands for any one part. */
  route: string;
  note: string | null;
}

export const NOTE_MAX = 300;

/** Why this is no route to label, or null. */
export function labelRouteProblem(route: string): string | null {
  if (!route.startsWith("/")) return "Enter a path that starts with /, such as /checkout.";
  if (route.length > 200) return "Keep the path under 200 characters.";
  if (/[?#\s]/.test(route)) return "Leave out the query string, the fragment and spaces.";
  if (route.split("/").includes("..")) return "A path with .. in it names no route.";
  const odd = route.split("/").find((part) => /[{}*]/.test(part) && !/^(\*|\{[\w-]{1,40}\})$/.test(part));
  if (odd !== undefined) return `"${odd.slice(0, 40)}" is not a part of a path. A part that stands for any value is * or a name in braces, such as {id}.`;
  return null;
}

/** `/checkout/` and `/checkout` are one route. */
export const tidyRoute = (route: string): string => (route.length > 1 ? route.trim().replace(/\/+$/, "") || "/" : route.trim());

const partsOf = (path: string) => path.split("/").filter((part) => part !== "");
const anyPart = (part: string) => part === "*" || /^\{[\w-]+\}$/.test(part);

/** Is the path at the route or under it? Whole parts only: `/admin` holds `/admin/users` and not `/administrator`. */
export function onRoute(route: string, path: string): boolean {
  const [want, have] = [partsOf(route), partsOf(path.split(/[?#]/)[0] ?? "")];
  if (want.length > have.length) return false;
  return want.every((part, index) => anyPart(part) || part === have[index]);
}

/** The path of a finding that is at an address. Null: it is about a file, a package or a host. */
export function pathOfLocation(location: FindingLocation): string | null {
  if (location.kind !== "url") return null;
  try {
    return new URL(location.value).pathname;
  } catch {
    return location.value.startsWith("/") ? (location.value.split(/[?#]/)[0] ?? null) : null;
  }
}

/** The labels of the routes a finding is at. */
export const labelsAt = (location: FindingLocation, labels: readonly RouteLabel[]): RouteLabel[] => {
  const path = pathOfLocation(location);
  return path === null ? [] : labels.filter((label) => onRoute(label.route, path));
};

export interface Placed {
  id: string;
  title: string;
  location: FindingLocation;
}

/** A link of an attack path, as much of it as a trace needs. */
export interface Step {
  fromId: string;
  toId: string;
  state: LinkState;
}

export interface Reach {
  label: RouteLabel;
  /** "at": the finding itself is at the route. "leads": a path of links ends at a finding that is. */
  how: "at" | "leads";
  /** For "leads": the finding at the route. */
  to?: Placed;
  /** For "leads": how many links the path has, and its weakest one. */
  steps?: number;
  state?: LinkState;
}

const RANK: Record<LinkState, number> = { proven: 0, supported: 1, unproven: 2 };
const WEAKER = (a: LinkState, b: LinkState): LinkState => (RANK[a] >= RANK[b] ? a : b);
export const MOST_LINKS = 6;

/**
 * Which labelled routes a finding reaches. Forward only: what this finding gives, and what that gives in turn,
 * no further than `MOST_LINKS` links. Of several paths to one finding the surest counts, and of those the shortest.
 * A path is as sure as its weakest link.
 */
export function reachOf(finding: Placed, labels: readonly RouteLabel[], others: readonly Placed[], links: readonly Step[]): Reach[] {
  if (labels.length === 0) return [];
  const out: Reach[] = labelsAt(finding.location, labels).map((label) => ({ label, how: "at" }));
  const best = new Map<string, { state: LinkState; steps: number }>();
  let edge = new Map<string, { state: LinkState; steps: number }>([[finding.id, { state: "proven", steps: 0 }]]);
  for (let depth = 0; depth < MOST_LINKS && edge.size > 0; depth++) {
    const next = new Map<string, { state: LinkState; steps: number }>();
    for (const [id, so] of edge) {
      for (const link of links) {
        if (link.fromId !== id || link.toId === finding.id) continue;
        const now = { state: WEAKER(so.state, link.state), steps: so.steps + 1 };
        const had = best.get(link.toId);
        // Surer, or as sure and shorter. Anything else was walked already.
        if (had && (RANK[had.state] < RANK[now.state] || (RANK[had.state] === RANK[now.state] && had.steps <= now.steps))) continue;
        best.set(link.toId, now);
        next.set(link.toId, now);
      }
    }
    edge = next;
  }
  const byId = new Map(others.map((one) => [one.id, one]));
  const led = [...best]
    .flatMap(([id, so]) => {
      const to = byId.get(id);
      return to ? labelsAt(to.location, labels).map((label): Reach => ({ label, how: "leads", to, steps: so.steps, state: so.state })) : [];
    })
    .sort((a, b) => RANK[a.state ?? "unproven"] - RANK[b.state ?? "unproven"] || (a.steps ?? 0) - (b.steps ?? 0) || (a.to?.id ?? "").localeCompare(b.to?.id ?? "") || a.label.route.localeCompare(b.label.route));
  return [...out, ...led];
}

/** What a list shows of one finding and one kind of label: that it is at such a route, or leads to one. */
export interface ReachMark {
  kind: LabelKind;
  how: "at" | "leads";
  /** For "leads": how sure the surest path is. */
  state?: LinkState;
}

/**
 * The reach of a finding as a list shows it: one mark for each kind of label. Being at a route says
 * more than leading to one, and of several paths the surest counts. In the order of `LABEL_KINDS`.
 */
export function marksOf(reach: readonly Reach[]): ReachMark[] {
  return LABEL_KINDS.flatMap((kind): ReachMark[] => {
    const own = reach.filter((one) => one.label.kind === kind);
    if (own.some((one) => one.how === "at")) return [{ kind, how: "at" }];
    const surest = own.map((one) => one.state ?? "unproven").sort((a, b) => RANK[a] - RANK[b])[0];
    return surest ? [{ kind, how: "leads", state: surest }] : [];
  });
}

/** A mark in a word or three, and in a sentence for whoever asks what it means. */
export function markWords(mark: ReachMark): { short: string; long: string } {
  const word = LABEL_WORD[mark.kind];
  if (mark.how === "at") return { short: word, long: `It is at a route that a person labelled ${word}.` };
  if (mark.state === "proven") return { short: `Leads to ${word}`, long: `An attack path leads from it to a finding at a route that a person labelled ${word}. Every step of that path is proven.` };
  return { short: `May lead to ${word}`, long: `An attack path leads from it to a finding at a route that a person labelled ${word}. A step of that path is not proven.` };
}

/** True when a finding with these marks is what the filter of a list asks for: a kind of label, or "any". */
export function marksMatch(marks: readonly ReachMark[], wanted: string): boolean {
  return wanted === "any" ? marks.length > 0 : marks.some((mark) => mark.kind === wanted);
}

const PATH_WORD: Record<LinkState, string> = {
  proven: "Every step of that path is proven.",
  supported: "A step of that path is supported and not proven: the two findings were verified, but the one was not seen being used for the other.",
  unproven: "A step of that path is not proven, so this is a possibility and no more.",
};

/** One reach in a sentence. The title of the other finding is left to the page, which links it. */
export function sayReach(reach: Reach): string {
  const labelled = `${reach.label.route}, which a person labelled ${LABEL_WORD[reach.label.kind]}`;
  if (reach.how === "at") return `This finding is at ${labelled}.`;
  const links = reach.steps === 1 ? "one step" : `${reach.steps} steps`;
  return `In ${links} it leads to a finding at ${labelled}. ${PATH_WORD[reach.state ?? "unproven"]}`;
}

/** What the page says when nothing is reached, by why. */
export function sayNoReach(location: FindingLocation, labels: readonly RouteLabel[]): string {
  if (labels.length === 0) return "Nobody has said yet what matters on this target. Label its routes for payments, personal data and admin on the page of the target, and each finding says here whether it reaches one.";
  if (pathOfLocation(location) === null) return "This finding is about a file, a package or a host and not about an address, and no path of findings leads from it to a labelled route. A label of a route says nothing about it.";
  return "This finding is at no labelled route, and no path of findings leads from it to one. That says where it is. It does not say that it is harmless.";
}

/* How it was found. */

const OWN = "Qaphela's own";
const NOTHING_SENT = "Nothing was sent to the target for it.";

/** How each tool comes to a finding. A tool that is not here is named and nothing more is said of it. */
const HOW: Record<string, (rule: string) => string> = {
  httpx: () => "httpx asked for the address once and read the answer: its status, its headers and its title.",
  zap: (rule) => `OWASP ZAP reported it by its rule ${rule}. On the Standard profile ZAP only reads the answers that the crawl got. On Deep its active rules also send crafted requests.`,
  nuclei: (rule) => `nuclei reported it by its template ${rule}: it asked for what the template names and compared the answer with what the template expects.`,
  headers: () => `${OWN} header check read the headers of the answers. For a request header that a server may believe too much, it asked twice, once with the header and once without, and compared the two answers.`,
  config: (rule) =>
    /^(next|laravel)-/.test(rule)
      ? `${OWN} check asked for one address that only ${rule.startsWith("next-") ? "Next.js" : "Laravel"} has, because the scan saw that the target is built on it, and judged the answer by its form and not by its status.`
      : `${OWN} check asked for files and folders that a server should not hand out, for an error page and for source maps, and judged each answer by its form and not by its status alone.`,
  exposure: () => `${OWN} check read what the crawl was handed as a visitor and counted the kinds of sensitive values in it. No value was kept. ${NOTHING_SENT}`,
  "route-visitor": () => `${OWN} check asked once, as a visitor who is not signed in, for a route that a rule of the source had reported as unchecked, and then for two controls: an address beside it that does not exist, and a page that a check does stand before. Only reads were sent, and only for a route that the source says only reads.`,
  access: (rule) =>
    rule === "access:sensitive-route-held"
      ? `${OWN} egress proxy held back a request that a scanner had made from a form or a call of the target that the crawl saw, because its address says that it moves money, reaches a person or changes another system. The request was not sent.`
      : `${OWN} access check asked for the same address as each identity and as a visitor, and compared who was answered with what.`,
  session: () => `${OWN} session check signed in as the identity and tested the rules of its session: what ends it, what renews it and what it accepts.`,
  recovery: () => `${OWN} check of the password recovery used the throwaway account of the target and its mailbox, and no other account.`,
  writes: () => `${OWN} write tests made a record of their own as one identity and tried to read, change or delete it as another. The record was removed afterwards.`,
  verifier: () => "The verification stage tested what a scanner had reported again, by a second method of its own.",
  trivy: () => `Trivy read the packages and the configuration files of the project's source and compared them with a database of known vulnerabilities. ${NOTHING_SENT}`,
  "trivy-image": () => `Trivy read the packages of a container image of the project, saved from Docker on this computer, and compared them with a database of known vulnerabilities. ${NOTHING_SENT}`,
  "osv-scanner": () => `OSV-Scanner read the packages of the project's source and compared them with the OSV database. ${NOTHING_SENT}`,
  gitleaks: () => "gitleaks read text for the forms of known secrets: the project's source and its history, or the scripts that the target sends to a browser.",
  "payment-callbacks": () => `${OWN} payment checks made a test order, sent the target a message that a payment provider would send, forged, and read the order and the balance back. The provider was Qaphela's stand-in, and no real money moved.`,
  "payment-amount": () => `${OWN} payment checks made a test order with an amount or a currency in the request, and compared what the stand-in provider was then asked to charge with the real price. No card was paid for it.`,
  "payment-return": () => `${OWN} payment checks made a test order, opened the page that the provider sends a payer back to, without paying, and read the order back.`,
  "payment-race": () => `${OWN} payment checks sent the same request four times at once and compared the balance before and after. Never more than a handful.`,
  "payment-whose": () => `${OWN} payment checks asked for an order of the buyer as a second identity, and judged by what the buyer then read back of that order.`,
  "payment-pages": (rule) =>
    rule.includes("script-not-pinned-elsewhere")
      ? `${OWN} check read the HTML of pages that the crawl reached, once each, and listed the scripts of other parties that a page names no hash of. The pages were not run, the scripts were not asked for, and only reads were sent.`
      : `${OWN} check read the HTML of the payment pages that the crawl reached, twice, and the scripts that the target serves for them. The pages were not run, and only reads were sent.`,
  routes: () => `${OWN} check compared the routes of the project's source with the middleware that runs before them, or with the filters of a Yii application, and read the code of the routes as text. ${NOTHING_SENT}`,
  opengrep: (rule) =>
    /^(next|laravel)-/.test(rule)
      ? `Opengrep read the project's source as text with Qaphela's own rule ${rule}. It is one of the rules for ${rule.startsWith("next-") ? "Next.js" : "Laravel"}, which ran because the scan saw that the project is built on it. Such a rule reads one file. ${NOTHING_SENT}`
      : `Opengrep read the project's source as text with Qaphela's own rule ${rule}, which follows a value from a request inside one file. ${NOTHING_SENT}`,
  schemathesis: () => "Schemathesis sent read-only requests made from the OpenAPI specification of the target and compared each answer with what the specification promises.",
  testssl: () => "testssl.sh opened TLS connections to the port and read what the server offers: protocols, ciphers and its certificate.",
  network: (rule) =>
    `${OWN} proxy opened one TCP connection to the port, on the host of the target, and read what the service said by itself.${rule.includes("no-password") ? " It then asked one question that only reads, and the service answered it without asking for a password." : rule.includes("mail-without-tls") ? " It then asked the mail server what it offers." : ""} No password was sent or guessed, and nothing was changed.`,
  traffic: () => `${OWN} capture read what the container of the target sent while the scan ran, from inside its own network, with TShark. It only listened. Passwords and contents were taken out before anything left the container that read them, and no packet was kept.`,
  oob: () => "The out-of-band probe gave the target the address of a listener of Qaphela's own, inside the scan, and the listener was called.",
};

const ruleOf = (tool: string, ruleId: string) => (ruleId.startsWith(`${tool}:`) ? ruleId.slice(tool.length + 1) : ruleId);

const VERIFIED: Record<Verification, string> = {
  verified: "A second method found it again, so it is verified.",
  refuted: "A second method looked and did not find it again. What the first tool said is kept, and a person can still confirm it.",
  unverified: "No second method has tested it. What the tool reported is all there is.",
};

export interface Sighting {
  tool: string;
  ruleId: string;
  /** Who was signed in. Null: nobody. */
  identity: string | null;
}

/** Whether somebody asked the target when this was seen. The second look goes by what the first said, and what the target sends by itself nobody asked for. */
const asks = (one: Sighting) => one.tool !== "verifier" && one.tool !== "traffic";

/** How the finding was found, a sentence for each tool that reported it, then who was asking and whether it was tested again. */
export function foundLines(sightings: readonly Sighting[], finding: { verification: Verification; restsOn?: RestsOn | null }): string[] {
  const lines: string[] = [];
  for (const tool of [...new Set(sightings.map((one) => one.tool))].sort((a, b) => Number(a === "verifier") - Number(b === "verifier") || a.localeCompare(b))) {
    const rules = [...new Set(sightings.filter((one) => one.tool === tool).map((one) => ruleOf(tool, one.ruleId)))].sort();
    lines.push(HOW[tool]?.(rules.join(", ")) ?? `The tool ${tool} reported it by its rule ${rules.join(", ")}.`);
  }
  const who = [...new Set(sightings.filter(asks).map((one) => one.identity))];
  const names = who.filter((one): one is string => one !== null).sort();
  if (who.includes(null) && names.length === 0) lines.push("It was seen as a visitor: nobody was signed in.");
  else if (who.includes(null)) lines.push(`It was seen as a visitor, and also signed in as ${names.join(", ")}.`);
  else if (names.length > 0) lines.push(`It was seen signed in as ${names.join(", ")}, and not as a visitor.`);
  if (finding.restsOn === "version") lines.push("Nothing showed the flaw itself. The finding rests on a version number that the target named.");
  lines.push(VERIFIED[finding.verification]);
  return lines;
}

/* How it could be abused. */

/**
 * What a weakness of each kind lets an attacker do in general. Written by a person, about the kind and
 * never about this target: what it is worth here depends on what the route does, and that is not guessed.
 */
export const ABUSE: Record<Category, string> = {
  injection: "Text that an attacker sends reaches an interpreter, such as a database, a shell or a template, as part of a command. In general that lets them read or change whatever that interpreter can reach, past what the application meant to allow.",
  xss: "A script of the attacker's choosing runs in the page of another person, who opened a prepared link or a record that holds it. The script acts as that person in this application: it reads what they can read and does what they can do.",
  access_control: "Somebody reaches what belongs to another account, or what only a higher role should reach. In general an attacker only has to ask for it: no flaw of another kind is needed.",
  auth: "Signing in, the session or the recovery of an account is weaker than it should be. In general that helps an attacker to act as another person, or to stay signed in as one.",
  ssrf: "The server fetches an address that an attacker names. In general that lets them reach systems that only the server can reach, and read what those answer.",
  config: "The server hands out, or does, something that it was not set up to. What an attacker gains is what was handed out: the evidence shows it.",
  headers: "A header that tells a browser to be careful is missing or weak. Alone it gives an attacker nothing. It takes away a second line of defence that would blunt another flaw, such as a script in a page or a page shown inside a frame.",
  tls: "The encrypted connection is set up more weakly than it could be. In general an attacker who can read or change the traffic between a visitor and the server has an easier task. Somebody who cannot, gains nothing.",
  deps: "A package that the project uses has a known flaw. Whether it can be used here depends on whether the application calls the part that is flawed, and nothing here shows that it does.",
  secrets: "A secret is where others can read it. Whoever reads it can use it as its owner would, until it is changed.",
  info_leak: "The target tells more than it has to. In general that helps an attacker to choose or prepare another attack. Where what is told is itself personal or confidential, the telling is the harm.",
  network: "A service is reachable that may not be meant to be. What an attacker gains is whatever that service offers to someone who can connect to it.",
  other: "No general statement is made for a finding of this kind. The description above and the evidence say what was seen.",
};

/** How it could be abused: the kind in general, then what is known of who can reach it, and that the worth of it here is not guessed. */
export function abuseLines(finding: { category: Category }, sightings: readonly Sighting[], reaches: number): string[] {
  const who = sightings.filter(asks).map((one) => one.identity);
  const names = [...new Set(who.filter((one): one is string => one !== null))].sort();
  const reachable = who.includes(null)
    ? "A visitor who is not signed in saw it, so whoever can reach the address can try the same."
    : names.length > 0
      ? `It was seen only signed in as ${names.join(", ")}. An attacker needs such an account first, or another way in.`
      : null;
  return [
    ABUSE[finding.category],
    ...(reachable ? [reachable] : []),
    reaches > 0
      ? "That is what a weakness of this kind allows in general. What it reaches on this target, by the labels a person gave its routes, is listed below."
      : "That is what a weakness of this kind allows in general. Qaphela does not guess what it is worth on this target.",
  ];
}

/* How to reproduce it safely. */

const READS = new Set(["GET", "HEAD", "OPTIONS"]);
/** Headers that any client sends by itself, or that must never be printed. */
const USUAL = /^(host|user-agent|accept(-.*)?|pragma|cache-control|connection|content-length|referer|origin|upgrade-insecure-requests|sec-.*|proxy-.*)$/i;
const SECRET = /^(cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;
const REDACTED = /\*{4}|\[redacted\]|REDACTED/;

export interface Reproduce {
  /** A command that only reads, or null when there is none that is safe to give. */
  command: string | null;
  lines: string[];
}

const quote = (text: string) => `'${text.replace(/'/g, `'\\''`)}'`;

/** The request of an evidence, as far as it can be read: its method, its address and the headers that are its own. */
export function readRequest(request: string, origin: string | null): { method: string; url: string | null; headers: [string, string][]; session: string | null; hasBody: boolean } | null {
  const [head = "", ...rest] = request.replace(/\r/g, "").split("\n");
  const first = /^([A-Z]{3,10}) (\S+)/.exec(head.trim());
  if (!first) return null;
  const [, method = "", target = ""] = first;
  let url: string | null = null;
  if (/^https?:\/\//i.test(target)) url = target;
  else if (target.startsWith("/") && origin) url = origin + target;
  const blank = rest.indexOf("");
  const lines = blank === -1 ? rest : rest.slice(0, blank);
  const session = lines.map((line) => /^\(the session of (.+)\)$/.exec(line.trim())?.[1]).find((name) => name !== undefined) ?? null;
  const headers = lines.flatMap((line): [string, string][] => {
    const at = line.indexOf(":");
    return at > 0 && !line.startsWith("(") ? [[line.slice(0, at).trim(), line.slice(at + 1).trim()]] : [];
  });
  return { method, url, headers, session, hasBody: blank !== -1 && rest.slice(blank + 1).join("").trim() !== "" };
}

/**
 * How to see the finding again without changing anything. A command is given only for a request that
 * reads, whose address and headers hold nothing that was redacted, and never with a credential in it.
 */
export function reproduce(finding: { location: FindingLocation }, evidence: readonly { evidence: Evidence; identity: string | null }[]): Reproduce {
  const origin = (() => {
    try {
      return finding.location.kind === "url" ? new URL(finding.location.value).origin : null;
    } catch {
      return null;
    }
  })();
  const pack = evidence.find((one) => one.evidence.kind === "package")?.evidence;
  if (pack?.kind === "package") {
    return { command: null, lines: [`Look for ${pack.name} at version ${pack.version} in the lockfile of the project's source. Nothing has to be sent to the target.`] };
  }
  const code = evidence.find((one) => one.evidence.kind === "code")?.evidence;
  if (code?.kind === "code") return { command: null, lines: [`Open ${code.path} at line ${code.flaggedLine ?? code.startLine} in the project's source. Nothing has to be sent to the target.`] };

  const requests = evidence.flatMap((one) => {
    if (one.evidence.kind !== "http") return [];
    const read = readRequest(one.evidence.request, origin);
    return read ? [{ ...read, identity: one.identity ?? read.session }] : [];
  });
  if (requests.length === 0) return { command: null, lines: ["The evidence above is what was seen. It holds no single request that could be sent again, so no command is given. The retest runs the check itself again."] };
  // A request of a visitor first: it needs no session.
  const reads = requests.filter((one) => READS.has(one.method) && !one.hasBody && one.url !== null).sort((a, b) => Number(a.identity !== null) - Number(b.identity !== null));
  const [pick] = reads;
  if (!pick || pick.url === null) {
    const methods = [...new Set(requests.map((one) => one.method))].sort().join(", ");
    return { command: null, lines: [`The request that showed it (${methods}) can change something on the target, or its address is not in the evidence. Qaphela gives no command for it. To see it again, run the retest, or a scan, against a target that may be changed.`] };
  }
  const own = pick.headers.filter(([name]) => !USUAL.test(name) && !SECRET.test(name));
  if (REDACTED.test(pick.url) || own.some(([, value]) => REDACTED.test(value))) {
    return { command: null, lines: ["The request that showed it held a secret, which was redacted before the evidence was stored. A command made from it would not be the same request, so none is given."] };
  }
  const flags = pick.method === "HEAD" ? "-I -s" : pick.method === "OPTIONS" ? "-i -s -X OPTIONS" : "-i -s";
  const command = ["curl", flags, ...own.map(([name, value]) => `-H ${quote(`${name}: ${value}`)}`), quote(pick.url)].join(" ");
  return {
    command,
    lines: [
      `This ${pick.method} request only reads. curl prints the answer and runs nothing that is in it. Compare the answer with the evidence above. In Windows PowerShell, type curl.exe.`,
      ...(pick.identity ? [`It was seen signed in as ${pick.identity}. The command holds no credential: add the session of that account yourself, from your own browser.`] : []),
      "Send it only to a target that you may test, and no more often than you need to.",
    ],
  };
}

/* How to check the fix. */

/** `retest`: the steps a retest would run, or why none can. Null: the finding has no target any more. */
export function checkFixLines(retest: { ok: true; steps: string[]; signIn?: string[]; crawl?: boolean } | { ok: false; why: string } | null, finding: { verification: Verification }): string[] {
  const after = "Qaphela changes no status by itself: when the check no longer sees the finding, mark it fixed here. If a later scan sees it again, it is opened again.";
  if (retest?.ok) {
    return [
      `After the fix, press "Test this finding again". It runs the ${retest.steps.length === 1 ? "step" : "steps"} ${retest.steps.join(", ")} that reported it, ${retest.crawl === false ? "on the source folder as it is then" : retest.signIn?.length ? `signed in as ${retest.signIn.join(", ")}` : "as a visitor"}, and says whether the finding was seen again.`,
      retest.crawl === false ? "It reads the folder, not what is deployed: a fix that is in the folder and not yet on the target is shown as fixed all the same." : "A retest that does not see it says so only for what it asked. If the address has moved, the fix is not shown by that.",
      after,
    ];
  }
  return [
    `A retest cannot run for this finding.${retest ? ` ${retest.why}` : ""}`,
    "After the fix, run a scan of the same profile and with the same identities, and open its comparison with the scan before. A finding is gone only where the scan looked and did not see it. Where the scan did not look, the comparison says so, and nothing is shown to be fixed.",
    ...(finding.verification === "verified" ? ["It was verified by a second method, and the same scan runs that method again."] : []),
    after,
  ];
}

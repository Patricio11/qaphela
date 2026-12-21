import { asksForPassword, similarity } from "./access-parts";
import { fingerprint, routeTemplate } from "./fingerprint";
import { redactHeaderValue } from "./redact";
import type { Category, Confidence, ObservationDraft, Severity } from "./types";

/**
 * Our own header checks (ROADMAP.md, Phase 3C): what the answers are missing, and which request
 * headers the server believes too much. A short list, and only reads.
 *
 * Every active test is compared with a control, which is the same request without the header, and has
 * to show the same thing twice. Every such request carries a cache key that the egress proxy adds, so
 * no cache can give its answer to a visitor. Where a cache turns out to ignore that key, the tests
 * that could leave a page behind are not run.
 *
 * No database and no network of its own: the caller passes `probe`.
 */

const TOOL = "headers";

export interface HeaderAnswer {
  status: number;
  headers: Record<string, string | string[]>;
  body: string;
  /** The cache key this was asked with. */
  key: string;
  /** Why nothing was sent, or why the answer is not the target's. */
  blocked?: string;
}

export interface HeaderInput {
  baseUrl: string;
  /** Pages and API addresses that answered a visitor, the front page first. */
  open: string[];
  /** Addresses that answered an identity. Asked as a visitor first: the ones that refuse are the ones worth protecting. */
  signedIn: { url: string; as: string; label: string; /** The session can be a cookie, which a browser sends by itself. */ cookie: boolean }[];
  probe: (as: string | null, url: string, headers?: Record<string, string>, key?: string) => Promise<HeaderAnswer>;
  /** A word that is on no page. Different every time. */
  random: () => string;
  /** False: look at the answers only, and send no header that a browser would not. */
  active: boolean;
  /** Addresses that sent the crawl on to another address, with who asked. Looked at on an https target only. */
  redirects?: { url: string; as: string | null; label: string | null }[];
}

export interface HeaderResult {
  findings: { draft: ObservationDraft; as: string | null }[];
  requests: number;
  notes: string[];
}

const OPEN_PAGES = 6;
const CORS_PAGES = 12;
const CLOSED_PAGES = 6;
const REDIRECTS = 8;
const TOKEN_PAGES = 4;

/** A header whose name says that it holds the name of a machine. */
const NAMES_A_SERVER = /^(?:x-)?(?:server-?hostname|server-?name|host-?name|backend(?:-(?:server|host|name))?|upstream(?:-(?:host|name))?|instance(?:-(?:id|name))?|node(?:-(?:id|name))?|pod(?:-name)?|machine(?:-name)?|real-server)$/i;
/** An address that only an inner network has, or a name that only one resolves. */
const INNER = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|internal|lan|corp|intranet)\b/i;
/** Headers that hold addresses for other reasons, or nothing of the server. */
const NOT_ABOUT_THE_SERVER = new Set(["set-cookie", "location", "content-location", "link", "date", "etag", "report-to", "nel", "content-security-policy", "content-security-policy-report-only", "access-control-allow-origin", "refresh"]);
const isInner = (host: string) => host === "localhost" || host.endsWith(".localhost") || /^(?:127\.|\[?::1\]?$)/.test(host) || INNER.test(host);

/**
 * Headers of an answer that name a machine behind the site: by the name of the header, or by an address of
 * an inner network in its value. `host`: the name the target is asked by, which is no secret.
 */
export function internalNames(headers: HeaderAnswer["headers"], host: string): { name: string; value: string; how: "name" | "address" }[] {
  const out: { name: string; value: string; how: "name" | "address" }[] = [];
  for (const [name, raw] of Object.entries(headers)) {
    const value = (Array.isArray(raw) ? raw.join(", ") : (raw ?? "")).trim();
    if (value === "" || NOT_ABOUT_THE_SERVER.has(name.toLowerCase())) continue;
    if (NAMES_A_SERVER.test(name) && /^[a-z0-9][a-z0-9._-]{2,100}$/i.test(value) && value.toLowerCase() !== host.toLowerCase()) out.push({ name: name.toLowerCase(), value, how: "name" });
    // A target that is itself on an inner network says such addresses everywhere, and gives nothing away with them.
    else if (!isInner(host) && INNER.test(value)) out.push({ name: name.toLowerCase(), value: value.slice(0, 120), how: "address" });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

/** A parameter that is a key to something, by its name and by the form of its value: long, and letters with digits. */
const TOKEN_NAME = /token|secret|api[_-]?key|access[_-]?key|^key$|^auth|sess(?:ion)?(?:[_-]?id)?$|^sid$|jwt|signature|^sig$|passw/i;
export function tokenParams(url: string): { name: string; value: string }[] {
  if (!URL.canParse(url)) return [];
  return [...new URL(url).searchParams].flatMap(([name, value]) => (TOKEN_NAME.test(name) && /^[\w.~+/=-]{16,}$/.test(value) && /[a-z]/i.test(value) && /\d/.test(value) ? [{ name, value }] : []));
}
/** The same length and the same kind of characters, and nothing the target ever gave out. */
function madeUp(value: string, random: () => string): string {
  const pool = (random() + random() + random() + random()).replace(/[^a-z0-9]/gi, "");
  return [...value].map((c, i) => (/[a-z0-9]/i.test(c) ? (pool[i % pool.length] ?? "x") : c)).join("");
}
const ok = (answer: HeaderAnswer) => !answer.blocked && answer.status >= 200 && answer.status < 300;
const header = (answer: HeaderAnswer, name: string): string => {
  const value = answer.headers[name];
  return Array.isArray(value) ? value.join(", ") : (value ?? "");
};
const isHtml = (answer: HeaderAnswer) => /html/i.test(header(answer, "content-type"));
const all = (value: string | string[] | undefined) => (value === undefined ? [] : Array.isArray(value) ? value : [value]);

/** A cookie that looks like a session, by its name. The session check tells for certain; this is for what a visitor is given. */
export const SESSION_NAME = /sess|^sid$|^sid[._-]|[._-]sid$|auth|token|jwt|identity|remember|login/i;

interface Draft {
  rule: string;
  family: string;
  title: string;
  category: Category;
  cwe: string;
  severity: Severity;
  reasons: string[];
  confidence: Confidence;
  verified?: boolean;
  url: string;
  /** The method the address was asked with. Absent: GET. */
  method?: "GET" | "POST";
  /** Absent: the finding is about the site, and the address is the example. */
  route?: string;
  param: string;
  description: string;
  remediation: string;
  reference: string;
  request: string;
  response: string;
  highlight?: string;
}

const SITE = { url: "/", method: "ANY" } as const;

export function toDraft(tool: string, d: Draft): ObservationDraft {
  return {
    tool,
    ruleId: d.rule,
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: d.category, ruleFamily: d.family, ...(d.route ? { url: d.route, method: "GET" } : SITE), param: d.param }),
    title: d.title,
    category: d.category,
    cwe: d.cwe,
    severity: d.severity,
    severityReasons: d.reasons,
    confidence: d.confidence,
    ...(d.verified ? { verification: "verified" as const } : {}),
    location: { kind: "url", value: d.url, method: d.method ?? "GET", ...(d.param ? { param: d.param } : {}) },
    description: d.description,
    remediation: d.remediation,
    references: [d.reference],
    evidence: { kind: "http", request: d.request, response: d.response, ...(d.highlight ? { highlight: d.highlight } : {}) },
  };
}

const MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers";
const CHEATS = "https://cheatsheetseries.owasp.org/cheatsheets";

function requestText(url: string, headers: Record<string, string>, as: string | null): string {
  const at = new URL(url);
  return [`GET ${at.pathname}${at.search} HTTP/1.1`, ...(headers.host ? [] : [`host: ${at.host}`]), ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`), as === null ? "(no session)" : `(the session of ${as})`].join("\n");
}

/** The status and the headers that matter here. The body is never kept: it can be anybody's page. */
function responseText(answer: HeaderAnswer, extra?: string): string {
  const shown = ["content-type", "location", "access-control-allow-origin", "access-control-allow-credentials", "vary", "cache-control", "age", "x-cache", "content-security-policy", "x-frame-options", "x-content-type-options", "strict-transport-security"];
  const lines = shown.filter((name) => header(answer, name) !== "").map((name) => `${name}: ${header(answer, name).slice(0, 300)}`);
  const cookies = all(answer.headers["set-cookie"]).map((line) => `set-cookie: ${redactHeaderValue("set-cookie", line)}`);
  return [`HTTP ${answer.status}`, ...lines, ...cookies, ...(extra ? ["", extra] : [])].join("\n");
}

/** True when the answer came out of a cache, as caches and CDNs say it. */
export function fromCache(answer: HeaderAnswer): boolean {
  if (Number(header(answer, "age")) > 0) return true;
  return Object.keys(answer.headers).some((name) => /cache/i.test(name) && name !== "cache-control" && /(^|[\s,;=:])(hit|stale|revalidated)\b/i.test(header(answer, name)));
}

export async function checkHeaders(input: HeaderInput): Promise<HeaderResult> {
  return new HeaderChecks(input).run();
}

class HeaderChecks {
  private readonly input: HeaderInput;
  private readonly findings: HeaderResult["findings"] = [];
  private readonly notes = new Set<string>();
  private requests = 0;
  /** One finding for the site per test, with the first address as the example. */
  private readonly told = new Set<string>();

  constructor(input: HeaderInput) {
    this.input = input;
  }

  private async get(url: string, headers: Record<string, string> = {}, as: string | null = null, key?: string): Promise<HeaderAnswer> {
    this.requests++;
    return this.input.probe(as, url, headers, key);
  }

  private add(d: Draft, as: string | null = null): void {
    const draft = toDraft(TOOL, d);
    if (this.told.has(draft.fingerprint)) return;
    this.told.add(draft.fingerprint);
    this.findings.push({ draft, as });
  }

  async run(): Promise<HeaderResult> {
    const pages: { url: string; answer: HeaderAnswer }[] = [];
    for (const url of this.input.open.slice(0, OPEN_PAGES)) {
      const answer = await this.get(url);
      if (!answer.blocked && answer.status < 500) pages.push({ url, answer });
    }
    if (pages.length === 0) this.notes.add("No page answered a visitor, so the answers' headers were not looked at.");
    this.passive(pages);
    await this.redirects(pages);
    if (this.input.active) {
      await this.tokens();
      for (const page of pages.filter(({ answer }) => ok(answer) || (answer.status >= 300 && answer.status < 400))) await this.believes(page.url, page.answer);
      const closed = await this.closed();
      await this.rewrites(closed);
      await this.trust(closed);
      await this.cors(pages.filter(({ answer }) => ok(answer)).map(({ url }) => url), closed.map(({ url }) => url));
    }
    return { findings: this.findings, requests: this.requests, notes: [...this.notes] };
  }

  /** What the answers are missing. Filed under the same names as ZAP's passive rules, so both report one finding. */
  private passive(pages: { url: string; answer: HeaderAnswer }[]): void {
    const html = pages.filter(({ answer }) => ok(answer) && isHtml(answer));
    const missing = (where: typeof pages, test: (answer: HeaderAnswer) => boolean, draft: Omit<Draft, "url" | "request" | "response" | "confidence">) => {
      const hit = where.filter(({ answer }) => test(answer));
      const first = hit[0];
      if (!first) return;
      this.add({ ...draft, confidence: "high", url: first.url, request: requestText(first.url, {}, null), response: responseText(first.answer), description: `${draft.description} Seen on ${hit.length} of the ${where.length} pages looked at.` });
    };
    const csp = (answer: HeaderAnswer) => header(answer, "content-security-policy");
    missing(html, (a) => csp(a) === "", {
      rule: "headers:csp",
      family: "zap:10038",
      title: "Content Security Policy (CSP) Header Not Set",
      category: "headers",
      cwe: "CWE-693",
      severity: "medium",
      reasons: ["It is a second line of defence: without it, an injected script runs unhindered. It is not a flaw one can use by itself."],
      param: "",
      description: "The page is sent without a Content-Security-Policy, so the browser runs any script that ends up in it.",
      remediation: "Send a Content-Security-Policy that names where scripts may come from, with a nonce or a hash for inline ones. Start with Content-Security-Policy-Report-Only to see what it would block.",
      reference: `${CHEATS}/Content_Security_Policy_Cheat_Sheet.html`,
    });
    missing(html, (a) => header(a, "x-frame-options") === "" && !/frame-ancestors/i.test(csp(a)), {
      rule: "headers:framing",
      family: "zap:10020",
      title: "Missing Anti-clickjacking Header",
      category: "headers",
      cwe: "CWE-1021",
      severity: "medium",
      reasons: ["Another site can put this page in a frame and trick a signed-in user into clicking on it."],
      param: "x-frame-options",
      description: "Nothing tells the browser who may show this page inside a frame.",
      remediation: "Send frame-ancestors in the Content-Security-Policy, with 'none' or the sites that may frame the page. X-Frame-Options does the same for old browsers.",
      reference: `${CHEATS}/Clickjacking_Defense_Cheat_Sheet.html`,
    });
    missing(pages.filter(({ answer }) => ok(answer)), (a) => !/nosniff/i.test(header(a, "x-content-type-options")), {
      rule: "headers:nosniff",
      family: "zap:10021",
      title: "X-Content-Type-Options Header Missing",
      category: "headers",
      cwe: "CWE-693",
      severity: "low",
      reasons: ["It matters where the site serves files that users uploaded: a browser could take one for a script."],
      param: "x-content-type-options",
      description: "The browser may guess what kind of file this is instead of believing the Content-Type.",
      remediation: "Send X-Content-Type-Options: nosniff with every answer.",
      reference: `${MDN}/X-Content-Type-Options`,
    });
    if (new URL(this.input.baseUrl).protocol === "https:") {
      missing(pages, (a) => header(a, "strict-transport-security") === "", {
        rule: "headers:hsts",
        family: "zap:10035",
        title: "Strict-Transport-Security Header Not Set",
        category: "tls",
        cwe: "CWE-319",
        severity: "low",
        reasons: ["Someone on the same network can catch a visitor's first request over plain http."],
        param: "",
        description: "The browser is not told to use https from now on.",
        remediation: "Send Strict-Transport-Security with a max-age of at least six months, once every address of the site works over https.",
        reference: `${CHEATS}/HTTP_Strict_Transport_Security_Cheat_Sheet.html`,
      });
    }
    // A header that names a machine behind the site.
    const host = new URL(this.input.baseUrl).hostname;
    const naming = pages.flatMap(({ url, answer }) => internalNames(answer.headers, host).slice(0, 1).map((found) => ({ url, answer, found })));
    const named = naming[0];
    if (named) {
      const { found } = named;
      const others = [...new Set(naming.flatMap((one) => internalNames(one.answer.headers, host).map((each) => each.name)))].filter((name) => name !== found.name);
      this.add({
        rule: "headers:internal-name",
        family: "internal-name",
        title: "A response header names a server behind the site",
        category: "info_leak",
        cwe: "CWE-200",
        severity: "low",
        reasons: [
          found.how === "name" ? "The header says which machine answered. From a few answers somebody learns how the servers are named and counted, and which of them to aim at." : "The header holds an address of the network behind the site, which no visitor needs.",
          "It is not a flaw one can use by itself.",
        ],
        confidence: found.how === "name" ? "medium" : "high",
        url: named.url,
        param: found.name,
        description: `The answers carry the header ${found.name} with ${found.how === "name" ? "the name of a machine" : "an address of an inner network"}: ${found.value}. Seen on ${naming.length} of the ${pages.length} pages looked at.${others.length > 0 ? ` Also: ${others.slice(0, 5).join(", ")}.` : ""}`,
        remediation: `Take ${found.name} out of the answers, in the application or in the proxy or load balancer in front of it. Where the name of the machine is needed to find a fault, write it to the log of the server with an identifier of the request, and send only that identifier.`,
        reference: `${CHEATS}/HTTP_Headers_Cheat_Sheet.html`,
        request: requestText(named.url, {}, null),
        response: responseText(named.answer, `${found.name}: ${found.value}`),
        highlight: `${found.name}: ${found.value}`,
      });
    }
    for (const { url, answer } of pages) {
      for (const line of all(answer.headers["set-cookie"])) {
        const [pair = "", ...attributes] = line.split(";");
        const name = pair.slice(0, Math.max(0, pair.indexOf("="))).trim();
        if (!SESSION_NAME.test(name)) continue;
        for (const d of cookieDrafts({ name, attributes: attributes.map((a) => a.trim()) }, { url, secure: url.startsWith("https:"), certain: false })) this.add({ ...d, request: requestText(url, {}, null), response: responseText(answer) });
      }
    }
  }

  /** Does the target send a browser from https to plain http? Looked at in the answers only: nothing is followed. */
  private async redirects(pages: { url: string; answer: HeaderAnswer }[]): Promise<void> {
    const base = new URL(this.input.baseUrl);
    if (base.protocol !== "https:") return;
    const seen = new Set<string>();
    const look = (url: string, answer: HeaderAnswer, label: string | null) => {
      const location = header(answer, "location");
      if (answer.blocked || answer.status < 300 || answer.status >= 400 || !/^http:\/\//i.test(location) || !URL.canParse(location) || new URL(location).hostname !== base.hostname) return;
      const hsts = header(answer, "strict-transport-security") !== "";
      const to = new URL(location);
      this.add(
        {
          rule: "headers:redirect-to-http",
          family: "redirect-to-http",
          title: "A redirect sends the browser from https to plain http",
          category: "tls",
          cwe: "CWE-319",
          severity: "low",
          reasons: [
            "The next request leaves over plain http, where anyone on the network between the visitor and the server can read its address and change its answer. A cookie without the Secure flag travels with it.",
            hsts ? "The answer does send Strict-Transport-Security, so a browser that was here before goes to https by itself. A first visit does not, and neither does a client that is not a browser." : "The answer sends no Strict-Transport-Security, so nothing makes the browser go back to https by itself.",
          ],
          confidence: "high",
          url,
          route: url,
          param: "location",
          description: `${routeTemplate(url)} answered ${answer.status} and sent the browser on to http://${to.host}${to.pathname}, on this same site, without https. The redirect was read and not followed.`,
          remediation: "Build redirects with https, or without a scheme and a host at all. An application behind a load balancer often sees plain http itself: let it read the scheme from the header that the balancer sets, and trust that header from the balancer only. Send Strict-Transport-Security once every address works over https.",
          reference: `${CHEATS}/Transport_Layer_Security_Cheat_Sheet.html`,
          request: requestText(url, {}, label),
          response: responseText(answer),
          highlight: `location: ${location.slice(0, 300)}`,
        },
        label,
      );
    };
    for (const { url, answer } of pages) look(url, answer, null);
    for (const { url, as, label } of this.input.redirects ?? []) {
      const route = `${as} ${routeTemplate(url)}`;
      if (seen.has(route) || seen.size >= REDIRECTS) continue;
      seen.add(route);
      look(url, await this.get(url, {}, as), label);
    }
  }

  /**
   * Is a token in the address all that opens a page? Asked as a visitor, for addresses that an identity was
   * handed during the crawl: with the token, without it, and with a made-up one. All three have to agree,
   * and the first twice. The token is never written down.
   */
  private async tokens(): Promise<void> {
    const seen = new Set<string>();
    for (const { url, label } of this.input.signedIn) {
      const [token] = tokenParams(url);
      const route = routeTemplate(url);
      if (!token || seen.has(route) || seen.size >= TOKEN_PAGES) continue;
      seen.add(route);
      const changed = (value: string | null) => {
        const at = new URL(url);
        if (value === null) at.searchParams.delete(token.name);
        else at.searchParams.set(token.name, value);
        return at.toString();
      };
      const opens = (answer: HeaderAnswer) => ok(answer) && !refuses(answer);
      const first = await this.get(url);
      if (!opens(first)) continue;
      const [without, other, again] = [await this.get(changed(null)), await this.get(changed(madeUp(token.value, this.input.random))), await this.get(url)];
      // A page that opens without the token, or with any token, is not opened by this one.
      if (without.blocked || other.blocked || opens(without) || opens(other) || !opens(again) || similarity(first.body, without.body) > 0.9) continue;
      // The address as it was asked, with a mark where the token stood.
      const MARK = "qaphelatokenmark";
      const masked = (text: string) => text.replace(MARK, `<${token.value.length} characters, not kept>`);
      this.add(
        {
          rule: "headers:token-in-url",
          family: "token-in-url",
          title: "A token in the address is all that opens this page",
          category: "auth",
          cwe: "CWE-598",
          severity: "medium",
          reasons: [
            "Whoever has the address has the page: no session is asked for. An address is kept where a session cookie is not: in the history of the browser, in the logs of servers and proxies on the way, and in the Referer header that the page sends to other sites it loads from.",
            "Only reading was tested. What the token opens elsewhere, and how long it lasts, was not.",
          ],
          confidence: "high",
          verified: true,
          url: `${new URL(url).origin}${new URL(url).pathname}`,
          route: url,
          param: token.name,
          description: `${route} was handed to ${label} during the crawl with the parameter ${token.name} in its address. A visitor who is not signed in opened it with that address, twice (${first.status}). Without ${token.name} it answered ${without.status}, and with a made-up value of the same length ${other.status}: so the token is what opens the page, and nothing else is asked.`,
          remediation: `Ask for the session before the page is shown, and do not let ${token.name} stand in for it. Where a link must work without signing in, make its token short-lived and good for one use, send it in a header or in the body of a POST where that is possible, and send Referrer-Policy: no-referrer with the page.`,
          reference: "https://cwe.mitre.org/data/definitions/598.html",
          request: masked(requestText(changed(MARK), {}, null)),
          response: responseText(first, `(${first.body.length} characters. Not stored: they can be somebody's.)\n\nWithout ${token.name}: HTTP ${without.status}\nWith a made-up ${token.name}: HTTP ${other.status}`),
        },
        null,
      );
    }
  }

  /** Does a header decide which site the page thinks it is on, or how it is reached? And can that end up in a cache? */
  private async believes(url: string, control: HeaderAnswer): Promise<void> {
    const route = routeTemplate(url);
    // A fresh key that is answered from a cache means the cache does not look at the query. Then nothing here is safe to send.
    const fresh = await this.get(url);
    if (fromCache(control) || fromCache(fresh)) {
      this.notes.add(`${route} came from a cache that does not look at the query, so the tests that could leave a changed page in it were not run there.`);
      return;
    }
    const site = new URL(url);
    for (const name of ["host", "x-forwarded-host", "x-host", "forwarded"]) {
      if (this.told.has(`believes:${name}`)) continue;
      const ask = async () => {
        const host = `${this.input.random()}.invalid`;
        const headers = { [name]: name === "forwarded" ? `host=${host}` : host };
        return { host, headers, answer: await this.get(url, headers) };
      };
      const first = await ask();
      const where = placeOf(first.answer, first.host);
      if (!where) continue;
      const again = await ask();
      if (!placeOf(again.answer, again.host)) continue;
      this.told.add(`believes:${name}`);

      // The same key without the header: is the changed page waiting for the next visitor?
      const next = await this.get(url, {}, null, again.answer.key);
      const other = await this.get(url);
      const kept = !next.blocked && placeOf(next, again.host) !== null;
      const leaked = !other.blocked && placeOf(other, again.host) !== null;
      const evidence = { url: site.toString(), param: name, request: requestText(url, again.headers, null) };
      if (kept || leaked) {
        this.add({
          ...evidence,
          rule: "headers:cache-poisoning",
          family: "cache-poisoning",
          title: "A request header can change the page a cache keeps for other visitors",
          category: "config",
          cwe: "CWE-349",
          severity: "high",
          reasons: ["One request changes what the next visitor gets, without their doing anything.", "It was shown on an address made for this test, that no visitor asks for."],
          confidence: "high",
          verified: true,
          description: `With ${name} set to a made-up name, the page at ${route} pointed to that name. The next request, without the header, was given the same changed page.${leaked ? " It was also given at an address with another query, so a visitor may see it until the cache lets it go. Clear the cache." : ""}`,
          remediation: `Do not build addresses from ${name}. Use the site's configured address. If a proxy in front needs the header, let that proxy overwrite it, and add it to the cache key.`,
          reference: "https://owasp.org/www-community/attacks/Cache_Poisoning",
          response: responseText(next, `(Asked again without ${name}. The answer still holds ${again.host}.)`),
          highlight: again.host,
        });
        if (leaked) {
          this.notes.add(`The cache in front of ${route} gave the test's page at another address. The remaining tests of this kind were not run. Clear the cache.`);
          return;
        }
        continue;
      }
      this.add({
        ...evidence,
        rule: "headers:host",
        family: "host-header-trusted",
        title: "The site takes its own address from a request header",
        category: "config",
        cwe: "CWE-644",
        severity: "medium",
        reasons: ["Where an email is built the same way, such as a password reset, its link can be made to point to another site. That was not tested.", "No cache kept the changed page."],
        confidence: "high",
        verified: true,
        description: `With ${name} set to a made-up name, ${where} at ${route} pointed to that name. It happened twice, with two names, and not without the header.`,
        remediation: `Build addresses from the site's configured address and not from ${name}. Answer only to the host names the site has, and let the proxy in front overwrite the forwarded headers.`,
        reference: "https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",
        response: responseText(again.answer, `(${where} holds ${again.host})`),
        highlight: again.host,
      });
    }

    // Told that the visitor came over the other scheme, many sites send a redirect to themselves. A cache that keeps it shuts everybody out.
    const claim = { "x-forwarded-proto": site.protocol === "https:" ? "http" : "https" };
    const moved = await this.get(url, claim);
    if (!ok(control) || moved.blocked || moved.status < 300 || moved.status >= 400) return;
    const next = await this.get(url, {}, null, moved.key);
    const nextAgain = await this.get(url, {}, null, moved.key);
    if (next.blocked || next.status !== moved.status || nextAgain.status !== moved.status) return;
    this.add({
      rule: "headers:cache-poisoning",
      family: "cache-poisoning",
      title: "A request header can change the page a cache keeps for other visitors",
      category: "config",
      cwe: "CWE-349",
      severity: "high",
      reasons: ["One request replaces the page with a redirect for everyone who comes after it.", "It was shown on an address made for this test, that no visitor asks for."],
      confidence: "high",
      verified: true,
      url: site.toString(),
      param: "x-forwarded-proto",
      description: `With x-forwarded-proto set to ${claim["x-forwarded-proto"]}, ${route} answered with a redirect instead of the page, and the next requests without the header were given that redirect too.`,
      remediation: "Let the proxy in front overwrite X-Forwarded-Proto, and do not cache redirects that depend on it, or add the header to the cache key.",
      reference: "https://owasp.org/www-community/attacks/Cache_Poisoning",
      request: requestText(url, claim, null),
      response: responseText(next, "(Asked again without x-forwarded-proto.)"),
    });
  }

  /** Addresses that an identity opens and a visitor may not. */
  private async closed(): Promise<{ url: string; answer: HeaderAnswer }[]> {
    const found: { url: string; answer: HeaderAnswer }[] = [];
    const seen = new Set<string>();
    for (const { url } of this.input.signedIn) {
      const route = routeTemplate(url);
      if (seen.has(route) || found.length >= CLOSED_PAGES || seen.size >= CLOSED_PAGES * 4) continue;
      seen.add(route);
      const answer = await this.get(url);
      if (!answer.blocked && refuses(answer)) found.push({ url, answer });
    }
    return found;
  }

  /** Does a header name another page than the request line does? Then a check in front of the application looks at the wrong one. */
  private async rewrites(closed: { url: string; answer: HeaderAnswer }[]): Promise<void> {
    const front = this.input.open[0];
    if (!front) return;
    const missing = () => new URL(`./${this.input.random()}`, this.input.baseUrl.endsWith("/") ? this.input.baseUrl : `${this.input.baseUrl}/`).pathname;
    const origin = new URL(front).origin;
    const control = await this.get(front);
    const nowhere = await this.get(origin + missing());
    if (!ok(control) || nowhere.blocked) return;
    if (nowhere.status === control.status) {
      this.notes.add("An address that does not exist answers like one that does, so it cannot be seen whether a rewrite header is believed.");
      return;
    }
    for (const name of ["x-original-url", "x-rewrite-url"]) {
      const believed = async () => (await this.get(front, { [name]: missing() })).status === nowhere.status;
      if (!(await believed()) || !(await believed())) continue;
      let bypassed = false;
      for (const { url, answer } of closed) {
        const headers = { [name]: new URL(url).pathname + new URL(url).search };
        const opened = async () => {
          const got = await this.get(front, headers);
          return ok(got) && !asksForPassword(got.body) && similarity(got.body, control.body) < 0.95 ? got : null;
        };
        const got = (await opened()) && (await opened());
        if (!got) continue;
        bypassed = true;
        this.add(this.bypass(url, name, headers[name] ?? "", answer, got, requestText(front, headers, null), "The check in front looks at the address on the request line, and the application opens the one in the header."));
      }
      if (bypassed) continue;
      this.add({
        rule: "headers:rewrite",
        family: "rewrite-header-trusted",
        title: "A request header can replace the address of the request",
        category: "config",
        cwe: "CWE-436",
        severity: "low",
        reasons: ["A block on an address in a proxy or firewall in front can be walked around with it.", closed.length > 0 ? "No protected page was opened with it here." : "No protected page was known, so whether it opens one was not tested."],
        confidence: "high",
        verified: true,
        url: front,
        param: name,
        description: `The front page asked for with ${name} set to an address that does not exist answered ${nowhere.status}, twice. Without the header it answers ${control.status}. So the application opens the address in the header.`,
        remediation: `Turn off support for ${name} in the framework, or let the proxy in front remove it from every request.`,
        reference: "https://cwe.mitre.org/data/definitions/436.html",
        request: requestText(front, { [name]: missing() }, null),
        response: `HTTP ${nowhere.status}`,
      });
    }
  }

  /** Does a page that refuses a visitor open for one who says they come from the site itself, or from this computer? */
  private async trust(closed: { url: string; answer: HeaderAnswer }[]): Promise<void> {
    for (const { url, answer } of closed) {
      const origin = new URL(url).origin;
      for (const [name, value, why] of [
        ["referer", `${origin}/`, "Where a request says it comes from is written by whoever sends it."],
        ["x-forwarded-for", "127.0.0.1", "The address in this header is written by whoever sends the request, unless a proxy in front overwrites it."],
      ] as const) {
        const opened = async () => {
          const got = await this.get(url, { [name]: value });
          return ok(got) && !asksForPassword(got.body) && similarity(got.body, answer.body) < 0.95 ? got : null;
        };
        const got = (await opened()) && (await opened());
        // Still refused without it: the page did not simply open in the meantime.
        if (!got || !refuses(await this.get(url))) continue;
        this.add(this.bypass(url, name, value, answer, got, requestText(url, { [name]: value }, null), why));
      }
    }
  }

  private bypass(url: string, name: string, value: string, before: HeaderAnswer, after: HeaderAnswer, request: string, why: string): Draft {
    const route = routeTemplate(url);
    return {
      rule: "headers:bypass",
      family: "header-bypass",
      title: "A request header opens a page that refuses visitors",
      category: "access_control",
      cwe: "CWE-290",
      severity: "high",
      reasons: [`Anyone who sends ${name} gets in without signing in.`, "Only reading was tested."],
      confidence: "high",
      verified: true,
      url,
      route: url,
      param: name,
      description: `${route} refuses a visitor (it answered ${before.status}). With ${name}: ${value} it answered ${after.status} with another page, twice. ${why}`,
      remediation: `Decide who may open a page from the session, on the server, and never from ${name}. Let the proxy in front remove or overwrite it.`,
      reference: `${CHEATS}/Authorization_Cheat_Sheet.html`,
      request,
      response: responseText(after, `(${after.body.length} characters. Not stored: they can be somebody's.)`),
    };
  }

  /** May a page on another site read the answers, with the visitor's own session? */
  private async cors(open: string[], closed: string[]): Promise<void> {
    const seen = new Set<string>();
    const targets: { url: string; as: string | null; label: string | null; cookie: boolean; closed: boolean }[] = [
      ...this.input.signedIn.map(({ url, as, label, cookie }) => ({ url, as, label, cookie, closed: closed.includes(url) })).sort((a, b) => Number(b.closed) - Number(a.closed)),
      ...open.map((url) => ({ url, as: null, label: null, cookie: false, closed: false })),
    ];
    const host = new URL(this.input.baseUrl).hostname;
    for (const target of targets) {
      const route = routeTemplate(target.url);
      if (seen.has(route) || seen.size >= CORS_PAGES) continue;
      seen.add(route);
      const origins: [string, () => string][] = [
        ["any site", () => `https://${this.input.random()}.invalid`],
        ["a page without an origin, such as a sandboxed frame", () => "null"],
        ["a site whose name begins with this one's", () => `https://${host}.${this.input.random()}.invalid`],
        ["a site whose name ends with this one's", () => `https://${this.input.random()}${host}`],
      ];
      for (const [who, make] of origins) {
        const allowed = async () => {
          const origin = make();
          const answer = await this.get(target.url, { origin }, target.as);
          return ok(answer) && header(answer, "access-control-allow-origin") === origin && /^true$/i.test(header(answer, "access-control-allow-credentials")) ? { origin, answer } : null;
        };
        const got = (await allowed()) && (await allowed());
        if (!got) continue;
        const proven = target.closed && target.cookie;
        this.add(
          {
            rule: "headers:cors",
            family: "cors-credentials",
            title: "Another site may read answers with the visitor's session",
            category: "headers",
            cwe: "CWE-942",
            severity: proven ? "high" : target.closed ? "medium" : "low",
            reasons: [
              target.closed ? `The answer is one that only a signed-in user gets.` : "No answer that only a signed-in user gets was found to allow it.",
              target.cookie ? "The session can be a cookie, which a browser sends along unless SameSite stops it." : "The session is not known to be a cookie. A token that a script adds is not sent along by a browser, and then this does less.",
            ],
            confidence: proven ? "high" : "medium",
            url: target.url,
            param: "origin",
            description: `${route} allowed ${who} to read its answer with credentials, twice. It sends back the origin it was asked with, and Access-Control-Allow-Credentials: true.`,
            remediation: "Compare the whole Origin with a list of the sites that need it, and send Access-Control-Allow-Origin only for those. Never allow null. Leave out Access-Control-Allow-Credentials where no other site needs the session. Add Vary: Origin.",
            reference: `${MDN}/Access-Control-Allow-Origin`,
            request: requestText(target.url, { origin: got.origin }, target.label),
            response: responseText(got.answer),
            highlight: `access-control-allow-origin: ${got.origin}`,
          },
          target.label,
        );
        break;
      }
    }
  }
}

/** Where an answer holds a host as part of an address. A name that is only repeated as text decides nothing. */
function placeOf(answer: HeaderAnswer, host: string): string | null {
  if (answer.blocked) return null;
  if (header(answer, "location").includes(`//${host}`)) return "the redirect";
  return answer.body.replace(/\\\//g, "/").includes(`//${host}`) ? "an address in the page" : null;
}

/** Turned away: refused, or sent to a sign-in. */
function refuses(answer: HeaderAnswer): boolean {
  if (answer.status === 401 || answer.status === 403) return true;
  if (answer.status >= 300 && answer.status < 400) return /login|log-in|signin|sign-in|auth|sso/i.test(header(answer, "location"));
  return ok(answer) && asksForPassword(answer.body);
}

/** What a session cookie is missing. Used for what a visitor is given, and for the cookies of a real sign-in. */
export function cookieDrafts(cookie: { name: string; attributes: string[] }, at: { url: string; secure: boolean; certain: boolean }): Omit<Draft, "request" | "response">[] {
  const has = (name: string) => cookie.attributes.some((attribute) => attribute.toLowerCase().split("=")[0]?.trim() === name);
  const sameSite = /^samesite\s*=\s*(\w+)/i.exec(cookie.attributes.find((attribute) => /^samesite/i.test(attribute)) ?? "")?.[1]?.toLowerCase();
  const about = at.certain ? "Without this cookie the test account was signed out, so it is the session." : "Its name looks like a session's. Whether it is one was not tested.";
  const common = { category: "headers" as const, confidence: at.certain ? ("high" as const) : ("medium" as const), verified: at.certain, url: at.url, param: cookie.name, reference: `${CHEATS}/Session_Management_Cheat_Sheet.html` };
  const out: Omit<Draft, "request" | "response">[] = [];
  if (!has("httponly")) {
    out.push({ ...common, rule: "headers:cookie-httponly", family: "zap:10010", title: "Cookie No HttpOnly Flag", cwe: "CWE-1004", severity: at.certain ? "medium" : "low", reasons: [about, "A script injected into any page can read it and take the session."], description: `The cookie ${cookie.name} can be read by scripts.`, remediation: `Set HttpOnly on ${cookie.name}.` });
  }
  if (at.secure && !has("secure")) {
    out.push({ ...common, rule: "headers:cookie-secure", family: "zap:10011", title: "Cookie Without Secure Flag", cwe: "CWE-614", severity: at.certain ? "medium" : "low", reasons: [about, "The browser also sends it over plain http, where anyone on the network can read it."], description: `The cookie ${cookie.name} is sent over plain http as well.`, remediation: `Set Secure on ${cookie.name}.` });
  }
  if (sameSite === undefined || sameSite === "none") {
    out.push({ ...common, rule: "headers:cookie-samesite", family: "zap:10054", title: "Cookie without SameSite Attribute", cwe: "CWE-1275", severity: "low", reasons: [about, sameSite === "none" ? "SameSite=None sends it with requests that other sites start." : "Browsers differ in what they do without it."], description: sameSite === "none" ? `The cookie ${cookie.name} is sent with requests that other sites start.` : `The cookie ${cookie.name} does not say whether other sites may start requests with it.`, remediation: `Set SameSite=Lax or Strict on ${cookie.name}, unless another site has to use the session. Then protect every change with a token.` });
  }
  return out;
}

import { createHash } from "node:crypto";
import { fingerprint } from "./fingerprint";
import type { ObservationDraft } from "./types";

/**
 * The scripts of a payment page (ROADMAP.md, Phase 6B, the part that only reads). Pure: it is handed
 * the HTML of a page and says whether it is a payment page, which scripts it loads, where each comes
 * from, and whether each can be changed without the browser noticing.
 *
 * A script on a page where a card number is typed can read that number. PCI DSS 6.4.3 asks a merchant
 * to keep a list of those scripts, to know why each is there and to make sure none is changed unseen,
 * and 11.6.1 asks to be told when the page changes. This is that list, made again by every scan, and
 * compared with the one of the scan before.
 *
 * What it does not do: it does not run the page. A script that another script adds while the page
 * runs is not in the HTML and not in the list. The list says so.
 */

const TOOL = "payment-pages";
export const UNPINNED_RULE = "payment-pages:script-not-pinned";
export const PLAIN_RULE = "payment-pages:plain-http";
export const CHANGED_RULE = "payment-pages:scripts-changed";
/** The same script without a hash on a page that is no payment page: one finding for each party that serves such scripts, for the whole site. */
export const ELSEWHERE_RULE = "payment-pages:script-not-pinned-elsewhere";

/** The hosts that payment providers serve their own scripts, frames and forms from. A provider is trusted with the card anyway. */
export const PROVIDERS: readonly { name: string; hosts: RegExp }[] = [
  { name: "Stripe", hosts: /(?:^|\.)stripe\.(?:com|network)$/ },
  { name: "PayPal", hosts: /(?:^|\.)(?:paypal\.com|paypalobjects\.com)$/ },
  { name: "Braintree", hosts: /(?:^|\.)braintreegateway\.com$|(?:^|\.)braintree-api\.com$/ },
  { name: "Adyen", hosts: /(?:^|\.)adyen\.com$/ },
  { name: "Square", hosts: /(?:^|\.)(?:squarecdn\.com|squareup\.com|squareupsandbox\.com)$/ },
  { name: "Checkout.com", hosts: /(?:^|\.)checkout\.com$/ },
  { name: "Paystack", hosts: /(?:^|\.)paystack\.(?:co|com)$/ },
  { name: "PayFast", hosts: /(?:^|\.)payfast\.(?:co\.za|io)$/ },
  { name: "Peach Payments", hosts: /(?:^|\.)(?:peachpayments\.com|oppwa\.com)$/ },
  { name: "Yoco", hosts: /(?:^|\.)yoco\.com$/ },
  { name: "Ozow", hosts: /(?:^|\.)ozow\.com$/ },
  { name: "Callpay", hosts: /(?:^|\.)callpay\.com$/ },
  { name: "Flutterwave", hosts: /(?:^|\.)flutterwave\.com$/ },
  { name: "Razorpay", hosts: /(?:^|\.)razorpay\.com$/ },
  { name: "Mollie", hosts: /(?:^|\.)mollie\.com$/ },
  { name: "Klarna", hosts: /(?:^|\.)(?:klarna\.com|klarnacdn\.net|klarnaservices\.com)$/ },
  { name: "Authorize.Net", hosts: /(?:^|\.)authorize\.net$/ },
  { name: "Worldpay", hosts: /(?:^|\.)worldpay\.com$/ },
  { name: "Google Pay", hosts: /^pay\.google\.com$/ },
  { name: "Apple Pay", hosts: /^applepay\.cdn-apple\.com$/ },
  { name: "Amazon Pay", hosts: /(?:^|\.)(?:payments-amazon\.com|amazonpay\.com)$/ },
];

export const providerOf = (host: string): string | null => PROVIDERS.find((one) => one.hosts.test(host.toLowerCase()))?.name ?? null;

/** One script of a page. */
export interface PageScript {
  /** Its address, without what follows a `?` or `#`. Null: it is written in the page itself. */
  src: string | null;
  /** `own`: the target serves it. `provider`: a payment provider does. `other`: somebody else does. `inline`: it is part of the page. */
  from: "own" | "provider" | "other" | "inline";
  /** For `provider` and `other`: who serves it. */
  host?: string;
  provider?: string;
  /** The page names a hash of the script, and a browser refuses a copy that does not fit it. */
  pinned: boolean;
  /** A short hash of what the script says: of a script in the page, and of one that the target serves and that was read. Null: not read. */
  hash: string | null;
  /** A script in the page that says something else on every load, as one that carries a token does. It is left out of the comparison. */
  unsteady?: boolean;
}

/** A payment page as one scan saw it. Kept with the scan, for the comparison by the next one. */
export interface PaymentPage {
  /** The address without what follows a `?`. */
  url: string;
  /** Who was signed in when it was read. Null: nobody. */
  as: string | null;
  /** The signs by which it counts as a payment page, in words. */
  why: string[];
  /** The page has fields for a card of its own, so a script on it can read what is typed. */
  cardFields: boolean;
  scripts: PageScript[];
  /** Frames of a payment provider on the page, by provider. */
  frames: string[];
}

const attribute = (tag: string, name: string): string | null => {
  const found = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, "i").exec(tag);
  return found ? (found[1] ?? found[2] ?? found[3] ?? "") : null;
};
const withoutComments = (html: string): string => html.replace(/<!--[\s\S]*?-->/g, "");
export const shortHash = (text: string): string => createHash("sha256").update(text).digest("hex").slice(0, 16);

const hostOf = (address: string, base: string): { url: URL; own: boolean } | null => {
  try {
    const url = new URL(address, base);
    if (!/^https?:$/.test(url.protocol)) return null;
    return { url, own: url.host === new URL(base).host };
  } catch {
    return null;
  }
};

/** A script type that a browser runs. `application/json` and `application/ld+json` are data. */
const runs = (type: string | null): boolean => type === null || type.trim() === "" || /^(?:module|text\/javascript|application\/javascript|text\/ecmascript|application\/ecmascript|text\/babel)$/i.test(type.trim());

/** Every script of a page, in the order of the page. One address is listed once. */
export function scriptsOf(pageUrl: string, html: string): PageScript[] {
  const out: PageScript[] = [];
  const seen = new Set<string>();
  for (const match of withoutComments(html).matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
    const tag = ` ${match[1] ?? ""}`;
    if (!runs(attribute(tag, "type"))) continue;
    const src = attribute(tag, "src");
    if (src === null || src.trim() === "") {
      const body = (match[2] ?? "").trim();
      if (body === "") continue;
      out.push({ src: null, from: "inline", pinned: false, hash: shortHash(body) });
      continue;
    }
    const at = hostOf(src.trim(), pageUrl);
    if (!at) continue;
    const address = `${at.url.origin}${at.url.pathname}`;
    if (seen.has(address)) continue;
    seen.add(address);
    const provider = at.own ? null : providerOf(at.url.hostname);
    const pinned = /^sha(?:256|384|512)-/.test((attribute(tag, "integrity") ?? "").trim());
    out.push({ src: address, from: at.own ? "own" : provider ? "provider" : "other", ...(at.own ? {} : { host: at.url.host }), ...(provider ? { provider } : {}), pinned, hash: null });
  }
  return out;
}

/** A field for a card by what a browser is told to fill it with, or by its name. `discard_number` is none: the word must start there. */
const CARD_NAME = /(?:^|[^a-z])(?:card[-_ ]?(?:number|num|no|cvc|cvv|expiry)|cardnumber|cc[-_ ]?(?:number|num|no)|ccnum|cvv|cvc)(?:$|[^a-z])/;
const hasCardField = (html: string): boolean =>
  [...html.matchAll(/<input\b([^>]*)>/gi)].some((match) => {
    const tag = ` ${match[1] ?? ""}`;
    if (/^cc-(?:number|csc|exp)/i.test(attribute(tag, "autocomplete") ?? "")) return true;
    return [attribute(tag, "name"), attribute(tag, "id")].some((name) => name !== null && CARD_NAME.test(name.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase()));
  });
const PAY_ADDRESS = /(?:^|\/)(?:checkout|payment|payments|pay|billing|donate|donation)(?:\/|$)/i;

/** The signs by which a page counts as a payment page. Empty: it is none, as far as its HTML and its address say. */
export function paymentSigns(pageUrl: string, html: string): { why: string[]; cardFields: boolean; frames: string[] } {
  const clean = withoutComments(html);
  const why: string[] = [];
  const cardFields = hasCardField(clean);
  if (cardFields) why.push("The page has a field for a card number or its security code.");
  const loaded = [...new Set(scriptsOf(pageUrl, html).flatMap((one) => (one.provider ? [one.provider] : [])))];
  if (loaded.length > 0) why.push(`The page loads a script of ${loaded.join(" and ")}.`);
  const named = (pattern: RegExp, name: string) => [...new Set([...clean.matchAll(pattern)].flatMap((match) => { const at = hostOf(attribute(` ${match[1] ?? ""}`, name) ?? "", pageUrl); const provider = at && !at.own ? providerOf(at.url.hostname) : null; return provider ? [provider] : []; }))];
  const frames = named(/<iframe\b([^>]*)>/gi, "src");
  if (frames.length > 0) why.push(`The page shows a frame of ${frames.join(" and ")}.`);
  const forms = named(/<form\b([^>]*)>/gi, "action");
  if (forms.length > 0) why.push(`A form of the page sends to ${forms.join(" and ")}.`);
  let path = "";
  try {
    path = new URL(pageUrl).pathname;
  } catch {
    path = "";
  }
  // The address alone says little: it counts only for a page that also has a form or a script to pay with.
  if (why.length === 0 && PAY_ADDRESS.test(path) && /<form\b/i.test(clean)) why.push("Its address names a payment, and the page has a form.");
  return { why, cardFields, frames };
}

/** A form of the page that sends what is typed without encryption. */
export function plainForms(pageUrl: string, html: string): string[] {
  return [...new Set([...withoutComments(html).matchAll(/<form\b([^>]*)>/gi)].flatMap((match) => { const at = hostOf(attribute(` ${match[1] ?? ""}`, "action") ?? "", pageUrl); return at && at.url.protocol === "http:" ? [`${at.url.origin}${at.url.pathname}`] : []; }))];
}

/** In words, whether a script can be changed without anybody seeing it. */
export function sayScript(script: PageScript): string {
  if (script.from === "inline") return script.unsteady ? "written in the page, and different on every load" : "written in the page";
  if (script.from === "own") return `${script.src}: the target serves it itself${script.pinned ? ", and the page names its hash" : ""}`;
  if (script.from === "provider") return `${script.src}: ${script.provider} serves it${script.pinned ? ", and the page names its hash" : ""}`;
  return `${script.src}: ${script.host} serves it, ${script.pinned ? "and the page names its hash, so a browser refuses a changed copy" : "and the page names no hash of it, so whoever serves it can change it and no browser would notice"}`;
}

export interface ScriptChange {
  what: "added" | "removed" | "changed";
  script: PageScript;
}

const keyOf = (script: PageScript): string => script.src ?? `inline ${script.hash}`;

/** What is different about the scripts of one page since the scan before. Scripts in the page that differ on every load are left out. */
export function scriptChanges(before: readonly PageScript[], now: readonly PageScript[]): ScriptChange[] {
  const steady = (list: readonly PageScript[]) => list.filter((one) => !one.unsteady);
  const [old, fresh] = [new Map(steady(before).map((one) => [keyOf(one), one])), new Map(steady(now).map((one) => [keyOf(one), one]))];
  const out: ScriptChange[] = [];
  for (const [key, script] of fresh) {
    const was = old.get(key);
    if (!was) out.push({ what: "added", script });
    // Only where both scans read it: a script that could not be read once says nothing.
    else if (was.hash !== null && script.hash !== null && was.hash !== script.hash) out.push({ what: "changed", script });
  }
  for (const [key, script] of old) if (!fresh.has(key)) out.push({ what: "removed", script });
  return out;
}

const LOCAL = "The target is on this computer or under a local name, where a copy for development runs without encryption on purpose. So it is rated Info here. On a server that others reach it would be High.";
const NOT_RUN = "The page was read as HTML and not run. A script that another script adds while the page runs is not in this list.";
const short = (script: PageScript): string => script.src ?? "a script written in the page";

export interface PaymentDraftInput {
  page: PaymentPage;
  html: string;
  /** The same page as the scan before saw it. Null: this is the first scan that lists it. */
  before: PaymentPage | null;
  /** The target is on this computer or under a local name. */
  local: boolean;
}

/** What one payment page is reported for. */
export function paymentDrafts({ page, html, before, local }: PaymentDraftInput): ObservationDraft[] {
  const drafts: ObservationDraft[] = [];
  const why = page.why.join(" ");
  // Only the address says that it is a payment page: that is an assumption.
  const sure = page.cardFields || page.why.some((one) => !one.startsWith("Its address"));
  const base = { tool: TOOL, toolSeverity: null, location: { kind: "url" as const, value: page.url, method: "GET" } };

  const loose = page.scripts.filter((one) => one.from === "other" && !one.pinned);
  if (loose.length > 0) {
    drafts.push({
      ...base,
      ruleId: UNPINNED_RULE,
      fingerprint: fingerprint({ kind: "url", category: "config", ruleFamily: UNPINNED_RULE, url: page.url, method: "GET" }),
      title: `A payment page loads ${loose.length === 1 ? "a script" : `${loose.length} scripts`} that another party can change unseen`,
      category: "config",
      cwe: "CWE-829",
      severity: page.cardFields ? "medium" : "low",
      severityReasons: [
        page.cardFields
          ? "The page has fields for a card of its own, and a script on the page can read what is typed into them. Whoever serves this script can change it, and the page names no hash that a browser would hold it to. That is rated Medium: it needs the other party, or somebody who took over its server, to do it."
          : "The page has no card field of its own, so the script cannot read a card number from it. It can still change what the page shows and where the payer is sent. Whoever serves the script can change it, and the page names no hash that a browser would hold it to. That is rated Low.",
        NOT_RUN,
      ],
      confidence: sure ? "high" : "low",
      description: [`${page.url} is a payment page. ${why}`, `It loads without a hash:\n${loose.map((one) => `- ${sayScript(one)}`).join("\n")}`, "PCI DSS 6.4.3 asks that every script of a payment page is known, is there for a reason, and cannot be changed unseen.", NOT_RUN].join("\n\n"),
      remediation: "Serve the script from the application itself, or name its hash in an `integrity` attribute with `crossorigin`, so that a browser refuses a changed copy. Where the script is not needed on this page, take it off: a payment page needs few scripts. A Content-Security-Policy with a `script-src` that names the allowed hosts keeps other scripts out.",
      references: ["https://cwe.mitre.org/data/definitions/829.html", "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"],
      evidence: { kind: "text", text: [`GET ${page.url}`, ...loose.map((one) => `<script src="${one.src}"> without integrity`)].join("\n") },
    });
  }

  const forms = plainForms(page.url, html);
  const plain = page.url.startsWith("http://");
  if (plain || forms.length > 0) {
    drafts.push({
      ...base,
      ruleId: PLAIN_RULE,
      fingerprint: fingerprint({ kind: "url", category: "tls", ruleFamily: PLAIN_RULE, url: page.url, method: "GET" }),
      title: plain ? "A payment page is served without encryption" : "A form of a payment page sends without encryption",
      category: "tls",
      cwe: "CWE-319",
      severity: local ? "info" : "high",
      severityReasons: [
        "What is typed on this page, and the page itself with its scripts, pass every network on the way in the clear. Somebody on one of them can read it, or change the page before it arrives. On a payment page that is rated High.",
        ...(local ? [LOCAL] : []),
      ],
      confidence: sure ? "high" : "low",
      description: [`${page.url} is a payment page. ${why}`, plain ? "It was answered over plain HTTP." : `It has a form that sends to: ${forms.join(", ")}.`].join("\n\n"),
      remediation: "Serve the page over HTTPS only, send every form of it to an HTTPS address, and answer a request over HTTP with a redirect. Add Strict-Transport-Security so that a browser does not ask over HTTP again.",
      references: ["https://cwe.mitre.org/data/definitions/319.html"],
      evidence: { kind: "text", text: [`GET ${page.url}`, ...(plain ? ["The address starts with http://"] : forms.map((one) => `<form action="${one}">`))].join("\n") },
    });
  }

  const changes = before ? scriptChanges(before.scripts, page.scripts) : [];
  if (changes.length > 0) {
    const said = (what: ScriptChange["what"], lead: string) => { const list = changes.filter((one) => one.what === what); return list.length === 0 ? [] : [`${lead}\n${list.map((one) => `- ${one.script.from === "inline" ? short(one.script) : sayScript(one.script)}`).join("\n")}`]; };
    drafts.push({
      ...base,
      ruleId: CHANGED_RULE,
      fingerprint: fingerprint({ kind: "url", category: "config", ruleFamily: CHANGED_RULE, url: page.url, method: "GET" }),
      title: "The scripts of a payment page are not the ones of the scan before",
      category: "config",
      cwe: null,
      severity: "info",
      severityReasons: ["A change of the scripts of a payment page is what a new release looks like, and also what a planted script looks like. A scan cannot tell which. It is rated Info, so that a person who knows of the release can say so."],
      confidence: "high",
      description: [`${page.url} is a payment page. ${why}`, ...said("added", "New since the scan before:"), ...said("changed", "Says something else than at the scan before:"), ...said("removed", "No longer on the page:"), "PCI DSS 11.6.1 asks that a change of a payment page as a browser receives it is noticed and looked at.", NOT_RUN].join("\n\n"),
      remediation: "Check each change against what was released. A script that nobody released is to be treated as an incident. Where the change is the release, mark this finding as accepted.",
      references: [],
      evidence: { kind: "text", text: [`GET ${page.url}`, ...changes.map((one) => `${one.what}: ${short(one.script)}`)].join("\n") },
    });
  }
  return drafts;
}

/** The scripts of one other party that pages which are no payment pages load without a hash. */
export interface LooseHost {
  /** Who serves them, as `host` or `host:port`. */
  host: string;
  /** Their addresses, without what follows a `?`. */
  scripts: string[];
  /** The pages that load one of them, without what follows a `?`. */
  pages: string[];
}

/** The host is the target's own, or one under its name: `static.shop.test` for `www.shop.test`. Such a script is served by the same party. */
export function ofTarget(host: string, target: string): boolean {
  const [one, own] = [host, target].map((name) => name.toLowerCase().replace(/:\d+$/, "").replace(/^www\./, ""));
  return one !== undefined && own !== undefined && own !== "" && (one === own || one.endsWith(`.${own}`));
}

/** The scripts of a page that another party serves and that the page names no hash of. A payment provider counts as another party here. */
export function looseScripts(pageUrl: string, html: string): PageScript[] {
  let target = "";
  try {
    target = new URL(pageUrl).host;
  } catch {
    return [];
  }
  return scriptsOf(pageUrl, html).filter((one) => (one.from === "other" || one.from === "provider") && !one.pinned && one.host !== undefined && !ofTarget(one.host, target));
}

/** Pages and scripts that one finding names. The numbers are never cut. */
export const MOST_NAMED = 10;
const first = (list: readonly string[]): string[] => [...list].sort().slice(0, MOST_NAMED);
const andMore = (list: readonly string[]): string[] => (list.length > MOST_NAMED ? [`and ${list.length - MOST_NAMED} more`] : []);

/**
 * What the pages that are no payment pages are reported for: one finding for each other party whose
 * scripts they load without a hash, at the origin of the target and with that party as its parameter,
 * so that it stays the same finding when a page more or less loads the script. `read`: how many pages
 * were read for it, payment pages or not.
 */
export function elsewhereDrafts(origin: string, hosts: readonly LooseHost[], read: number): ObservationDraft[] {
  const url = `${origin}/`;
  return [...hosts]
    .sort((a, b) => a.host.localeCompare(b.host))
    .map((one): ObservationDraft => {
      const [scripts, pages] = [first(one.scripts), first(one.pages)];
      return {
        tool: TOOL,
        toolSeverity: null,
        ruleId: ELSEWHERE_RULE,
        location: { kind: "url", value: url, method: "GET", param: one.host },
        fingerprint: fingerprint({ kind: "url", category: "config", ruleFamily: ELSEWHERE_RULE, url, method: "GET", param: one.host }),
        title: `${one.pages.length === 1 ? "A page loads" : `${one.pages.length} pages load`} ${one.scripts.length === 1 ? "a script" : `${one.scripts.length} scripts`} of ${one.host} that it can change unseen`,
        category: "config",
        cwe: "CWE-829",
        severity: "low",
        severityReasons: [
          `A script runs with everything the page can do: it reads what is shown and typed there, and acts as whoever is signed in. Whoever serves it, or somebody who took over ${one.host}, can change it, and the page names no hash that a browser would hold it to. None of these pages is a payment page, and it needs the other party to do it, so it is rated Low.`,
          NOT_RUN,
        ],
        confidence: "high",
        description: [
          `Of the ${read} page(s) that were read, ${one.pages.length} that ${one.pages.length === 1 ? "is no payment page loads" : "are no payment pages load"} ${one.scripts.length === 1 ? "a script" : "scripts"} from ${one.host} without a hash:\n${[...scripts.map((script) => `- ${script}`), ...andMore(one.scripts)].join("\n")}`,
          `The pages:\n${[...pages.map((page) => `- ${page}`), ...andMore(one.pages)].join("\n")}`,
          "This is one finding for the whole site and for this one party, however many pages load its scripts. A payment page that does the same is a finding of its own, rated higher.",
          NOT_RUN,
        ].join("\n\n"),
        remediation: "Serve the script from the application itself, or name its hash in an `integrity` attribute with `crossorigin`, so that a browser refuses a changed copy. A script that its party changes on purpose, such as a tag manager or an analytics loader, cannot be held to a hash: decide whether the page needs it, keep it off pages where a person signs in or types something private, and name the allowed hosts in the `script-src` of a Content-Security-Policy. Where that is decided, mark this finding as accepted with the reason.",
        references: ["https://cwe.mitre.org/data/definitions/829.html", "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"],
        evidence: { kind: "text", text: [...pages.map((page) => `GET ${page}`), ...scripts.map((script) => `<script src="${script}"> without integrity`)].join("\n") },
      };
    });
}

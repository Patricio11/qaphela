import type { Answer } from "@/lib/engine/access";
import { routeTemplate } from "@/lib/engine/fingerprint";
import { elsewhereDrafts, type LooseHost, looseScripts, paymentDrafts, type PaymentPage, paymentSigns, scriptsOf, shortHash } from "@/lib/engine/payment-page";
import type { ObservationDraft } from "@/lib/engine/types";

/**
 * Find the payment pages among what the crawl reached and list their scripts (lib/engine/payment-page.ts).
 * Reads only: every page that counts is asked for twice, so that a script in the page that differs on
 * every load is known as such, and every script that the target serves itself is asked for once, so
 * that the next scan can say whether it changed. A script that another party serves is not asked for:
 * it is outside the scope, and the scan goes nowhere else.
 *
 * A page that was read and is no payment page is not asked for again: the scripts of another party
 * that its HTML names without a hash are counted by party, for one finding each for the whole site.
 */

/** Pages that are read to see whether they are payment pages. */
export const MOST_PAGES = 40;
/** Payment pages that are listed. Many addresses of one route (`/pay/{id}`) are one page. */
export const MOST_LISTED = 12;
/** Scripts of the target itself that are read for their hash. */
export const MOST_SCRIPTS = 60;

export interface PaymentInput {
  /** HTML pages that the crawl reached inside the scope, with who reached each. */
  reached: readonly { url: string; by: string | null }[];
  ask: (as: string | null, url: string) => Promise<Answer>;
  /** The payment pages of the scan before. Null: no scan before listed any. */
  previous: readonly PaymentPage[] | null;
  local: boolean;
}

export interface PaymentResult {
  drafts: ObservationDraft[];
  pages: PaymentPage[];
  /** The other parties whose scripts pages that are no payment pages load without a hash. */
  loose: (LooseHost & { origin: string })[];
  /** Pages that were read, and requests that were sent. */
  read: number;
  requests: number;
  notes: string[];
}

const PAY_ADDRESS = /(?:^|\/)(?:checkout|payment|payments|pay|billing|donate|donation|cart|order|orders|subscribe|upgrade)(?:\/|$)/i;
const ok = (answer: Answer) => !answer.blocked && answer.status >= 200 && answer.status < 300;
const isHtml = (answer: Answer) => /html/i.test(answer.contentType) || /^\s*<(?:!doctype|html)\b/i.test(answer.body);
const plain = (url: string): string => {
  const at = new URL(url);
  return `${at.origin}${at.pathname}`;
};

export async function checkPaymentPages(input: PaymentInput): Promise<PaymentResult> {
  const notes: string[] = [];
  // One address of a route, as a visitor where a visitor reached it. Addresses that name a payment come first.
  // Of two addresses of one route the first by its text is taken, so that the order of the crawl does not decide
  // which of them a finding names from one scan to the next.
  const routes = new Map<string, { url: string; by: string | null }>();
  for (const one of [...input.reached].sort((a, b) => Number(a.by !== null) - Number(b.by !== null) || (a.url < b.url ? -1 : a.url > b.url ? 1 : 0))) {
    let key = "";
    try {
      key = `${new URL(one.url).origin}${routeTemplate(one.url)}`;
    } catch {
      continue;
    }
    if (!routes.has(key)) routes.set(key, { url: plain(one.url), by: one.by });
  }
  const named = (url: string) => PAY_ADDRESS.test(new URL(url).pathname);
  const candidates = [...routes.values()].sort((a, b) => Number(named(b.url)) - Number(named(a.url)));
  if (candidates.length > MOST_PAGES) notes.push(`The crawl reached ${candidates.length} pages. The first ${MOST_PAGES} were read for the signs of a payment page, those whose address names a payment first. The others were not looked at.`);

  let requests = 0;
  let read = 0;
  const pages: PaymentPage[] = [];
  const drafts: ObservationDraft[] = [];
  const hashes = new Map<string, string | null>();
  // By the origin of the page and the party: a scope can hold more than one origin, and a finding stands at one.
  const loose = new Map<string, { origin: string; host: string; scripts: Set<string>; pages: Set<string> }>();
  for (const candidate of candidates.slice(0, MOST_PAGES)) {
    requests++;
    const first = await input.ask(candidate.by, candidate.url);
    if (!ok(first) || !isHtml(first)) continue;
    read++;
    const signs = paymentSigns(candidate.url, first.body);
    if (signs.why.length === 0) {
      for (const script of looseScripts(candidate.url, first.body)) {
        if (script.host === undefined || script.src === null) continue;
        const origin = new URL(candidate.url).origin;
        const host = loose.get(`${origin} ${script.host}`) ?? { origin, host: script.host, scripts: new Set<string>(), pages: new Set<string>() };
        host.scripts.add(script.src);
        host.pages.add(candidate.url);
        loose.set(`${origin} ${script.host}`, host);
      }
      continue;
    }
    if (pages.length >= MOST_LISTED) {
      notes.push(`More than ${MOST_LISTED} payment pages were found. ${candidate.url} and what came after it are not listed.`);
      break;
    }
    const scripts = scriptsOf(candidate.url, first.body);
    // Asked for again: a script in the page that is not there the second time says something else on every load.
    requests++;
    const second = await input.ask(candidate.by, candidate.url);
    if (ok(second)) {
      const again = new Set(scriptsOf(candidate.url, second.body).flatMap((one) => (one.from === "inline" && one.hash ? [one.hash] : [])));
      for (const script of scripts) if (script.from === "inline" && script.hash && !again.has(script.hash)) script.unsteady = true;
    }
    for (const script of scripts) {
      if (script.from !== "own" || script.src === null) continue;
      if (!hashes.has(script.src)) {
        if (hashes.size >= MOST_SCRIPTS) {
          if (!notes.some((note) => note.startsWith("More scripts"))) notes.push(`More scripts of the target than ${MOST_SCRIPTS} stand on its payment pages. The others were listed and not read, so a change of what they say would not be seen.`);
          continue;
        }
        requests++;
        const got = await input.ask(candidate.by, script.src);
        hashes.set(script.src, ok(got) ? shortHash(got.body) : null);
        if (!ok(got)) notes.push(`${script.src} could not be read (${got.blocked ?? `status ${got.status}`}), so a change of what it says would not be seen.`);
      }
      script.hash = hashes.get(script.src) ?? null;
    }
    const page: PaymentPage = { url: candidate.url, as: candidate.by, why: signs.why, cardFields: signs.cardFields, scripts, frames: signs.frames };
    pages.push(page);
    const route = routeTemplate(page.url);
    const before = input.previous?.find((one) => one.as === page.as && routeTemplate(one.url) === route) ?? null;
    drafts.push(...paymentDrafts({ page, html: first.body, before, local: input.local }));
  }
  const hosts = [...loose.values()].map((one) => ({ origin: one.origin, host: one.host, scripts: [...one.scripts].sort(), pages: [...one.pages].sort() }));
  for (const origin of [...new Set(hosts.map((one) => one.origin))].sort()) drafts.push(...elsewhereDrafts(origin, hosts.filter((one) => one.origin === origin), read));
  return { drafts, pages, loose: hosts, read, requests, notes };
}

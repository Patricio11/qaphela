import { describe, expect, it } from "vitest";
import type { Answer } from "@/lib/engine/access";
import { HANDED_THE_CRAWL } from "@/lib/engine/diff";
import { foundLines } from "@/lib/engine/impact";
import { CHANGED_RULE, ELSEWHERE_RULE, elsewhereDrafts, looseScripts, MOST_NAMED, ofTarget, type PageScript, paymentDrafts, type PaymentPage, paymentSigns, PLAIN_RULE, plainForms, providerOf, sayScript, scriptChanges, scriptsOf, shortHash, UNPINNED_RULE } from "@/lib/engine/payment-page";
import { RETESTED_ALONE } from "@/lib/engine/retest";
import { type Reported, sameWeakness } from "@/lib/engine/same-weakness";
import { checkPaymentPages, MOST_LISTED, MOST_PAGES } from "@/lib/runners/payment";
import { SENDS_NOTHING } from "@/lib/scan/budget";
import { planFor } from "@/lib/scan/plan";
import { NEW_HOST, OTHER_HOST, pagesOf, PLANTED_PAYMENT } from "../fixtures/payment-app.mjs";

/**
 * The scripts of a payment page (lib/engine/payment-page.ts, lib/runners/payment.ts). The reading of
 * a page is pure. The last part hands the planted shop to the runner the way a scan does, and wants
 * exactly the planted answers.
 */

const ORIGIN = "http://shop.test";
const html = (path: string, mode: "first" | "released" = "first") => pagesOf(mode)[path]?.[1] ?? "";

describe("the scripts of a page", () => {
  const scripts = scriptsOf(`${ORIGIN}/checkout`, html("/checkout"));

  it("are listed in the order of the page, each with who serves it and whether the page names its hash", () => {
    expect(scripts.map((one) => [one.from, one.src, one.pinned])).toEqual([
      ["own", `${ORIGIN}/static/checkout.js`, false],
      ["provider", "https://js.stripe.com/v3/", false],
      ["other", `https://${OTHER_HOST}/tag.js`, false],
      ["inline", null, false],
      ["inline", null, false],
    ]);
    expect(scripts[1]).toMatchObject({ provider: "Stripe", host: "js.stripe.com" });
    expect(scripts[2]).toMatchObject({ host: OTHER_HOST });
    expect(scripts[3]?.hash).toBe(shortHash('window.shop = { currency: "ZAR" };'));
  });

  it("leave out a script in a comment, data that no browser runs, and an empty tag", () => {
    expect(scripts.some((one) => one.src?.includes("commented.example"))).toBe(false);
    expect(scriptsOf(ORIGIN, '<script type="application/ld+json">{"a":1}</script><script></script><script type="module" src="/m.js"></script>').map((one) => one.src)).toEqual([`${ORIGIN}/m.js`]);
  });

  it("know a hash only in the form a browser holds a script to, and list one address once", () => {
    const got = scriptsOf(ORIGIN, '<script src="https://a.example/x.js" integrity="sha384-abc"></script><script src="https://a.example/y.js" integrity="md5-abc"></script><script src=https://a.example/x.js?again></script>');
    expect(got.map((one) => [one.src, one.pinned])).toEqual([["https://a.example/x.js", true], ["https://a.example/y.js", false]]);
  });

  it("are said in words, with whether somebody can change each unseen", () => {
    expect(sayScript(scripts[2] as PageScript)).toBe(`https://${OTHER_HOST}/tag.js: ${OTHER_HOST} serves it, and the page names no hash of it, so whoever serves it can change it and no browser would notice`);
    expect(sayScript(scripts[1] as PageScript)).toBe("https://js.stripe.com/v3/: Stripe serves it");
    expect(sayScript(scripts[0] as PageScript)).toBe(`${ORIGIN}/static/checkout.js: the target serves it itself`);
    expect(sayScript({ src: null, from: "inline", pinned: false, hash: "x", unsteady: true })).toBe("written in the page, and different on every load");
  });
});

describe("what counts as a payment page", () => {
  it("a card field, or a script, a frame or a form of a payment provider", () => {
    expect(paymentSigns(`${ORIGIN}/checkout`, html("/checkout"))).toEqual({ why: ["The page has a field for a card number or its security code.", "The page loads a script of Stripe."], cardFields: true, frames: [] });
    expect(paymentSigns(`${ORIGIN}/checkout-safe`, html("/checkout-safe"))).toEqual({ why: ["The page shows a frame of Stripe."], cardFields: false, frames: ["Stripe"] });
    expect(paymentSigns(`${ORIGIN}/buy`, '<form action="https://www.payfast.co.za/eng/process" method="post"></form>').why).toEqual(["A form of the page sends to PayFast."]);
    for (const field of ['<input name="cardNumber">', '<input name="billing[card_number]">', '<input name="paymentCardNumber">', '<input id="cc-num">', '<input type="text" name="cvv">', '<input autocomplete=cc-exp>']) expect(paymentSigns(`${ORIGIN}/x`, field).cardFields, field).toBe(true);
  });

  it("an address that names a payment counts only with a form on the page, and says that it is the address", () => {
    expect(paymentSigns(`${ORIGIN}/pay/1001`, html("/pay/1001")).why).toEqual(["Its address names a payment, and the page has a form."]);
    expect(paymentSigns(`${ORIGIN}/pay/about`, "<h1>How to pay</h1>").why).toEqual([]);
    expect(paymentSigns(`${ORIGIN}/display`, "<form></form>").why).toEqual([]);
  });

  it("no other page does: a loose script, a field for a name, a word in a comment", () => {
    expect(paymentSigns(`${ORIGIN}/about`, html("/about")).why).toEqual([]);
    expect(paymentSigns(`${ORIGIN}/x`, '<input name="discard_number"><input name="username"><!-- <input name="card_number"> -->').why).toEqual([]);
  });

  it("knows a provider by its host and never by a part of another host", () => {
    expect(providerOf("js.stripe.com")).toBe("Stripe");
    expect(providerOf("www.paypalobjects.com")).toBe("PayPal");
    expect(providerOf("services.callpay.com")).toBe("Callpay");
    expect(providerOf("notstripe.com")).toBeNull();
    expect(providerOf("stripe.com.evil.example")).toBeNull();
  });
});

describe("what a payment page is reported for", () => {
  const pageOf = (path: string, over: Partial<PaymentPage> = {}): PaymentPage => {
    const url = `${ORIGIN}${path}`;
    const signs = paymentSigns(url, html(path));
    return { url, as: null, why: signs.why, cardFields: signs.cardFields, scripts: scriptsOf(url, html(path)), frames: signs.frames, ...over };
  };

  it("a script of another party without a hash: Medium where a card is typed on the page, Low where it is not", () => {
    const [draft] = paymentDrafts({ page: pageOf("/checkout", { url: "https://shop.test/checkout" }), html: html("/checkout"), before: null, local: false });
    expect(draft).toMatchObject({ tool: "payment-pages", ruleId: UNPINNED_RULE, severity: "medium", confidence: "high", cwe: "CWE-829", category: "config", title: "A payment page loads a script that another party can change unseen" });
    expect(draft?.description).toContain(`- https://${OTHER_HOST}/tag.js: ${OTHER_HOST} serves it, and the page names no hash of it`);
    // The provider's script and the target's own are not in it.
    expect(draft?.description).not.toContain("js.stripe.com");
    const low = paymentDrafts({ page: pageOf("/pay/1001", { url: "https://shop.test/pay/1001" }), html: html("/pay/1001"), before: null, local: false });
    expect(low.map((one) => [one.ruleId, one.severity, one.confidence])).toEqual([[UNPINNED_RULE, "low", "low"]]);
  });

  it("nothing where the script of the other party has a hash and the page is encrypted", () => {
    expect(paymentDrafts({ page: pageOf("/checkout-safe", { url: "https://shop.test/checkout-safe" }), html: html("/checkout-safe"), before: null, local: false })).toEqual([]);
  });

  it("a page or a form without encryption: High, and Info on a local address", () => {
    const plain = paymentDrafts({ page: pageOf("/checkout-safe"), html: html("/checkout-safe"), before: null, local: false });
    expect(plain.map((one) => [one.ruleId, one.severity, one.cwe, one.title])).toEqual([[PLAIN_RULE, "high", "CWE-319", "A payment page is served without encryption"]]);
    expect(paymentDrafts({ page: pageOf("/checkout-safe"), html: html("/checkout-safe"), before: null, local: true })[0]).toMatchObject({ severity: "info" });
    const form = '<input name="card_number"><form action="http://pay.shop.test/charge"></form>';
    expect(plainForms("https://shop.test/checkout", form)).toEqual(["http://pay.shop.test/charge"]);
    const sent = paymentDrafts({ page: { url: "https://shop.test/checkout", as: null, why: ["The page has a field for a card number or its security code."], cardFields: true, scripts: [], frames: [] }, html: form, before: null, local: false });
    expect(sent.map((one) => [one.ruleId, one.title])).toEqual([[PLAIN_RULE, "A form of a payment page sends without encryption"]]);
  });

  it("the finding of a page stays the same one when its scripts change", () => {
    const first = paymentDrafts({ page: pageOf("/checkout"), html: html("/checkout"), before: null, local: true });
    const later = paymentDrafts({ page: { ...pageOf("/checkout"), scripts: scriptsOf(`${ORIGIN}/checkout`, html("/checkout", "released")) }, html: html("/checkout", "released"), before: null, local: true });
    expect(later.map((one) => one.fingerprint)).toEqual(first.map((one) => one.fingerprint));
    expect(new Set(first.map((one) => one.fingerprint)).size).toBe(first.length);
  });
});

describe("what changed since the scan before", () => {
  const own = (hash: string | null): PageScript => ({ src: `${ORIGIN}/a.js`, from: "own", pinned: false, hash });
  const other: PageScript = { src: "https://x.example/t.js", from: "other", host: "x.example", pinned: false, hash: null };
  const inline = (hash: string, unsteady = false): PageScript => ({ src: null, from: "inline", pinned: false, hash, ...(unsteady ? { unsteady } : {}) });

  it("a new script, one that is gone, and one of the target that says something else", () => {
    expect(scriptChanges([own("1"), inline("a")], [own("2"), other]).map((one) => [one.what, one.script.src])).toEqual([["changed", `${ORIGIN}/a.js`], ["added", "https://x.example/t.js"], ["removed", null]]);
  });

  it("nothing where nothing changed, where a script could not be read once, or where a script in the page differs on every load", () => {
    expect(scriptChanges([own("1"), other, inline("a")], [inline("a"), other, own("1")])).toEqual([]);
    expect(scriptChanges([own(null)], [own("2")])).toEqual([]);
    expect(scriptChanges([own("1")], [own(null)])).toEqual([]);
    expect(scriptChanges([inline("t1", true)], [inline("t2", true)])).toEqual([]);
  });
});

/** The planted shop behind a function that answers as the proxy does. */
function shop(mode: "first" | "released" = "first") {
  const asked: string[] = [];
  const state = { mode };
  const ask = (as: string | null, url: string): Promise<Answer> => {
    asked.push(url);
    const at = new URL(url);
    if (at.origin !== ORIGIN) return Promise.resolve({ status: 0, contentType: "", body: "", blocked: "out of scope" });
    const found = pagesOf(state.mode)[at.pathname];
    return Promise.resolve(found ? { status: 200, contentType: found[0], body: found[1] } : { status: 404, contentType: "text/html", body: "" });
  };
  const reached = ["/", "/about", "/contact", "/checkout?step=1", "/checkout", "/checkout-safe", "/pay/1001", "/pay/1002"].map((path) => ({ url: `${ORIGIN}${path}`, by: null }));
  return { ask, asked, reached, set: (next: "first" | "released") => void (state.mode = next) };
}

describe("on the planted shop, asked the way a scan asks", () => {
  it("exactly the planted answers are reported, and only the payment pages are listed", async () => {
    const one = shop();
    const result = await checkPaymentPages({ reached: one.reached, ask: one.ask, previous: null, local: true });
    const said: typeof PLANTED_PAYMENT = result.drafts.map((draft) => ({ rule: draft.ruleId, path: new URL(draft.location.value).pathname, severity: draft.severity, confidence: draft.confidence }));
    const sort = (list: typeof said) => [...list].sort((a, b) => `${a.path} ${a.rule}`.localeCompare(`${b.path} ${b.rule}`));
    expect(sort(said)).toEqual(sort(PLANTED_PAYMENT));
    expect(result.pages.map((page) => page.url).sort()).toEqual([`${ORIGIN}/checkout`, `${ORIGIN}/checkout-safe`, `${ORIGIN}/pay/1001`]);
    expect(result.read).toBe(6);
  });

  it("a script of another party without a hash on a page that is no payment page is one finding for the site and that party", async () => {
    const one = shop();
    const result = await checkPaymentPages({ reached: one.reached, ask: one.ask, previous: null, local: true });
    const [found, ...others] = result.drafts.filter((draft) => draft.ruleId === ELSEWHERE_RULE);
    expect(others).toEqual([]);
    expect(found).toMatchObject({ severity: "low", confidence: "high", category: "config", cwe: "CWE-829", location: { kind: "url", value: `${ORIGIN}/`, method: "GET", param: OTHER_HOST } });
    expect(found?.title).toBe(`A page loads a script of ${OTHER_HOST} that it can change unseen`);
    // The page with a hash, the page with a host of the shop's own, and the payment pages are not in it.
    expect(found?.evidence).toEqual({ kind: "text", text: `GET ${ORIGIN}/about\n<script src="https://${OTHER_HOST}/tag.js"> without integrity` });
    expect(result.loose).toEqual([{ origin: ORIGIN, host: OTHER_HOST, scripts: [`https://${OTHER_HOST}/tag.js`], pages: [`${ORIGIN}/about`] }]);
    // The page that is no payment page is still asked for once, and the script of the other party never.
    expect(one.asked.filter((url) => url === `${ORIGIN}/about`)).toHaveLength(1);
    expect(one.asked.filter((url) => url === `${ORIGIN}/contact`)).toHaveLength(1);
  });

  it("only the target is asked: each payment page twice, each of its own scripts once, and no other party", async () => {
    const one = shop();
    const result = await checkPaymentPages({ reached: one.reached, ask: one.ask, previous: null, local: true });
    expect(one.asked.every((url) => url.startsWith(ORIGIN))).toBe(true);
    expect(one.asked.filter((url) => url === `${ORIGIN}/checkout`)).toHaveLength(2);
    expect(one.asked.filter((url) => url === `${ORIGIN}/static/app.js`)).toHaveLength(1);
    expect(one.asked.filter((url) => url === `${ORIGIN}/about`)).toHaveLength(1);
    expect(result.requests).toBe(one.asked.length);
  });

  it("the script that carries a token is known as one that differs on every load, and the script of the target has a hash", async () => {
    const one = shop();
    const { pages } = await checkPaymentPages({ reached: one.reached, ask: one.ask, previous: null, local: true });
    const checkout = pages.find((page) => page.url.endsWith("/checkout"));
    expect(checkout?.scripts.filter((script) => script.from === "inline").map((script) => script.unsteady ?? false)).toEqual([false, true]);
    expect(checkout?.scripts[0]).toMatchObject({ from: "own", hash: shortHash('document.title = "Checkout";\n') });
  });

  it("a second scan of the same shop reports no change, and after a release it reports what changed, once", async () => {
    const one = shop();
    const first = await checkPaymentPages({ reached: one.reached, ask: one.ask, previous: null, local: true });
    const same = await checkPaymentPages({ reached: one.reached, ask: one.ask, previous: first.pages, local: true });
    expect(same.drafts.filter((draft) => draft.ruleId === CHANGED_RULE)).toEqual([]);
    one.set("released");
    const later = await checkPaymentPages({ reached: one.reached, ask: one.ask, previous: first.pages, local: true });
    const changed = later.drafts.filter((draft) => draft.ruleId === CHANGED_RULE);
    expect(changed.map((draft) => [new URL(draft.location.value).pathname, draft.severity, draft.cwe])).toEqual([["/checkout", "info", null]]);
    expect(changed[0]?.description).toContain(`New since the scan before:\n- https://${NEW_HOST}/pixel.js: ${NEW_HOST} serves it, and the page names no hash of it`);
    expect(changed[0]?.description).toContain(`Says something else than at the scan before:\n- ${ORIGIN}/static/checkout.js: the target serves it itself`);
    expect(changed[0]?.description).not.toContain("No longer on the page");
    // The new script is also in the finding for scripts without a hash, which is the same finding as before.
    const loose = later.drafts.find((draft) => draft.ruleId === UNPINNED_RULE && draft.location.value.endsWith("/checkout"));
    expect(loose?.title).toBe("A payment page loads 2 scripts that another party can change unseen");
    expect(loose?.fingerprint).toBe(first.drafts.find((draft) => draft.ruleId === UNPINNED_RULE && draft.location.value.endsWith("/checkout"))?.fingerprint);
  });

  it("reads no more pages than its limit, the ones whose address names a payment first, and says what it left", async () => {
    const one = shop();
    const many = [...Array.from({ length: MOST_PAGES + 5 }, (_, at) => ({ url: `${ORIGIN}/a${at}/x`, by: null })), ...one.reached];
    const result = await checkPaymentPages({ reached: many, ask: one.ask, previous: null, local: true });
    expect(result.pages.map((page) => page.url)).toEqual(expect.arrayContaining([`${ORIGIN}/checkout`, `${ORIGIN}/pay/1001`]));
    expect(result.notes[0]).toContain(`The first ${MOST_PAGES} were read`);
    expect(MOST_LISTED).toBeGreaterThan(3);
  });

  it("a page that only a signed-in person reached is read as that person", async () => {
    const as: (string | null)[] = [];
    const one = shop();
    await checkPaymentPages({ reached: [{ url: `${ORIGIN}/checkout`, by: "Member" }], ask: (who, url) => (as.push(who), one.ask(who, url)), previous: null, local: true });
    expect(new Set(as)).toEqual(new Set(["Member"]));
  });
});

describe("a script of another party on pages that are no payment pages", () => {
  const TAG = "https://cdn.other.example/tag.js";
  const loads = (attributes = "") => `<p>News</p><script src="${TAG}"${attributes}></script>`;

  it("counts without a hash, and not with one, from the target, or from a host under the target's name", () => {
    expect(looseScripts(`${ORIGIN}/news`, loads()).map((one) => one.src)).toEqual([TAG]);
    expect(looseScripts(`${ORIGIN}/news`, loads(' integrity="sha384-abc" crossorigin="anonymous"'))).toEqual([]);
    expect(looseScripts(`${ORIGIN}/news`, '<script src="/static/app.js"></script><script>var a = 1;</script>')).toEqual([]);
    expect(looseScripts("https://www.shop.test/news", '<script src="https://static.shop.test/app.js"></script><script src="https://shop.test.evil.example/app.js"></script>').map((one) => one.host)).toEqual(["shop.test.evil.example"]);
    expect([ofTarget("static.shop.test", "www.shop.test"), ofTarget("shop.test", "shop.test:8443"), ofTarget("notshop.test", "shop.test"), ofTarget("cdn.example", "shop.test")]).toEqual([true, true, false, false]);
  });

  it("is one finding for a party however many pages load its scripts, and it stays the same finding when they change", () => {
    const pages = Array.from({ length: 200 }, (_, at) => `${ORIGIN}/news/${at}`);
    const [many, ...rest] = elsewhereDrafts(ORIGIN, [{ host: "cdn.other.example", scripts: [TAG, "https://cdn.other.example/b.js"], pages }], 240);
    expect(rest).toEqual([]);
    expect(many?.title).toBe("200 pages load 2 scripts of cdn.other.example that it can change unseen");
    expect(many?.description).toContain("Of the 240 page(s) that were read, 200 that are no payment pages load scripts from cdn.other.example without a hash");
    expect(many?.description).toContain(`and ${200 - MOST_NAMED} more`);
    expect(many?.evidence.kind === "text" ? many.evidence.text.split("\n").filter((line) => line.startsWith("GET ")) : []).toHaveLength(MOST_NAMED);
    const [fewer] = elsewhereDrafts(ORIGIN, [{ host: "cdn.other.example", scripts: [TAG], pages: pages.slice(0, 3) }], 40);
    expect(fewer?.fingerprint).toBe(many?.fingerprint);
  });

  it("two parties are two findings, in the same order every time", () => {
    const hosts = [{ host: "b.example", scripts: ["https://b.example/x.js"], pages: [`${ORIGIN}/a`] }, { host: "a.example", scripts: ["https://a.example/x.js"], pages: [`${ORIGIN}/a`] }];
    const drafts = elsewhereDrafts(ORIGIN, hosts, 1);
    expect(drafts.map((draft) => draft.location.kind === "url" && draft.location.param)).toEqual(["a.example", "b.example"]);
    expect(new Set(drafts.map((draft) => draft.fingerprint)).size).toBe(2);
    expect(elsewhereDrafts(ORIGIN, [], 5)).toEqual([]);
  });

  it("a payment page is left to its own rule, also where it loads the same script", async () => {
    const one = shop();
    const result = await checkPaymentPages({ reached: one.reached.filter((page) => !page.url.endsWith("/about")), ask: one.ask, previous: null, local: true });
    expect(result.drafts.filter((draft) => draft.ruleId === ELSEWHERE_RULE)).toEqual([]);
    expect(result.drafts.filter((draft) => draft.ruleId === UNPINNED_RULE).length).toBe(2);
  });

  it("ZAP's finding of the same on any page stands behind ours, and two parties never stand behind each other", () => {
    const ours = (id: string, host: string): Reported => ({ id, location: { kind: "url", value: `${ORIGIN}/`, method: "GET", param: host }, rules: [{ tool: "payment-pages", ruleId: ELSEWHERE_RULE }], createdAt: 1, lastSeenAt: 1 });
    const zap: Reported = { id: "zap", location: { kind: "url", value: `${ORIGIN}/about`, method: "GET" }, rules: [{ tool: "zap", ruleId: "zap:90003" }], createdAt: 1, lastSeenAt: 1 };
    expect(sameWeakness([ours("a", "a.example"), ours("b", "b.example"), zap]).map((one) => [one.findingId, one.leaderId, one.weakness])).toEqual([["zap", "a", "script-not-pinned-elsewhere"], ["zap", "b", "script-not-pinned-elsewhere"]]);
    // Without a finding of ours, ZAP's findings of two pages stay two.
    expect(sameWeakness([zap, { ...zap, id: "zap-2", location: { kind: "url", value: `${ORIGIN}/contact`, method: "GET" } }])).toEqual([]);
  });

  it("says how it was found in its own words", () => {
    const said = foundLines([{ tool: "payment-pages", ruleId: ELSEWHERE_RULE, identity: null }] as Parameters<typeof foundLines>[0], { verification: "unverified" }).join(" ");
    expect(said).toContain("listed the scripts of other parties that a page names no hash of");
    expect(said).not.toContain("payment pages that the crawl reached, twice");
  });
});

describe("beside what ZAP says of the same page", () => {
  const at = (id: string, tool: string, ruleId: string, url: string): Reported => ({ id, location: { kind: "url", value: url, method: "GET" }, rules: [{ tool, ruleId }], createdAt: 1, lastSeenAt: 1 });

  it("ZAP's finding of a script without a hash stands behind ours on the same page, and on another page it stands alone", () => {
    const ours = at("ours", "payment-pages", UNPINNED_RULE, `${ORIGIN}/checkout`);
    const joined = sameWeakness([ours, at("zap", "zap", "zap:90003", `${ORIGIN}/checkout`), at("elsewhere", "zap", "zap:90003", `${ORIGIN}/about`)]);
    expect(joined.map((one) => [one.findingId, one.leaderId, one.weakness])).toEqual([["zap", "ours", "script-not-pinned"]]);
  });
});

describe("where the step stands", () => {
  it("it runs on Standard and Deep after the checks of the setup, sends reads, and is retested alone", () => {
    expect(planFor("recon").map((one) => one.tool)).not.toContain("payment-pages");
    for (const profile of ["standard", "deep"] as const) {
      const plan = planFor(profile).map((one) => one.tool);
      expect(plan.indexOf("payment-pages")).toBe(plan.indexOf("config") + 1);
    }
    expect(SENDS_NOTHING.has("payment-pages")).toBe(false);
    expect(RETESTED_ALONE).toContain("payment-pages");
    expect(HANDED_THE_CRAWL).toContain("payment-pages");
    expect(foundLines([{ tool: "payment-pages", ruleId: UNPINNED_RULE, identity: null }] as Parameters<typeof foundLines>[0], { verification: "unverified" }).join(" ")).toContain("read the HTML of the payment pages");
  });
});

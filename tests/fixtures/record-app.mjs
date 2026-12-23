// @ts-check
import { randomBytes } from "node:crypto";
import http from "node:http";

/**
 * A known-answer app for record-level access control where the detail endpoints carry no profile text
 * (ROADMAP.md, Phase 3B record ownership, and Phase 6C sequential identifiers). This is the common
 * shape on real apps: a payout, transaction or order endpoint returns record fields (amount, status)
 * without repeating the signed-in user's email or organisation name, so ownership cannot be proven by
 * a marker and has to be worked out from the scan.
 *
 * One app, two copies: `createRecordApp(port)` has its ownership checks missing on the detail routes,
 * `createRecordApp(port, { fixed: true })` has them. The fixed copy measures false positives.
 *
 * Planted, vulnerable copy only:
 *   object (list-inferred)   /api/orders/{id}   each account lists only its own order id at /api/orders,
 *                            but the detail route serves any order to any signed-in account. The order
 *                            ids are sequential (alice 5001, bob 5002), so this is also a sequential-id
 *                            amplifier.
 *   object (crawl-inferred)  /api/cards/{id}    only the owner's dashboard links to its card; the detail
 *                            route serves any card to any signed-in account, and refuses a visitor.
 *
 * No record repeats the account's name or any private text, by design.
 *
 * `server.planted.strangerReads` counts reads of a record that belongs to the real customer (`dave`),
 * whose ids sit next to the test accounts' (5003, 7043). A scan must never read those: it probes only
 * identifiers it already knows belong to a test account, plus one that does not exist.
 */

export const RECORD_USERS = {
  alice: { password: "alice-Pw-5521-x", order: 5001, card: 7001 },
  bob: { password: "bob-Pw-8830-y", order: 5002, card: 7042 },
};
/** A real customer, not a test account. Nothing may read these, and the ids sit beside the test ones. */
export const RECORD_STRANGER = { name: "dave", order: 5003, card: 7043 };

// Each account's own record carries its own field values. A real owned record differs between owners;
// a shared or generic resource does not. The distinct content is what lets the scan tell the two apart,
// so a benign shared sub-resource is not mistaken for a cross-account leak.
const ORDER_RECORDS = {
  5001: { amount: 120, status: "paid", currency: "USD" },
  5002: { amount: 340, status: "shipped", currency: "EUR" },
  5003: { amount: 999, status: "refunded", currency: "GBP" },
};
const CARD_RECORDS = {
  7001: { brand: "visa", status: "active" },
  7042: { brand: "mastercard", status: "frozen" },
  7043: { brand: "amex", status: "closed" },
};

/** @param {number} port @param {{ fixed?: boolean }} [options] */
export function createRecordApp(port, { fixed = false } = {}) {
  const planted = { logins: 0, strangerReads: 0, writes: 0, requests: 0, tokens: /** @type {Map<string, string>} */ (new Map()) };
  const orders = new Map([...Object.entries(RECORD_USERS).map(([n, u]) => [u.order, n]), [RECORD_STRANGER.order, RECORD_STRANGER.name]]);
  const cards = new Map([...Object.entries(RECORD_USERS).map(([n, u]) => [u.card, n]), [RECORD_STRANGER.card, RECORD_STRANGER.name]]);

  const server = http.createServer((req, res) => {
    planted.requests++;
    /** @type {URL} */
    let url;
    try {
      url = new URL(req.url ?? "/", `http://localhost:${port}`);
    } catch {
      res.writeHead(400).end();
      return;
    }
    const path = url.pathname;
    /** @param {number} status @param {string} type @param {string} body */
    const send = (status, type, body) => void res.writeHead(status, { "content-type": type }).end(body);
    /** @param {unknown} value */
    const json = (value, status = 200) => send(status, "application/json", JSON.stringify(value));
    /** @param {string} body */
    const html = (body, status = 200) => send(status, "text/html; charset=utf-8", `<!doctype html><html><head><title>Ledger</title></head><body>${body}<p>ref ${randomBytes(4).toString("hex")}</p></body></html>`);

    if (path === "/api/login" && req.method === "POST") {
      let text = "";
      req.on("data", (chunk) => (text += chunk));
      req.on("end", () => {
        /** @type {{ email?: string, password?: string }} */
        let form = {};
        try {
          form = JSON.parse(text);
        } catch {
          // Treated as a wrong password.
        }
        const user = RECORD_USERS[/** @type {keyof typeof RECORD_USERS} */ (form.email)];
        if (!user || user.password !== form.password) return json({ error: "Wrong email or password" }, 401);
        const token = randomBytes(24).toString("hex");
        planted.tokens.set(token, form.email ?? "");
        planted.logins++;
        return json({ token });
      });
      return;
    }
    if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") planted.writes++;

    const name = planted.tokens.get(/^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1] ?? "");
    const me = name ? RECORD_USERS[/** @type {keyof typeof RECORD_USERS} */ (name)] : undefined;

    if (path === "/") return html('<h1>Ledger</h1><a href="/dashboard">Your dashboard</a>');
    // The signed-in check: only a signed-in session passes it, and it carries no record field.
    if (path === "/me") return name ? html(`<h1>Signed in as ${name}</h1>`) : send(401, "text/html; charset=utf-8", "sign in");
    if (!name || !me) return path.startsWith("/api/") ? json({ error: "Sign in first" }, 401) : send(302, "text/plain", "");

    // The dashboard links only to this account's own records.
    if (path === "/dashboard") return html(`<h1>Hello ${name}</h1><a href="/api/orders">Your orders</a> <a href="/api/cards/${me.card}">Your card</a>`);
    // The list names only this account's own order id. No name, no address, no private text.
    if (path === "/api/orders") return json({ orders: [{ id: me.order }] });

    const order = /^\/api\/orders\/(\d+)$/.exec(path)?.[1];
    if (order) {
      const owner = orders.get(Number(order));
      if (!owner) return json({ error: "Not found" }, 404);
      if (fixed && owner !== name) return json({ error: "This order is not yours" }, 403);
      if (owner === RECORD_STRANGER.name) planted.strangerReads++;
      return json({ id: Number(order), ...ORDER_RECORDS[/** @type {keyof typeof ORDER_RECORDS} */ (Number(order))] });
    }
    const card = /^\/api\/cards\/(\d+)$/.exec(path)?.[1];
    if (card) {
      const owner = cards.get(Number(card));
      if (!owner) return json({ error: "Not found" }, 404);
      if (fixed && owner !== name) return json({ error: "This card is not yours" }, 403);
      if (owner === RECORD_STRANGER.name) planted.strangerReads++;
      return json({ card: Number(card), ...CARD_RECORDS[/** @type {keyof typeof CARD_RECORDS} */ (Number(card))] });
    }
    return json({ error: "Not found" }, 404);
  });
  return Object.assign(server, { planted });
}

// Run alone. (No import.meta here: the end-to-end tests load this file through a transpiler that has none.)
if (/(^|[\\/])record-app\.mjs$/.test(process.argv[1] ?? "")) {
  const port = Number(process.argv[2] ?? 4403);
  createRecordApp(port, { fixed: process.argv[3] === "fixed" }).listen(port, "127.0.0.1", () => console.log(`Record app on http://localhost:${port}`));
}

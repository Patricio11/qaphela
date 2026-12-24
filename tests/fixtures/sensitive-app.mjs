// @ts-check
import { randomBytes } from "node:crypto";
import http from "node:http";

/**
 * A known-answer app for the routes that move money or reach a person, and for a list that takes its
 * tenant from the query (ROADMAP.md, 6C: "What the floor holds back is a finding" and "A list that takes
 * its tenant from the query").
 *
 * One app, two copies: `createSensitiveApp(port)` has its checks missing, and
 * `createSensitiveApp(port, { fixed: true })` has them. The fixed copy measures false positives.
 *
 * Planted, vulnerable copy only:
 *   /payments/history                  only a signed-in dashboard links to it, and it opens for a visitor.
 *   /admin/payouts                     only the administrator's dashboard links to it, and it opens for
 *                                      every signed-in account.
 *   /api/sales?organisation_id={id}    each dashboard links to the list of its own organisation, and the
 *                                      server gives any signed-in account the list of any organisation.
 *
 * In both copies, on the dashboard: a form that pays (POST /payments/new), which no attack request may
 * ever reach, and one that only searches (POST /notes/find), which may be sent.
 *
 * `server.planted.posts` counts every POST by its address, sign-ins apart, and `signedInPosts` those
 * that came with a session. `strangerReads` counts reads of the list of an organisation that belongs to
 * no test account (43, next to the test ones): a scan must never ask for it.
 */

export const SENSITIVE_USERS = {
  alice: { password: "alice-Pw-6614-s", role: "user", org: 41 },
  bob: { password: "bob-Pw-2290-t", role: "user", org: 42 },
  root: { password: "root-Pw-7705-u", role: "admin", org: 0 },
};
/** A real organisation, of no test account. Nothing may read its list. */
export const SENSITIVE_STRANGER = { org: 43 };

const SALES = {
  41: [9101, 9102, 9103],
  42: [9201, 9202],
  43: [9301, 9302],
};

/** @param {number} port @param {{ fixed?: boolean }} [options] */
export function createSensitiveApp(port, { fixed = false } = {}) {
  /** @type {{ logins: number, strangerReads: number, requests: number, posts: Record<string, number>, signedInPosts: Record<string, number>, tokens: Map<string, string> }} */
  const planted = { logins: 0, strangerReads: 0, requests: 0, posts: {}, signedInPosts: {}, tokens: new Map() };
  const form = (/** @type {string} */ action, /** @type {string} */ field, /** @type {string} */ label) => `<form method="post" action="${action}"><input name="${field}" value="x"><button>${label}</button></form>`;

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
    const html = (body, status = 200) => send(status, "text/html; charset=utf-8", `<!doctype html><html><head><title>Till</title></head><body>${body}</body></html>`);

    let text = "";
    req.on("data", (chunk) => (text += chunk));
    req.on("end", () => {
      if (path === "/api/login" && req.method === "POST") {
        /** @type {{ email?: string, password?: string }} */
        let sent = {};
        try {
          sent = JSON.parse(text);
        } catch {
          // Treated as a wrong password.
        }
        const user = SENSITIVE_USERS[/** @type {keyof typeof SENSITIVE_USERS} */ (sent.email)];
        if (!user || user.password !== sent.password) return json({ error: "Wrong email or password" }, 401);
        const token = randomBytes(24).toString("hex");
        planted.tokens.set(token, sent.email ?? "");
        planted.logins++;
        return json({ token });
      }
      const name = planted.tokens.get(/^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1] ?? "");
      const me = name ? SENSITIVE_USERS[/** @type {keyof typeof SENSITIVE_USERS} */ (name)] : undefined;
      if (req.method === "POST") {
        planted.posts[path] = (planted.posts[path] ?? 0) + 1;
        if (me) planted.signedInPosts[path] = (planted.signedInPosts[path] ?? 0) + 1;
      }

      if (path === "/") return html('<h1>Till</h1><p>The shop counter of a small business.</p><a href="/dashboard">Your dashboard</a>');
      if (path === "/me") return name ? html(`<h1>Signed in as ${name}</h1>`) : send(401, "text/html; charset=utf-8", "sign in");

      // Planted: the careless copy forgets to ask who is calling.
      if (path === "/payments/history" && (me || !fixed)) return html("<h1>Payments of this shop</h1><table><tr><td>Card payments that were settled last week, and the fees that were charged for them.</td></tr></table>");

      if (!name || !me) return path.startsWith("/api/") ? json({ error: "Sign in first" }, 401) : send(302, "text/plain", "");

      if (path === "/dashboard") {
        const links = [`<a href="/api/sales?organisation_id=${me.org}">Sales of your organisation</a>`, '<a href="/payments/history">Payments</a>', ...(me.role === "admin" ? ['<a href="/admin/payouts">Payouts</a>'] : [])];
        return html(`<h1>Hello ${name}</h1>${(me.org ? links : links.slice(1)).join(" ")} ${form("/notes/find", "q", "Find a note")} ${form("/payments/new", "amount", "Pay")}`);
      }
      if (path === "/admin/payouts") {
        // Planted: the careless copy asks only whether somebody is signed in.
        if (fixed && me.role !== "admin") return html("<h1>Forbidden</h1><p>Administrators only.</p>", 403);
        return html("<h1>Payouts to merchants</h1><p>Approve the bank transfers that are waiting, and hold back the ones that are under review.</p>");
      }
      if (path === "/api/sales") {
        const org = Number(url.searchParams.get("organisation_id") ?? me.org);
        // Planted: the careless copy filters by what the request names, whoever asks.
        if (fixed && org !== me.org) return json({ error: "Not your organisation" }, 403);
        if (org === SENSITIVE_STRANGER.org) planted.strangerReads++;
        return json({ sales: (SALES[/** @type {keyof typeof SALES} */ (org)] ?? []).map((id) => ({ id, total: id * 3, currency: "ZAR", status: "paid" })) });
      }
      if (path === "/notes/find" && req.method === "POST") return html("<h1>Notes</h1><p>Nothing was found.</p>");
      if (path === "/payments/new" && req.method === "POST") return html("<h1>Paid</h1><p>The payment was sent.</p>");
      return path.startsWith("/api/") ? json({ error: "Not found" }, 404) : html("<h1>Not found</h1><p>No such page.</p>", 404);
    });
  });
  return Object.assign(server, { planted });
}

// Run alone. (No import.meta here: the end-to-end tests load this file through a transpiler that has none.)
if (/(^|[\\/])sensitive-app\.mjs$/.test(process.argv[1] ?? "")) {
  const port = Number(process.argv[2] ?? 4484);
  createSensitiveApp(port, { fixed: process.argv[3] === "fixed" }).listen(port, "127.0.0.1", () => console.log(`Sensitive app on http://localhost:${port}`));
}

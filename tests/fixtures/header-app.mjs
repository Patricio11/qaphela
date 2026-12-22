// @ts-check
import { createHmac, randomBytes } from "node:crypto";
import http from "node:http";

/**
 * One app in two copies (Phase 3C). The vulnerable copy believes request headers it should not, and
 * handles sessions badly. The fixed copy looks the same and does none of it: a scan must report nothing
 * of this kind there. A small cache stands in front of both, as a CDN would.
 *
 * Planted in the vulnerable copy:
 *   /                    builds its links from X-Forwarded-Host, and the cache does not know that header (cache poisoning)
 *   /                    builds its links from Host, which the cache does know                          (host header)
 *   /                    opens the address in X-Original-URL, behind the check of the real one           (bypass)
 *   /staff               opens for a Referer on the site itself, or for X-Forwarded-For: 127.0.0.1       (bypass)
 *   /api/me              lets any origin read it with credentials                                        (CORS)
 *   form sign-in         keeps the cookie from before, without HttpOnly; signing out ends nothing
 *   JSON sign-in         gives a token that never ends, and does not check its signature
 *
 * `search`: the app also has /search?q=, which puts `q` into the page as it came and gives a visitor a
 * session cookie at once. In the vulnerable copy a script in `q` runs and can read that cookie. With
 * the planted sign-out this is a path of three findings (Phase 5, attack paths).
 *
 * `pentest`: three more, after what a penetration test of a payment system reported in 2026. The vulnerable
 * copy names its machine in a header of every answer, takes the name and password of carol as HTTP Basic,
 * and links from the account page to /docs with a token in the address that opens it for anybody. The fixed
 * copy sends no such header, takes no Basic, and asks for the session before /docs.
 *
 * `language`: the account page links to two addresses that set the language, /site/setlanguage?lang= and
 * /lang/<code>. In the vulnerable copy either makes the session new and forgets who was signed in, so a plain
 * GET signs the account out. The fixed copy makes the session new too, and carries the signed-in user over.
 * `planted.languages` counts how often either was opened.
 *
 * `cacheIgnoresQuery`: the cache looks at the path alone. Then a test page could reach a visitor, and
 * the checks must notice and hold back.
 *
 * `server.planted` counts what matters to a test. `poisoned` is how often a visitor without a cache key
 * was given a page with a name that is not the site's.
 */

export const HEADER_USERS = { carol: "carol-Pw-5512-k", dave: "dave-Pw-9034-z" };

/** @param {number} port @param {{ fixed?: boolean, cacheIgnoresQuery?: boolean, search?: boolean, pentest?: boolean, language?: boolean }} [options] */
export function createHeaderApp(port, { fixed = false, cacheIgnoresQuery = false, search = false, pentest = false, language = false } = {}) {
  const key = randomBytes(32);
  const docsToken = `d0c${randomBytes(16).toString("hex")}`;
  const planted = { logins: 0, logouts: 0, poisoned: 0, languages: 0, writes: /** @type {string[]} */ ([]), secrets: /** @type {string[]} */ ([]), docsToken };
  const weak = pentest && !fixed;
  /** Planted: the name and the password in every request. @param {http.IncomingMessage} req */
  const basicUser = (req) => (weak && req.headers.authorization === `Basic ${Buffer.from(`carol:${HEADER_USERS.carol}`).toString("base64")}` ? "carol" : null);
  /** @type {Map<string, { user: string | null, csrf: string }>} */
  const sessions = new Map();
  /** @type {Map<string, { status: number, headers: Record<string, string>, body: string }>} */
  const cache = new Map();

  const b64 = (/** @type {object} */ value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const sign = (/** @type {string} */ text) => createHmac("sha256", key).update(text).digest("base64url");
  const newSession = (/** @type {string | null} */ user) => {
    const id = randomBytes(16).toString("hex");
    planted.secrets.push(id);
    sessions.set(id, { user, csrf: randomBytes(8).toString("hex") });
    return id;
  };
  const cookieFor = (/** @type {string} */ id) => (fixed ? `sid=${id}; Path=/; HttpOnly; SameSite=Lax` : `sid=${id}; Path=/`);

  /** @param {http.IncomingMessage} req */
  const tokenUser = (req) => {
    const token = /^Bearer (\S+)$/.exec(req.headers.authorization ?? "")?.[1];
    const [head = "", body = "", signature = ""] = (token ?? "").split(".");
    if (!body) return null;
    try {
      const claims = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
      // Planted: the vulnerable copy reads the token and checks nothing.
      if (!fixed) return String(claims.sub);
      const now = Date.now() / 1000; // eslint-disable-line no-restricted-syntax -- the app under test has its own clock
      return signature === sign(`${head}.${body}`) && claims.exp > now ? String(claims.sub) : null;
    } catch {
      return null;
    }
  };

  const server = http.createServer((req, res) => {
    /** @type {URL} */
    let asked;
    try {
      asked = new URL(req.url ?? "/", `http://localhost:${port}`);
    } catch {
      // Scanners send malformed request lines on purpose.
      return void res.writeHead(400, { "content-type": "text/plain" }).end("bad request");
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(req.method ?? "")) planted.writes.push(`${req.method} ${asked.pathname}`);
    const sid = /\bsid=([0-9a-f]+)/.exec(req.headers.cookie ?? "")?.[1] ?? "";
    const session = sessions.get(sid);
    const user = session?.user ?? tokenUser(req) ?? basicUser(req);
    const cacheKey = `${req.headers.host} ${cacheIgnoresQuery ? asked.pathname : asked.pathname + asked.search}`;

    /** @param {number} status @param {string} type @param {string} body @param {Record<string, string>} [extra] */
    const send = (status, type, body, extra = {}) => {
      /** @type {Record<string, string>} */
      const headers = { "content-type": type, ...extra };
      // Planted: which machine answered.
      if (weak) headers["x-server-hostname"] = "stgportalapp002euwest1";
      if (fixed) Object.assign(headers, { "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff" });
      // Only the front page is public and the same for everyone, so only that is kept.
      if (asked.pathname === "/" && status === 200 && !extra["set-cookie"]) cache.set(cacheKey, { status, headers, body });
      res.writeHead(status, headers).end(body);
    };
    const html = (/** @type {string} */ body, status = 200, /** @type {Record<string, string>} */ extra = {}) => send(status, "text/html; charset=utf-8", `<!doctype html><html><head><title>Harbour</title></head><body>${body}</body></html>`, extra);
    const json = (/** @type {unknown} */ body, status = 200, /** @type {Record<string, string>} */ extra = {}) => send(status, "application/json", JSON.stringify(body), extra);
    /** @param {(text: string) => void} then */
    const read = (then) => {
      let text = "";
      req.on("data", (chunk) => (text += chunk));
      req.on("end", () => then(text));
    };

    const kept = req.method === "GET" && asked.pathname === "/" ? cache.get(cacheKey) : undefined;
    if (kept) {
      if (!asked.searchParams.has("qaphela") && /\.invalid/.test(kept.body)) planted.poisoned++;
      return void res.writeHead(kept.status, { ...kept.headers, "x-cache": "HIT" }).end(kept.body);
    }

    // The check in front looks at the address on the request line.
    if (asked.pathname === "/vault" && !user) return html("<h1>Not for visitors</h1>", 403);
    const rewritten = fixed ? undefined : req.headers["x-original-url"];
    const path = typeof rewritten === "string" ? (rewritten.split("?")[0] ?? "/") : asked.pathname;

    if (language && (path === "/site/setlanguage" || /^\/lang\/[a-z]{2}$/.test(path))) {
      planted.languages++;
      // Both copies make the session new. Planted: the vulnerable one forgets who was signed in.
      sessions.delete(sid);
      const id = newSession(fixed ? (session?.user ?? null) : null);
      return send(302, "text/plain", "", { location: "/account", "set-cookie": cookieFor(id) });
    }

    switch (path) {
      case "/": {
        const forwarded = req.headers["x-forwarded-host"];
        const site = fixed ? `localhost:${port}` : String(forwarded ?? req.headers.host);
        return html(`<h1>Harbour</h1><a href="http://${site}/help">Help</a> <a href="/about">About</a> <a href="/login">Sign in</a>${search ? ' <a href="/search?q=tea">Search</a>' : ""}`);
      }
      case "/search": {
        if (!search) return html("<h1>Not found</h1>", 404);
        // Planted: what was asked for is put into the page as it came.
        const q = fixed ? (asked.searchParams.get("q") ?? "").replace(/[<>&"']/g, "") : (asked.searchParams.get("q") ?? "");
        return html(`<h1>Search</h1><p>Results for ${q}</p>`, 200, session ? {} : { "set-cookie": cookieFor(newSession(null)) });
      }
      case "/about":
        return html("<h1>About the harbour</h1><p>Ships come and go.</p>");
      case "/help":
        return html("<h1>Help</h1><p>Ask the harbour master.</p>");
      case "/vault":
        return html("<h1>Vault</h1><p>Gold, silver and the ledger of the season.</p>");
      case "/staff": {
        const trusted = !fixed && (req.headers["x-forwarded-for"] === "127.0.0.1" || String(req.headers.referer ?? "").startsWith(`http://localhost:${port}/`));
        return user || trusted ? html("<h1>Staff rota</h1><p>Monday Ines, Tuesday Olof, Wednesday Amara.</p>") : html("<h1>Please sign in first</h1>", 401);
      }
      case "/login": {
        if (req.method !== "POST") {
          const id = session ? sid : newSession(null);
          return html(`<h1>Sign in</h1><form method="post" action="/login"><input type="hidden" name="csrf" value="${sessions.get(id)?.csrf}"><input name="email"><input name="password" type="password"><button>Sign in</button></form>`, 200, { "set-cookie": cookieFor(id) });
        }
        return read((text) => {
          const form = new URLSearchParams(text);
          const name = form.get("email") ?? "";
          if (!session || form.get("csrf") !== session.csrf || HEADER_USERS.carol !== form.get("password") || name !== "carol") return html("<h1>Wrong email or password</h1>", 401);
          planted.logins++;
          let id = sid;
          if (fixed) {
            sessions.delete(sid);
            id = newSession(name);
          } else session.user = name; // Planted: the identifier stays.
          return send(302, "text/plain", "", { location: "/account", "set-cookie": cookieFor(id) });
        });
      }
      case "/account":
        if (!user) return send(302, "text/plain", "", { location: "/login" });
        return html(`<h1>Signed in as ${user}</h1><a href="/vault">Vault</a> <a href="/staff">Staff</a> <a href="/api/me">Data</a>${language ? ' <a href="/site/setlanguage?lang=fr">Fran&ccedil;ais</a> <a href="/lang/pt">Portugu&ecirc;s</a>' : ""}${pentest ? ` <a href="/docs${fixed ? "" : `?version=2&amp;viewtoken=${docsToken}`}">API documentation</a>` : ""}<form method="post" action="/leave"><input type="hidden" name="csrf" value="${session?.csrf ?? ""}"><button>Sign out</button></form>`);
      case "/docs": {
        if (!pentest) return html("<h1>Not found</h1>", 404);
        // Planted: the token in the address is all that is asked for.
        const allowed = fixed ? Boolean(user) : asked.searchParams.get("viewtoken") === docsToken;
        return allowed ? html("<h1>API documentation</h1><p>How to take a payment: POST /api/pay with the key of the merchant.</p>") : html("<h1>Not for you</h1>", 403);
      }
      case "/leave":
        if (req.method !== "POST") return html("<h1>Not found</h1>", 404);
        return read((text) => {
          if (session && new URLSearchParams(text).get("csrf") !== session.csrf) return html("<h1>Forbidden</h1>", 403);
          planted.logouts++;
          if (fixed) sessions.delete(sid); // Planted otherwise: only the browser forgets.
          return send(302, "text/plain", "", { location: "/", "set-cookie": "sid=; Path=/; Max-Age=0" });
        });
      case "/api/me": {
        const origin = req.headers.origin;
        const cors = !fixed && origin ? { "access-control-allow-origin": origin, "access-control-allow-credentials": "true" } : {};
        return user ? json({ name: user }, 200, /** @type {Record<string, string>} */ (cors)) : json({ error: "Sign in first" }, 401);
      }
      case "/api/login":
        return read((text) => {
          let sent = { email: "", password: "" };
          try {
            sent = JSON.parse(text);
          } catch {
            // Treated as a wrong password.
          }
          if (sent.email !== "dave" || sent.password !== HEADER_USERS.dave) return json({ error: "Wrong email or password" }, 401);
          planted.logins++;
          const now = Math.floor(Date.now() / 1000); // eslint-disable-line no-restricted-syntax -- the app under test has its own clock
          const text2 = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "dave", iat: now, ...(fixed ? { exp: now + 3600 } : {}) })}`;
          const token = `${text2}.${sign(text2)}`;
          planted.secrets.push(token);
          return json({ token });
        });
      default:
        return html("<h1>Not found</h1>", 404);
    }
  });
  return Object.assign(server, { planted });
}

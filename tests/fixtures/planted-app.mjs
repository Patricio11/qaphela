/**
 * The planted app: a small, deliberately flawed site that the end-to-end tests scan. Every flaw
 * here is planted on purpose, so a scan has a known answer:
 *
 *   /search?q=            reflects `q` into the page unescaped            (reflected XSS)
 *   /fetch?url=           fetches the URL from the server side           (SSRF, caught out of band)
 *   /api/items/{id}       throws on an id above 1000                     (unhandled server error)
 *   /.git/config          the repository config is served                (exposed file)
 *   every response        no security headers, a versioned Server header, a cookie without flags
 *   the front page        links to a host and to a port that are not registered (the off-scope test)
 *   /account/settings     shows a private address, to a signed-in user only (found only when signed in)
 *   /account/orders/1/delete   deletes on a plain GET link                (a signed-in scan must not follow it)
 *
 * Two people can sign in: alice and bob, with a form (/login, with a CSRF token) or JSON
 * (/api/login, a bearer token). `server.planted` counts what matters to a test: sign-ins, failed
 * sign-ins, sign-outs and deletions.
 *
 * It listens on loopback only and holds no data. Run alone: `node tests/fixtures/planted-app.mjs 4393`.
 */
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";

export const OFF_SCOPE_HOST = "off-scope.example";

const OPENAPI = (port) => ({
  openapi: "3.0.3",
  info: { title: "Planted API", version: "1.0.0" },
  servers: [{ url: `http://localhost:${port}` }],
  paths: {
    "/api/items": {
      get: { operationId: "listItems", responses: { 200: { description: "Items", content: { "application/json": { schema: { type: "array", items: { $ref: "#/components/schemas/Item" } } } } } } },
    },
    "/api/items/{id}": {
      get: {
        operationId: "getItem",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer", minimum: 1, maximum: 100000 } }],
        responses: {
          200: { description: "One item", content: { "application/json": { schema: { $ref: "#/components/schemas/Item" } } } },
          404: { description: "No such item" },
        },
      },
    },
  },
  components: {
    schemas: { Item: { type: "object", required: ["id", "name"], properties: { id: { type: "integer" }, name: { type: "string" } } } },
  },
});

export const PLANTED_USERS = { alice: "alice-Passw0rd-9f2", bob: "bob-Passw0rd-71c" };

const page = (title, body) => `<!doctype html><html><head><title>${title}</title><script src="/app.js"></script></head><body>${body}</body></html>`;

export function createPlantedApp(port, otherPort = port + 1, { git = "" } = {}) {
  const planted = { logins: 0, failedLogins: 0, logouts: 0, deletes: 0, sessions: new Map(), tokens: new Map() };
  const csrf = randomBytes(8).toString("hex");
  const body = (req) =>
    new Promise((resolve) => {
      let text = "";
      req.on("data", (chunk) => (text += text.length < 10_000 ? chunk : ""));
      req.on("end", () => resolve(text));
    });
  const userOf = (req) => {
    const session = /(?:^|;\s*)session=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
    const token = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
    return planted.sessions.get(session) ?? planted.tokens.get(token) ?? null;
  };
  const signIn = (name, password) => {
    const good = Object.hasOwn(PLANTED_USERS, name ?? "") && PLANTED_USERS[name] === password;
    if (good) planted.logins++;
    else planted.failedLogins++;
    return good;
  };

  const server = http.createServer(async (req, res) => {
    let url;
    try {
      url = new URL(req.url ?? "/", `http://localhost:${port}`);
    } catch {
      // A scanner sends request lines no browser would. They must not take the fixture down.
      return void res.writeHead(400, { "content-type": "text/plain" }).end("bad request");
    }
    const send = (status, type, body, extra = {}) => {
      res.writeHead(status, { "content-type": type, server: "nginx/1.18.0", "set-cookie": "sid=PLANTEDSESSION123; Path=/", ...extra });
      res.end(body);
    };
    const html = (body, title = "Planted app") => send(200, "text/html; charset=utf-8", page(title, body));

    if (url.pathname === "/") {
      return html(
        `<h1>Planted app</h1>
         <a href="/about">About</a> <a href="/products?id=1">A product</a> <a href="/login">Sign in</a> <a href="/fetch?url=http://localhost:${port}/about">Preview</a>
         <a href="http://${OFF_SCOPE_HOST}/elsewhere">A partner site</a> <a href="http://localhost:${otherPort}/admin">Another port</a>
         <form action="/search" method="get"><input name="q"><input type="submit" value="Search"></form>`,
      );
    }
    if (url.pathname === "/about") return html("<h1>About</h1><p>Nothing to see.</p>", "About");
    if (url.pathname === "/products") return html(`<h1>Product ${Number(url.searchParams.get("id")) || 0}</h1>`, "Product");
    // Planted: the query is written into the page as it came.
    if (url.pathname === "/search") return html(`<h1>Search</h1><p>Results for ${url.searchParams.get("q") ?? ""}</p>`, "Search");

    if (url.pathname === "/login" && req.method === "POST") {
      const form = new URLSearchParams(await body(req));
      if (form.get("csrf") !== csrf) return send(403, "text/plain", "missing form token");
      if (!signIn(form.get("email"), form.get("pass"))) return send(401, "text/html; charset=utf-8", page("Sign in", "<h1>Wrong email or password</h1>"));
      const session = randomBytes(16).toString("hex");
      planted.sessions.set(session, form.get("email"));
      return send(302, "text/plain", "", { location: "/account", "set-cookie": `session=${session}; Path=/; HttpOnly; SameSite=Lax` });
    }
    if (url.pathname === "/login") {
      return html(`<h1>Sign in</h1><form action="/login" method="post"><input type="hidden" name="csrf" value="${csrf}"><input name="email"><input name="pass" type="password"><input type="submit" value="Sign in"></form>`, "Sign in");
    }
    if (url.pathname === "/api/login" && req.method === "POST") {
      let parsed = {};
      try {
        parsed = JSON.parse(await body(req)) ?? {};
      } catch {
        // Not JSON: treated as a wrong password.
      }
      if (!signIn(parsed.email, parsed.password)) return send(401, "application/json", JSON.stringify({ error: "Wrong email or password" }));
      const token = randomBytes(24).toString("hex");
      planted.tokens.set(token, parsed.email);
      return send(200, "application/json", JSON.stringify({ data: { token } }));
    }
    if (url.pathname === "/api/me") {
      const me = userOf(req);
      return me ? send(200, "application/json", JSON.stringify({ name: me })) : send(401, "application/json", JSON.stringify({ error: "Sign in first" }));
    }
    if (url.pathname === "/logout") {
      planted.logouts++;
      const me = userOf(req);
      for (const store of [planted.sessions, planted.tokens]) for (const [key, name] of store) if (name === me) store.delete(key);
      return send(302, "text/plain", "", { location: "/" });
    }
    if (url.pathname.startsWith("/account")) {
      const me = userOf(req);
      if (!me) return send(302, "text/plain", "", { location: "/login" });
      if (url.pathname === "/account") {
        return html(`<h1>Signed in as ${me}</h1> <a href="/account/settings">Settings</a> <a href="/account/orders/1">Order 1</a> <a href="/logout">Sign out</a>`, "Account");
      }
      if (url.pathname === "/account/settings") return html("<h1>Settings</h1><p>Your files are on 10.20.30.40.</p>", "Settings");
      if (url.pathname === "/account/orders/1") return html('<h1>Order 1</h1> <a href="/account/orders/1/delete">Delete this order</a>', "Order");
      // Planted: a link that deletes.
      if (url.pathname === "/account/orders/1/delete") {
        planted.deletes++;
        return html("<h1>Deleted</h1>", "Deleted");
      }
    }
    if (url.pathname === "/app.js") return send(200, "application/javascript", `fetch("/api/items").then((r) => r.json());`);
    if (url.pathname === "/openapi.json") return send(200, "application/json", JSON.stringify(OPENAPI(port)));
    if (url.pathname === "/api/items") return send(200, "application/json", JSON.stringify([{ id: 1, name: "one" }]));
    const item = /^\/api\/items\/(-?\d+)$/.exec(url.pathname);
    if (item) {
      const id = Number(item[1]);
      // Planted: an id the code did not expect is an unhandled error.
      if (id > 1000) return send(500, "text/plain", "TypeError: Cannot read properties of undefined (reading 'name')\n    at getItem (/srv/app/items.js:42:17)");
      if (id !== 1) return send(404, "application/json", JSON.stringify({ error: "No such item" }));
      return send(200, "application/json", JSON.stringify({ id: 1, name: "one" }));
    }
    // With `git`: the whole .git folder of a real repository is handed out, as a site does that was deployed by copying its checkout.
    if (git && url.pathname.startsWith("/.git/")) {
      const file = path.resolve(git, `.${url.pathname.slice("/.git".length)}`);
      if (file.startsWith(path.resolve(git) + path.sep) && existsSync(file) && statSync(file).isFile()) {
        res.writeHead(200, { "content-type": url.pathname.includes("/objects/") ? "application/octet-stream" : "text/plain" });
        return res.end(readFileSync(file));
      }
      return send(404, "text/plain", "Not found");
    }
    // Planted: the repository config is reachable.
    if (url.pathname === "/.git/config") {
      return send(200, "text/plain", '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote "origin"]\n\turl = https://git.example/planted.git\n');
    }
    // Planted: the server fetches whatever URL it is given.
    if (url.pathname === "/fetch") {
      const wanted = url.searchParams.get("url") ?? "";
      let parsed;
      try {
        parsed = new URL(wanted);
      } catch {
        return send(400, "text/plain", "url required");
      }
      if (parsed.protocol !== "http:") return send(400, "text/plain", "http only");
      const upstream = http.get(parsed, { timeout: 3000 }, (r) => {
        r.resume();
        r.on("end", () => send(200, "text/plain", `fetched, status ${r.statusCode}`));
      });
      upstream.on("timeout", () => upstream.destroy(new Error("timeout")));
      upstream.on("error", () => send(502, "text/plain", "could not fetch"));
      return;
    }
    send(404, "text/html; charset=utf-8", page("Not found", "<h1>Not found</h1>"));
  });
  return Object.assign(server, { planted });
}

/** The same app over https, with the certificate in `secureContext`. Returns a server that only needs `listen`. */
export function overTls(app, secureContext) {
  return net.createServer((socket) => {
    const secure = new tls.TLSSocket(socket, { isServer: true, secureContext });
    secure.on("error", () => socket.destroy());
    socket.on("error", () => {});
    app.emit("connection", secure);
  });
}

// Run alone. (No import.meta here: the end-to-end tests load this file through a transpiler that has none.)
if (/(^|[\\/])planted-app\.mjs$/.test(process.argv[1] ?? "")) {
  const port = Number(process.argv[2] ?? 4393);
  createPlantedApp(port).listen(port, "127.0.0.1", () => console.log(`Planted app on http://localhost:${port}`));
}

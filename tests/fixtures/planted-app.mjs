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
 *
 * It listens on loopback only and holds no data. Run alone: `node tests/fixtures/planted-app.mjs 4393`.
 */
import http from "node:http";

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

const page = (title, body) => `<!doctype html><html><head><title>${title}</title><script src="/app.js"></script></head><body>${body}</body></html>`;

export function createPlantedApp(port, otherPort = port + 1) {
  return http.createServer((req, res) => {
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
         <a href="/about">About</a> <a href="/products?id=1">A product</a> <a href="/fetch?url=http://localhost:${port}/about">Preview</a>
         <a href="http://${OFF_SCOPE_HOST}/elsewhere">A partner site</a> <a href="http://localhost:${otherPort}/admin">Another port</a>
         <form action="/search" method="get"><input name="q"><input type="submit" value="Search"></form>`,
      );
    }
    if (url.pathname === "/about") return html("<h1>About</h1><p>Nothing to see.</p>", "About");
    if (url.pathname === "/products") return html(`<h1>Product ${Number(url.searchParams.get("id")) || 0}</h1>`, "Product");
    // Planted: the query is written into the page as it came.
    if (url.pathname === "/search") return html(`<h1>Search</h1><p>Results for ${url.searchParams.get("q") ?? ""}</p>`, "Search");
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
}

// Run alone. (No import.meta here: the end-to-end tests load this file through a transpiler that has none.)
if (/(^|[\\/])planted-app\.mjs$/.test(process.argv[1] ?? "")) {
  const port = Number(process.argv[2] ?? 4393);
  createPlantedApp(port).listen(port, "127.0.0.1", () => console.log(`Planted app on http://localhost:${port}`));
}

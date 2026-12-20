import http from "node:http";

/**
 * A small API whose specification is in no file of a usual name: only its documentation page has it.
 *
 *   "script"  /api-docs/ is a Swagger UI page as swagger-ui-express makes it: the specification is
 *             written into /api-docs/swagger-ui-init.js, as Juice Shop does it. It is OpenAPI 3 and
 *             names the server "/b2b/v2", so its paths are under that.
 *   "link"    /docs is a Swagger UI page that names its specification at /definitions/main, which
 *             no list of usual paths has. It is Swagger 2 with the base path "/v1".
 *   "none"    /docs is a page of words about an API, with no specification anywhere.
 *
 * Planted under the base path: /items/{id} throws on an id above 1000 (an unhandled server error).
 * It listens on loopback only and holds no data.
 */

const OPERATIONS = (three) => {
  const item = { type: "object", required: ["id", "name"], properties: { id: { type: "integer" }, name: { type: "string" } } };
  const answer = (schema) => (three ? { description: "One item", content: { "application/json": { schema } } } : { description: "One item", schema });
  const id = three ? { name: "id", in: "path", required: true, schema: { type: "integer", minimum: 1, maximum: 100000 } } : { name: "id", in: "path", required: true, type: "integer", minimum: 1, maximum: 100000 };
  return {
    "/items/{id}": { get: { operationId: "getItem", produces: three ? undefined : ["application/json"], parameters: [id], responses: { 200: answer(item), 404: { description: "No such item" } } } },
    "/orders": { post: { operationId: "makeOrder", responses: { 201: { description: "Made" } } } },
  };
};
export const DOCS_SPEC = {
  script: { openapi: "3.0.3", info: { title: "Ferry orders, a text with a brace } in it", version: "2.0.0" }, servers: [{ url: "/b2b/v2" }], paths: OPERATIONS(true) },
  link: { swagger: "2.0", info: { title: "Ferry orders", version: "1.0.0" }, basePath: "/v1", paths: OPERATIONS(false) },
};
export const DOCS_BASE = { script: "/b2b/v2", link: "/v1", none: "/v1" };

const page = (title, body) => `<!doctype html><html><head><title>${title}</title></head><body>${body}</body></html>`;

/** @param {"script" | "link" | "none"} shape */
export function createDocsApp(shape) {
  const opened = [];
  const base = DOCS_BASE[shape];
  const server = http.createServer((req, res) => {
    opened.push(`${req.method} ${req.url}`);
    const url = new URL(req.url ?? "/", "http://ferry.test");
    const send = (status, type, body) => res.writeHead(status, { "content-type": type }).end(body);
    if (req.method !== "GET" && req.method !== "HEAD") return send(405, "text/plain", "Only reads are answered here.");
    if (url.pathname === "/") return send(200, "text/html", page("Ferry", `<h1>Ferry</h1><a href="${shape === "script" ? "/api-docs/" : "/docs"}">The API</a>`));
    if (shape === "script") {
      if (url.pathname === "/api-docs") return res.writeHead(301, { location: "/api-docs/" }).end();
      if (url.pathname === "/api-docs/") return send(200, "text/html", page("Swagger UI", '<div id="swagger-ui"></div><script src="./swagger-ui-bundle.js"></script><script src="./swagger-ui-standalone-preset.js"></script><script src="./swagger-ui-init.js"></script>'));
      if (url.pathname === "/api-docs/swagger-ui-bundle.js" || url.pathname === "/api-docs/swagger-ui-standalone-preset.js") return send(200, "application/javascript", "/* the viewer */\nvar SwaggerUIBundle = function (o) { return o };\n");
      if (url.pathname === "/api-docs/swagger-ui-init.js") {
        return send(200, "application/javascript", `window.onload = function() {\n  var url = window.location.search.match(/url=([^&]+)/);\n  var options = {\n  "swaggerDoc": ${JSON.stringify(DOCS_SPEC.script, null, 2)},\n  "customOptions": {}\n};\n  var ui = SwaggerUIBundle({ spec: options.swaggerDoc, dom_id: '#swagger-ui' })\n}\n`);
      }
    }
    if (shape === "link") {
      if (url.pathname === "/docs") return send(200, "text/html", page("Swagger UI", '<div id="ui"></div><script src="/viewer.bundle.js"></script><script>window.ui = SwaggerUIBundle({ url: "/definitions/main", dom_id: "#ui" })</script>'));
      if (url.pathname === "/viewer.bundle.js") return send(200, "application/javascript", "var SwaggerUIBundle = function (o) { return o };\n");
      if (url.pathname === "/definitions/main") return send(200, "application/json", JSON.stringify(DOCS_SPEC.link));
    }
    if (shape === "none" && url.pathname === "/docs") return send(200, "text/html", page("The API", "<h1>The API</h1><p>Ask the crew for the specification.</p>"));
    const item = new RegExp(`^${base}/items/(-?\\d+)$`).exec(url.pathname);
    if (item) {
      const id = Number(item[1]);
      // Planted: an id the code did not expect is an unhandled error.
      if (id > 1000) return send(500, "text/plain", "TypeError: Cannot read properties of undefined (reading 'name')\n    at getItem (/srv/app/items.js:42:17)");
      if (id !== 1) return send(404, "application/json", JSON.stringify({ error: "No such item" }));
      return send(200, "application/json", JSON.stringify({ id: 1, name: "one" }));
    }
    return send(404, "text/html", page("Not found", "<p>Not found.</p>"));
  });
  return { server, opened };
}

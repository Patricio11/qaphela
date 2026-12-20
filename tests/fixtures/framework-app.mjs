import http from "node:http";

/**
 * A small server that answers the way a Laravel or a Next.js application does when it was put on a
 * server as it runs on a developer's computer, for the live checks of the framework packs
 * (lib/runners/framework.ts). Nothing of a framework runs here: each address answers with a text of
 * the form of the real thing.
 *
 *   open     every address that a check asks for answers with the thing itself
 *   closed   the same application set up for others: none of them is there
 *   every    it answers 200 with its front page for any address, as many applications do.
 *            Nothing may be reported for it.
 *
 * The log holds a made-up value, so that a test can say that it was kept nowhere.
 */

export const LOG_SECRET = "tok_planted_3f9a61c07b";

const front = (kind) => `<!doctype html><html><head><title>Heron</title></head><body><h1>Heron</h1>${kind === "nextjs" ? '<script src="/_next/static/chunks/main.js"></script>' : ""}</body></html>`;

const LARAVEL = {
  "/_ignition/health-check": ["application/json", '{"can_execute_commands":false}'],
  "/telescope": ["text/html", '<!doctype html><html><head><title>Telescope - Heron</title><link href="/vendor/telescope/app.css" rel="stylesheet"></head><body><div id="telescope" v-cloak></div><script>window.Telescope = {"path":"telescope"};</script><script src="/vendor/telescope/app.js"></script></body></html>'],
  "/horizon": ["text/html", '<!doctype html><html><head><title>Horizon - Heron</title></head><body><div id="horizon" v-cloak></div><script>window.Horizon = {"path":"horizon"};</script><script src="/vendor/horizon/app.js"></script></body></html>'],
  "/storage/logs/laravel.log": ["text/plain", `[2026-12-01 08:00:01] production.ERROR: SQLSTATE[42S02]: Base table or view not found {"token":"${LOG_SECRET}"}\n#0 /var/www/app/Http/Controllers/OrderController.php(31)\n[2026-12-01 08:02:44] production.WARNING: Slow query\n[2026-12-02 11:15:09] production.ERROR: Undefined variable $order\n`],
  "/vendor/composer/installed.json": ["application/json", '{"packages":[{"name":"laravel/framework","version":"v11.0.0","version_normalized":"11.0.0.0"},{"name":"guzzlehttp/guzzle","version":"7.8.0","version_normalized":"7.8.0.0"},{"name":"monolog/monolog","version":"3.5.0","version_normalized":"3.5.0.0"}],"dev":true}'],
};
const NEXT = {
  "/_next/static/development/_buildManifest.js": ["application/javascript", 'self.__BUILD_MANIFEST = {"polyfillFiles":[],"devFiles":[],"lowPriorityFiles":[],"rootMainFiles":[],"pages":{"/_app":[]},"ampFirstPages":[]};self.__BUILD_MANIFEST_CB && self.__BUILD_MANIFEST_CB()'],
  "/_next/static/chunks/main.js": ["application/javascript", 'console.log("Heron");\n'],
};

/** What the open copy of each kind must be reported for, by rule. */
export const FRAMEWORK_ANSWERS = {
  laravel: ["laravel-debug", "laravel-horizon", "laravel-log", "laravel-telescope", "laravel-vendor"],
  nextjs: ["next-dev-server"],
};

/** @param {{ kind: "laravel" | "nextjs", mode?: "open" | "closed" | "every" }} options */
export function createFrameworkApp({ kind, mode = "open" }) {
  const opened = [];
  const state = { mode };
  const headers = kind === "nextjs" ? { "x-powered-by": "Next.js" } : { "set-cookie": ["XSRF-TOKEN=eyJpdiI6InBsYW50ZWQifQ; path=/; samesite=lax", "laravel_session=eyJpdiI6InBsYW50ZWQyIn0; path=/; httponly; samesite=lax"] };
  const files = kind === "nextjs" ? NEXT : LARAVEL;
  const server = http.createServer((req, res) => {
    opened.push(`${req.method} ${req.url}`);
    const url = (req.url ?? "/").split("?")[0];
    if (req.method !== "GET" && req.method !== "HEAD") return void res.writeHead(405, { "content-type": "text/plain" }).end("Only reads are answered here.");
    if (url === "/") return void res.writeHead(200, { "content-type": "text/html; charset=utf-8", ...headers }).end(front(kind));
    // The script of the front page is there in every copy: it is no mistake.
    const found = state.mode === "open" || url === "/_next/static/chunks/main.js" ? files[url] : undefined;
    if (found) return void res.writeHead(200, { "content-type": found[0] }).end(found[1]);
    if (state.mode === "every") return void res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(front(kind));
    res.writeHead(404, { "content-type": "text/html; charset=utf-8" }).end("<!doctype html><title>Not found</title><h1>404</h1>");
  });
  // `set`: the same application, set up another way from now on.
  return { server, opened, set: (next) => void (state.mode = next) };
}

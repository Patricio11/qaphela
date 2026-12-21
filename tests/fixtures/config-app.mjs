import { randomBytes } from "node:crypto";
import http from "node:http";

/**
 * A small site with known answers for the checks of how a target is set up (lib/runners/config.ts).
 *
 *   careless  hands out `.git/HEAD` and `.env`, lists a folder, shows a stack trace for an address
 *             that does not exist, and has a public source map.
 *   fixed     the same site with all of that closed.
 *   catchAll  answers every address with its front page and 200, as many single-page applications do.
 *             Nothing may be found there.
 *
 * `log`: the careless copy also hands out `geckodriver.log`, a log that a test tool left in the folder of
 * the site, with a made-up token in one of its lines. A penetration test of a payment system found such a
 * file in 2026. It is an option, so that the scans which count the findings of this site keep their counts.
 *
 * The values in `.env` are made up when the site is made, so none lies in this repository.
 */

const made = () => randomBytes(12).toString("hex");
const FRONT = '<!doctype html><title>Wharf</title><h1>Wharf</h1><script src="/assets/app.js"></script><img src="/assets/img/logo.svg"><a href="/about">About</a>';
const text = (status, body, type = "text/plain") => ({ status, headers: { "content-type": type }, body });

export const ENV_NAMES = ["APP_ENV", "APP_KEY", "DB_PASSWORD", "PAYMENT_SECRET"];

/** @param {"careless" | "fixed" | "catchAll"} mode @param {{ log?: boolean }} [options] */
export function createConfigApp(mode, { log = false } = {}) {
  // `APP_KEY` has a name that says nothing about a secret, as Laravel's has.
  const values = { key: made(), db: made(), payment: made(), ...(log ? { log: made() } : {}) };
  const logText = `1709296253988\tgeckodriver\tINFO\tListening on 127.0.0.1:47517\n1709296253991\tmozrunner::runner\tINFO\tRunning command: "/home/wharf/bin/firefox" "--marionette" "--remote-debugging-port" "45899"\n*** You are running in headless mode.\n1709296254980\tMarionette\tINFO\tEnabled via --marionette\n1709296255264\tMarionette\tINFO\tListening on port 38341\n1709296255344\tMarionette\tWARN\tTLS certificate errors will be ignored for this session\n1709296255401\tMarionette\tDEBUG\tGET /admin?token=${values.log ?? ""}\n`;
  const env = `# settings\nAPP_ENV=production\nAPP_KEY=base64:${values.key}\nDB_PASSWORD=${values.db}\nexport PAYMENT_SECRET="${values.payment}"\n`;
  const map = JSON.stringify({ version: 3, file: "app.js", sources: ["webpack://wharf/src/index.ts", "webpack://wharf/src/pay.ts"], sourcesContent: ["export const wharf = 1;", "export const pay = 2;"], mappings: "AAAA" });

  /** What the site answers a GET for this path. */
  const answer = (path) => {
    if (path === "/") return text(200, FRONT, "text/html");
    if (path === "/about") return text(200, "<!doctype html><title>About</title><p>About the wharf.</p>", "text/html");
    if (path === "/assets/img/logo.svg") return text(200, '<svg xmlns="http://www.w3.org/2000/svg"/>', "image/svg+xml");
    if (path === "/assets/app.js") return text(200, `console.log("wharf");\n${mode === "careless" ? "//# sourceMappingURL=app.js.map\n" : ""}`, "application/javascript");
    if (mode === "catchAll") return text(200, FRONT, "text/html");
    if (mode === "careless") {
      if (path === "/.git/HEAD") return text(200, "ref: refs/heads/main\n");
      if (path === "/.env") return text(200, env);
      if (log && path === "/geckodriver.log") return text(200, logText, "application/octet-stream");
      if (path === "/assets/" || path === "/assets/img/") return text(200, `<html><head><title>Index of ${path}</title></head><body><h1>Index of ${path}</h1><a href="app.js">app.js</a></body></html>`, "text/html");
      if (path === "/assets/app.js.map") return text(200, map, "application/json");
      return text(500, `<pre>Error: no route for ${path.replace(/[<>&]/g, "")}\n    at Router.handle (/srv/wharf/node_modules/router/index.js:41:13)\n    at Server.listen (/srv/wharf/server.js:9:3)</pre>`, "text/html");
    }
    if (path === "/assets/" || path === "/assets/img/") return text(403, "Forbidden");
    return text(404, "Not found");
  };

  const opened = [];
  const server = http.createServer((req, res) => {
    opened.push(`${req.method} ${req.url}`);
    const got = answer((req.url ?? "/").split("?")[0]);
    res.writeHead(got.status, got.headers).end(req.method === "HEAD" ? undefined : got.body);
  });
  return { server, answer, opened, values };
}

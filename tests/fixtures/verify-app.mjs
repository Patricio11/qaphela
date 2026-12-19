import http from "node:http";

/**
 * A small site with known answers for the verification stage (lib/engine/verify.ts). Of each kind it
 * has one thing that is so and one that only looks so to a scanner:
 *
 *   /search?q=     puts `q` into the page as it came. A script in it runs.               (true)
 *   /notes?q=      does the same, and sends a Content-Security-Policy that lets no script
 *                  run. A scanner that looks at the text sees the same as on /search.      (looks so)
 *   /.git/config   the configuration of a git repository.                                 (true)
 *   /metrics       a page of words about metrics, with the lines a template looks for and
 *                  no metric in it. nuclei is not taken in by it: nothing is reported.     (looks so)
 */

const page = (title, body) => `<!doctype html><html><head><title>${title}</title></head><body>${body}</body></html>`;
const FRONT = page(
  "Ferry",
  `<h1>Ferry</h1>
   <a href="/search?q=tea">Search for tea</a> <a href="/notes?q=tea">Notes on tea</a>
   <form action="/search" method="get"><input name="q"><input type="submit" value="Search"></form>
   <form action="/notes" method="get"><input name="q"><input type="submit" value="Notes"></form>`,
);
const GIT_CONFIG = '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote "origin"]\n\turl = https://example.test/ferry.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n';
const METRICS_WORDS = "# HELP This page says how the ferry is measured.\n# TYPE of page: notes for the crew.\nNothing is measured here yet.\n";

export function createVerifyApp() {
  const opened = [];
  const server = http.createServer((req, res) => {
    opened.push(`${req.method} ${req.url}`);
    const url = new URL(req.url ?? "/", "http://ferry.test");
    const send = (status, body, type = "text/html; charset=utf-8", more = {}) => res.writeHead(status, { "content-type": type, ...more }).end(req.method === "HEAD" ? undefined : body);
    const q = url.searchParams.get("q") ?? "";
    if (url.pathname === "/") return send(200, FRONT);
    if (url.pathname === "/search") return send(200, page("Search", `<h1>Search</h1><p>Results for ${q}</p>`));
    if (url.pathname === "/notes") return send(200, page("Notes", `<h1>Notes</h1><p>Notes on ${q}</p>`), undefined, { "content-security-policy": "default-src 'none'; script-src 'none'" });
    if (url.pathname === "/.git/config") return send(200, GIT_CONFIG, "text/plain");
    if (url.pathname === "/metrics") return send(200, METRICS_WORDS, "text/plain");
    return send(404, page("Not found", "<p>Not found.</p>"));
  });
  return { server, opened };
}

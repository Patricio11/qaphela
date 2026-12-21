import { describe, expect, it } from "vitest";
import { checkConfig, type ConfigAnswer, ENV_FILES, envNames, foldersOf, LOG_FILES, logLines, looksLikeGitHead, looksLikeListing, MOST_FOLDERS, MOST_SCRIPTS, sourceMapOf, sourcesOfMap, traceIn } from "@/lib/runners/config";
import { planFor } from "@/lib/scan/plan";
import { createConfigApp, ENV_NAMES } from "../fixtures/config-app.mjs";

const BASE = "http://wharf.test";
const SEEN = [`${BASE}/`, `${BASE}/about`, `${BASE}/assets/app.js`, `${BASE}/assets/img/logo.svg`];

async function run(mode: "careless" | "fixed" | "catchAll", over: Partial<Parameters<typeof checkConfig>[0]> = {}, log = false) {
  const app = createConfigApp(mode, { log });
  const asked: string[] = [];
  const result = await checkConfig({
    baseUrl: `${BASE}/`,
    scripts: [`${BASE}/assets/app.js`],
    seen: SEEN,
    failed: [],
    ask: async (url) => {
      asked.push(url);
      return app.answer(new URL(url).pathname);
    },
    random: () => "qaphela-made-up",
    local: false,
    ...over,
  });
  return { ...result, asked, app, rules: result.drafts.map((one) => one.ruleId).sort() };
}

describe("on the careless copy", () => {
  it("finds all five, each once", async () => {
    const got = await run("careless");
    expect(got.rules).toEqual(["config:directory-listing", "config:env-file", "config:git-folder", "config:source-map", "config:verbose-error"]);
    expect(got.notes).toEqual([]);
    expect(got.requests).toBe(got.asked.length);
  });

  it("says what each is, how bad, and where", async () => {
    const by = Object.fromEntries((await run("careless")).drafts.map((one) => [one.ruleId, one]));
    expect(by["config:git-folder"]).toMatchObject({ severity: "high", confidence: "high", category: "config", cwe: "CWE-538", location: { kind: "url", value: `${BASE}/.git/HEAD`, method: "GET" } });
    expect(by["config:env-file"]).toMatchObject({ severity: "high", title: "A file of settings can be downloaded: .env", location: { value: `${BASE}/.env` } });
    expect(by["config:directory-listing"]).toMatchObject({ severity: "medium", cwe: "CWE-548", location: { value: `${BASE}/assets/` } });
    expect(by["config:directory-listing"]?.description).toContain(`So did 1 more: ${BASE}/assets/img/.`);
    expect(by["config:verbose-error"]).toMatchObject({ severity: "medium", category: "info_leak", cwe: "CWE-209", location: { value: `${BASE}/` } });
    expect(by["config:verbose-error"]?.description).toBe(`An address that does not exist under ${BASE}/ answered 500 with a JavaScript stack trace in the page. The text of the page was not kept.`);
    expect(by["config:source-map"]).toMatchObject({ severity: "low", category: "info_leak", cwe: "CWE-540", location: { value: `${BASE}/assets/app.js.map` } });
    expect(by["config:source-map"]?.description).toContain("It names at least 2 files of the original source, and has their text in it.");
  });

  it("keeps the names of the settings and no value, and nothing of the trace or the map", async () => {
    const got = await run("careless");
    const stored = JSON.stringify(got.drafts);
    for (const name of ENV_NAMES) expect(stored).toContain(name);
    expect(stored).not.toContain(got.app.values.key);
    expect(stored).not.toContain(got.app.values.db);
    expect(stored).not.toContain(got.app.values.payment);
    expect(stored).not.toContain("/srv/wharf");
    expect(stored).not.toContain("export const wharf");
    expect(stored).toContain("Values: not kept");
  });

  it("fetches one file of the .git folder and stops at the first file of settings", async () => {
    const got = await run("careless");
    expect(got.asked.filter((one) => one.includes("/.git/"))).toEqual([`${BASE}/.git/HEAD`]);
    expect(got.asked.filter((one) => one.includes("/.env"))).toEqual([`${BASE}/.env`]);
  });

  it("is the same finding in the next scan, though the made-up address is another one", async () => {
    const [a, b] = [await run("careless"), await run("careless", { random: () => "qaphela-another" })];
    expect(b.asked).toContain(`${BASE}/qaphela-another`);
    expect(b.drafts.map((one) => one.fingerprint).sort()).toEqual(a.drafts.map((one) => one.fingerprint).sort());
    expect(new Set(a.drafts.map((one) => one.fingerprint)).size).toBe(5);
  });

  it("on a local address, what a development copy shows on purpose is Info, and the rest is not", async () => {
    const by = Object.fromEntries((await run("careless", { local: true })).drafts.map((one) => [one.ruleId, one]));
    expect(by["config:verbose-error"]?.severity).toBe("info");
    expect(by["config:source-map"]?.severity).toBe("info");
    for (const rule of ["config:verbose-error", "config:source-map"]) expect(by[rule]?.severityReasons.at(-1)).toContain("Lowered to Info: the target is on a local address");
    expect([by["config:git-folder"]?.severity, by["config:env-file"]?.severity, by["config:directory-listing"]?.severity]).toEqual(["high", "high", "medium"]);
  });
});

describe("a log that was left where the web server hands it out", () => {
  it("is found by the form of its lines, with how many it has, and nothing of it is kept", async () => {
    const got = await run("careless", {}, true);
    expect(got.rules).toEqual(["config:directory-listing", "config:env-file", "config:git-folder", "config:log-file", "config:source-map", "config:verbose-error"]);
    const log = got.drafts.find((one) => one.ruleId === "config:log-file");
    expect(log).toMatchObject({ title: "A log file can be downloaded: geckodriver.log", category: "info_leak", cwe: "CWE-532", severity: "low", confidence: "high", location: { kind: "url", value: `${BASE}/geckodriver.log`, method: "GET" } });
    expect(log?.description).toBe(`The address ${BASE}/geckodriver.log answered with a log of 7 lines. The text was not kept.`);
    const written = JSON.stringify(got.drafts);
    expect(written).not.toContain(got.app.values.log);
    for (const word of ["Marionette", "/home/wharf", "47517"]) expect(written).not.toContain(word);
  });

  it("is not found on the copies without one, or where every address answers with a page", async () => {
    for (const mode of ["careless", "fixed", "catchAll"] as const) expect((await run(mode)).rules, mode).not.toContain("config:log-file");
    expect((await run("fixed", {}, true)).drafts).toEqual([]);
  });

  it("is known by lines that begin with a time or a level, and not by a page, a file of settings or prose", () => {
    expect(logLines("2026-02-25 10:38:53 [info] started\n2026-02-25 10:38:54 [error] no route\n#0 /srv/app/index.php(12): run()\n2026-02-25 10:38:55 [info] done\n")).toBe(4);
    expect(logLines("[25-Feb-2026 10:38:53 UTC] PHP Warning: x\n[25-Feb-2026 10:38:54 UTC] PHP Notice: y\n[25-Feb-2026 10:38:55 UTC] PHP Notice: z\n")).toBe(3);
    expect(logLines("0 verbose cli node\n1 info using npm@10\n2 info using node@v22\n3 verbose title npm install\n")).toBe(4);
    expect(logLines("INFO starting\nWARN slow\nERROR failed\n")).toBe(3);
    for (const body of ["", "Not found", "<html><body>2026-02-25 10:38:53 a\n2026-02-25 10:38:53 b\n2026-02-25 10:38:53 c</body></html>", "A=1\nB=2\nC=3\n", '{"time":"2026-02-25 10:38:53"}', "2026-02-25 10:38:53 one line only\n", "Our story began in 2019.\nWe sell boats.\nCome and see.\n"]) expect(logLines(body), body).toBeNull();
  });

  it("an answer that says no is no finding, whatever it holds, and the root of the site is asked when the folder has none", async () => {
    const LOG = "INFO a\nINFO b\nINFO c\n";
    const only = (path: string, status = 200) => checkConfig({ baseUrl: "http://wharf.test/shop/", scripts: [], seen: [], failed: [], ask: async (url): Promise<ConfigAnswer> => (new URL(url).pathname === path ? { status, headers: { "content-type": "text/plain" }, body: LOG } : { status: 404, headers: {}, body: "Not found" }), random: () => "x", local: false });
    for (const status of [404, 403, 500, 302]) expect((await only("/shop/debug.log", status)).drafts, String(status)).toEqual([]);
    expect((await only("/shop/debug.log")).drafts.map((one) => one.location.value)).toEqual(["http://wharf.test/shop/debug.log"]);
    expect((await only("/error.log")).drafts.map((one) => one.location.value)).toEqual(["http://wharf.test/error.log"]);
  });

  it("an empty log is reported as Info, only when the server says it is empty and refuses a made-up name beside it", async () => {
    const empty = (over: { length?: string; others?: number } = {}) =>
      checkConfig({
        baseUrl: "http://wharf.test/",
        scripts: [],
        seen: [],
        failed: [],
        ask: async (url): Promise<ConfigAnswer> => (new URL(url).pathname === "/geckodriver.log" ? { status: 200, headers: { "content-type": "application/octet-stream", ...(over.length === undefined ? {} : { "content-length": over.length }) }, body: "" } : { status: over.others ?? 404, headers: over.others === 200 ? { "content-length": "0" } : {}, body: "" }),
        random: () => "x",
        local: false,
      });
    const got = (await empty({ length: "0" })).drafts;
    expect(got).toMatchObject([{ ruleId: "config:log-file-empty", severity: "info", confidence: "medium", title: "An empty log file is where the web server hands it out: geckodriver.log", location: { value: "http://wharf.test/geckodriver.log" } }]);
    // A body that did not come through is not an empty file, and a server that answers every name proves nothing.
    expect((await empty({ length: "5120" })).drafts).toEqual([]);
    expect((await empty()).drafts).toEqual([]);
    expect((await empty({ length: "0", others: 200 })).drafts).toEqual([]);
  });
});

describe("where nothing is wrong", () => {
  it("finds nothing on the fixed copy, with the same requests", async () => {
    const got = await run("fixed");
    expect(got.drafts).toEqual([]);
    expect(got.asked).toEqual([`${BASE}/.git/HEAD`, `${BASE}/.git/config`, ...ENV_FILES.map((one) => `${BASE}/${one}`), `${BASE}/assets/`, `${BASE}/assets/img/`, `${BASE}/qaphela-made-up`, `${BASE}/assets/app.js`, ...LOG_FILES.map((one) => `${BASE}/${one}`)]);
  });

  it("finds nothing on a site that answers every address with its front page", async () => {
    expect((await run("catchAll")).drafts).toEqual([]);
  });

  it("the right text with an answer that says no is no finding", async () => {
    const app = createConfigApp("careless");
    for (const status of [404, 403, 301, 500]) {
      const got = await run("careless", { ask: async (url) => ({ ...app.answer(new URL(url).pathname), status }) });
      // Only the error page counts whatever its status: a trace is a trace.
      expect(got.rules, String(status)).toEqual(["config:verbose-error"]);
    }
  });

  it("a page that is sent as HTML is no file of settings, whatever is in it", async () => {
    const got = await run("fixed", { ask: async (url): Promise<ConfigAnswer> => (url.endsWith("/.env") ? { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, body: "A=1\nB=2\nC=3" } : { status: 404, headers: {}, body: "" }) });
    expect(got.drafts).toEqual([]);
  });

  it("an answer of the proxy is no finding, and is said", async () => {
    const app = createConfigApp("careless");
    const got = await run("careless", { ask: async (url) => ({ ...app.answer(new URL(url).pathname), blocked: "the proxy answered" }) });
    expect(got.drafts).toEqual([]);
    expect(got.notes).toEqual([`${got.requests} of the ${got.requests} requests were not answered by the target: the proxy refused them, or nothing came back. What they would have shown is not known.`]);
  });
});

describe("a server that hides one file of the .git folder and not the next", () => {
  const CONFIG = '[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = https://deploy:s3cr3t-Token-91@git.wharf.test/shop.git\n';
  const only = (body: string, status = 200) =>
    checkConfig({ baseUrl: "http://wharf.test/", scripts: [], seen: [], failed: [], ask: async (url) => (url.endsWith("/.git/config") ? { status, headers: {}, body } : { status: 404, headers: {}, body: "Not found" }), random: () => "x", local: false });

  it("is found by the configuration file, and nothing of that file is kept", async () => {
    const { drafts } = await only(CONFIG);
    expect(drafts.map((draft) => draft.ruleId)).toEqual(["config:git-folder"]);
    const [draft] = drafts;
    expect(draft).toMatchObject({ severity: "high", confidence: "high", location: { kind: "url", value: "http://wharf.test/.git/config", method: "GET" } });
    expect(draft?.description).toContain("answered with the content of a git repository's configuration file");
    expect(draft?.severityReasons[1]).toBe("Qaphela asked for `.git/HEAD`, which was not handed out, and for this file, and for nothing more of the folder.");
    // The address of the repository can carry a password.
    const stored = JSON.stringify(draft);
    for (const kept of ["s3cr3t", "deploy:", "repositoryformatversion", "git.wharf.test"]) expect(stored).not.toContain(kept);
    expect(stored).toContain("Content: not kept");
  });

  it("is not found by a page that only has such words in it, or by an answer that is no such file", async () => {
    for (const body of ["<html><body><pre>[core]\n\tbare = false\n</pre></body></html>", "[core]", "Our [core] values: url = https://wharf.test", "Not found", ""]) expect((await only(body)).drafts, body).toEqual([]);
  });

  it("is not found when the server says the file is not there, whatever the answer holds", async () => {
    for (const status of [404, 403, 500, 302]) expect((await only(CONFIG, status)).drafts, String(status)).toEqual([]);
  });

  it("is not asked for when HEAD was handed out", async () => {
    const asked: string[] = [];
    await checkConfig({ baseUrl: "http://wharf.test/", scripts: [], seen: [], failed: [], ask: async (url) => (asked.push(url), url.endsWith("/.git/HEAD") ? { status: 200, headers: {}, body: "ref: refs/heads/main\n" } : { status: 404, headers: {}, body: "" }), random: () => "x", local: false });
    expect(asked.filter((one) => one.includes("/.git/"))).toEqual(["http://wharf.test/.git/HEAD"]);
  });
});

describe("the target in a folder", () => {
  it("asks in the folder first, and at the root of the site too", async () => {
    const asked: string[] = [];
    await checkConfig({ baseUrl: "http://wharf.test/shop/index.php", scripts: [], seen: [], failed: [], ask: async (url) => (asked.push(url), { status: 404, headers: {}, body: "" }), random: () => "x", local: false });
    expect(asked.slice(0, 4)).toEqual(["http://wharf.test/shop/.git/HEAD", "http://wharf.test/shop/.git/config", "http://wharf.test/.git/HEAD", "http://wharf.test/.git/config"]);
    expect(asked).toContain("http://wharf.test/shop/.env");
    expect(asked).toContain("http://wharf.test/.env.bak");
    expect(asked).toContain("http://wharf.test/shop/x");
  });

  it("asks no more folders and scripts than its limits, and says so", async () => {
    const seen = Array.from({ length: 30 }, (_, i) => `${BASE}/f${String(i).padStart(2, "0")}/a.png`);
    const scripts = Array.from({ length: 30 }, (_, i) => `${BASE}/s${String(i).padStart(2, "0")}.js`);
    const got = await run("fixed", { seen, scripts });
    expect(got.asked.filter((one) => /\/f\d\d\/$/.test(one))).toHaveLength(MOST_FOLDERS);
    expect(got.asked.filter((one) => /\/s\d\d\.js$/.test(one))).toHaveLength(MOST_SCRIPTS);
    expect(got.notes).toEqual([`The crawl found 30 folders. The first ${MOST_FOLDERS} were asked for a listing.`, `The crawl found 30 scripts. The first ${MOST_SCRIPTS} were asked for a source map.`]);
  });

  it("an address that failed during the crawl is asked again, and filed under its own address", async () => {
    const trace: ConfigAnswer = { status: 500, headers: { "content-type": "text/html" }, body: "Traceback (most recent call last):\n  File \"/app/views.py\", line 9" };
    const got = await run("fixed", { failed: [`${BASE}/report?id=7`], ask: async (url) => (url.includes("/report") ? trace : { status: 404, headers: {}, body: "Not found" }) });
    expect(got.drafts.map((one) => [one.ruleId, one.location.value, one.description])).toEqual([["config:verbose-error", `${BASE}/report`, `The address ${BASE}/report answered 500 with a Python traceback in the page. The text of the page was not kept.`]]);
  });
});

describe("the forms", () => {
  it(".git/HEAD is a ref or a commit, and nothing else", () => {
    for (const yes of ["ref: refs/heads/main\n", "ref: refs/heads/feature/x-1", "a".repeat(40) + "\n"]) expect(looksLikeGitHead(yes), yes).toBe(true);
    for (const no of ["", "<html>ref: refs/heads/main</html>", "ref: refs/heads/main\nmore", "ref: somewhere", "a".repeat(39), "Not found"]) expect(looksLikeGitHead(no), no).toBe(false);
  });

  it("a file of settings is mostly lines of NAME=value, and only the names are given", () => {
    expect(envNames("# c\nA_B=1\nexport C='x y'\n\nd.e = 5\nA_B=2\n")).toEqual(["A_B", "C", "d.e"]);
    for (const no of ["", "A=1", "<html>\nA=1\nB=2", "<!-- x -->\nA=1\nB=2\nC=3\nD=4\nE=5\nF=6", "one line of text\nanother line\nA=1\nB=2", "a = b", "var x=1;\nfunction f(){return 2}\nlet y=3;"]) expect(envNames(no), no).toBeNull();
    expect(JSON.stringify(envNames("PASSWORD=hunter2hunter2\nKEY=abcdef123456"))).toBe('["PASSWORD","KEY"]');
  });

  it("a listing is the page a web server writes for a folder", () => {
    for (const yes of ["<title>Index of /assets</title>", "<h1>Index of /x/</h1>", "<title>Directory listing for /</title>", "<h1>Directory listing for /a/</h1>", "<A HREF=\"/\">[To Parent Directory]</A>"]) expect(looksLikeListing(yes), yes).toBe(true);
    for (const no of ["<title>Index</title>", "<p>An index of /our products</p>", ""]) expect(looksLikeListing(no), no).toBe(false);
  });

  it("a trace is told from a plain error page", () => {
    const yes: [string, string][] = [
      ["Traceback (most recent call last):", "a Python traceback"],
      ["    at Object.handler (/app/server.js:10:5)", "a JavaScript stack trace"],
      ["<b>Warning</b>:  include(x.php): failed to open stream in <b>/var/www/a.php</b> on line <b>3</b>", "a PHP error with the file and the line"],
      ["PHP Fatal error:  Uncaught Error: x in /var/www/a.php on line 12", "a PHP error with the file and the line"],
      ["#0 /var/www/vendor/x/Router.php(120): App\\Kernel->handle()", "a PHP stack trace"],
      ["Symfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException", "the debug page of a PHP framework"],
      ["yii\\web\\NotFoundHttpException: Page not found", "the debug page of Yii"],
      ["\tat com.example.App.run(App.java:42)", "a Java stack trace"],
      ["Server Error in '/' Application.", "an ASP.NET error page"],
      ["You're seeing this error because you have <code>DEBUG = True</code>", "the debug page of Django"],
      ["SQLSTATE[42S02]: Base table or view not found", "an error of the database"],
    ];
    for (const [body, what] of yes) expect(traceIn(`<html>${body}</html>`), body).toBe(what);
    for (const no of ["Not found", "<h1>404</h1><p>The page could not be found.</p>", "Something went wrong. Please try again at 10:30.", "We are at capacity (please wait).", ""]) expect(traceIn(no), no).toBeNull();
  });

  it("a script names its map in its last such line, and a map inside the script is none", () => {
    expect(sourceMapOf("http://t/assets/app.js?v=2", "x\n//# sourceMappingURL=old.map\ny\n//# sourceMappingURL=app.js.map\n")).toBe("http://t/assets/app.js.map");
    expect(sourceMapOf("http://t/a/b.js", "/*# sourceMappingURL=/maps/b.map */")).toBe("http://t/maps/b.map");
    expect(sourceMapOf("http://t/a.js", "//@ sourceMappingURL=http://other.test/a.map")).toBe("http://other.test/a.map");
    expect(sourceMapOf("http://t/a.js", "//# sourceMappingURL=data:application/json;base64,e30=")).toBeNull();
    expect(sourceMapOf("http://t/a.js", "console.log(1)")).toBeNull();
  });

  it("a map is told from other JSON, and counted as far as it was read", () => {
    expect(sourcesOfMap('{"version":3,"sources":["a.ts","b.ts"],"sourcesContent":["x","y"],"mappings":"AA"}')).toEqual({ count: 2, withSource: true });
    expect(sourcesOfMap('{"version": 3, "sources": ["a.ts"], "mappings": ""}')).toEqual({ count: 1, withSource: false });
    // Cut in the middle of the list.
    expect(sourcesOfMap('{"version":3,"sources":["a.ts","b.ts","c')).toEqual({ count: 2, withSource: false });
    for (const no of ['{"version":2,"sources":[]}', '{"name":"x","version":"3.1.0"}', "<html>", "", '["version",3]', '{"version":3}']) expect(sourcesOfMap(no), no).toBeNull();
  });

  it("the folders are those the addresses lie in, on the target's own site, the shortest first", () => {
    expect(foldersOf(["http://t/a/b/c.js", "http://t/a/d.png", "http://t/x", "http://other/z/y.js", "not an address", "http://t/a/b/e.js?v=1"], "http://t/")).toEqual(["http://t/a/", "http://t/a/b/"]);
    expect(foldersOf(["http://t/z/y/x.js", "http://t/a/d.png"], "http://t/")).toEqual(["http://t/a/", "http://t/z/", "http://t/z/y/"]);
  });
});

describe("a map on another site", () => {
  it("is not asked for", async () => {
    const asked: string[] = [];
    await checkConfig({ baseUrl: `${BASE}/`, scripts: [`${BASE}/a.js`], seen: [], failed: [], ask: async (url) => (asked.push(url), url.endsWith("a.js") ? { status: 200, headers: {}, body: "//# sourceMappingURL=http://cdn.other.test/a.js.map" } : { status: 404, headers: {}, body: "" }), random: () => "x", local: false });
    expect(asked.filter((one) => one.includes("other.test"))).toEqual([]);
  });

  it("a script that was cut is asked for the map of the usual name", async () => {
    const asked: string[] = [];
    const got = await checkConfig({
      baseUrl: `${BASE}/`,
      scripts: [`${BASE}/big.js?v=3`],
      seen: [],
      failed: [],
      ask: async (url) => (asked.push(url), url.includes("big.js.map") ? { status: 200, headers: {}, body: '{"version":3,"sources":["a.ts"],"mappings":""}' } : url.includes("big.js") ? { status: 200, headers: {}, body: "x".repeat(100), truncated: true } : { status: 404, headers: {}, body: "" }),
      random: () => "x",
      local: false,
    });
    expect(asked).toContain(`${BASE}/big.js.map`);
    expect(got.drafts.map((one) => one.ruleId)).toEqual(["config:source-map"]);
  });
});

describe("where the step is", () => {
  it("on Standard and Deep after the header checks, and not on Recon", () => {
    expect(planFor("recon").map((one) => one.tool)).not.toContain("config");
    for (const profile of ["standard", "deep"] as const) {
      const plan = planFor(profile).map((one) => one.tool);
      expect(plan.indexOf("config")).toBe(plan.indexOf("headers") + 1);
    }
  });
});

describe("a retest asks again for a source map that no script names any more", () => {
  const MAP = JSON.stringify({ version: 3, sources: ["webpack://wharf/src/index.ts"], mappings: "AAAA" });
  const run = async (again: string[] | undefined, answers: Record<string, ConfigAnswer>) => {
    const asked: string[] = [];
    const got = await checkConfig({
      baseUrl: `${BASE}/`,
      scripts: [`${BASE}/assets/app.js`],
      seen: [],
      failed: [],
      ...(again ? { again } : {}),
      ask: async (url) => (asked.push(url), answers[url] ?? { status: 404, headers: {}, body: "Not found" }),
      random: () => "x",
      local: false,
    });
    return { asked, maps: got.drafts.filter((one) => one.ruleId === "config:source-map") };
  };
  const SCRIPT = { [`${BASE}/assets/app.js`]: { status: 200, headers: {}, body: "console.log(1)" } };

  it("the map is still handed out: found, and the finding says that no script names it", async () => {
    const { asked, maps } = await run([`${BASE}/assets/app.js.map`], { ...SCRIPT, [`${BASE}/assets/app.js.map`]: { status: 200, headers: {}, body: MAP } });
    expect(asked).toContain(`${BASE}/assets/app.js.map`);
    expect(maps).toHaveLength(1);
    expect(maps[0]?.location).toEqual({ kind: "url", value: `${BASE}/assets/app.js.map`, method: "GET" });
    expect(maps[0]?.description).toContain("can be downloaded, though no script of the pages names it any more.");
  });

  it("the map is gone: asked for, and nothing is found", async () => {
    const { asked, maps } = await run([`${BASE}/assets/app.js.map`], SCRIPT);
    expect(asked).toContain(`${BASE}/assets/app.js.map`);
    expect(maps).toEqual([]);
  });

  it("an answer that is no source map is no finding", async () => {
    const { maps } = await run([`${BASE}/assets/app.js.map`], { ...SCRIPT, [`${BASE}/assets/app.js.map`]: { status: 200, headers: {}, body: "<html>Welcome</html>" } });
    expect(maps).toEqual([]);
  });

  it("without a retest nothing more is asked for", async () => {
    const { asked } = await run(undefined, { ...SCRIPT, [`${BASE}/assets/app.js.map`]: { status: 200, headers: {}, body: MAP } });
    expect(asked).not.toContain(`${BASE}/assets/app.js.map`);
  });

  it("only a map of the target itself is asked for, and each once", async () => {
    const { asked } = await run([`${BASE}/.env`, `${BASE}/assets/`, "http://other.test/a.js.map", "not an address.map", `${BASE}/assets/app.js.map`, `${BASE}/assets/app.js.map`, `${BASE}/b.js.map?v=2`], SCRIPT);
    expect(asked.filter((one) => one.includes(".map"))).toEqual([`${BASE}/assets/app.js.map`, `${BASE}/b.js.map?v=2`]);
    expect(asked.filter((one) => one.includes("other.test"))).toEqual([]);
    // The file of settings and the folder are asked for by their own checks, as always, and not once more.
    expect(asked.filter((one) => one === `${BASE}/.env`)).toHaveLength(1);
  });

  it("a map that a script names is not asked for twice", async () => {
    const { asked, maps } = await run([`${BASE}/assets/app.js.map`], { [`${BASE}/assets/app.js`]: { status: 200, headers: {}, body: "x\n//# sourceMappingURL=app.js.map\n" }, [`${BASE}/assets/app.js.map`]: { status: 200, headers: {}, body: MAP } });
    expect(asked.filter((one) => one === `${BASE}/assets/app.js.map`)).toHaveLength(1);
    expect(maps[0]?.description).toContain("of the script");
  });
});

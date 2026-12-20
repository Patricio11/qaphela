import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { correlateSettings, type Ruled } from "@/lib/engine/correlate";
import { foundLines } from "@/lib/engine/impact";
import { detectStack } from "@/lib/engine/stack";
import type { ConfigAnswer } from "@/lib/runners/config";
import { checkFramework, composerInstalled, FRAMEWORK_CHECKS, ignitionHealth, laravelLogLines, looksLikeDashboard, looksLikeDevManifest } from "@/lib/runners/framework";
import { packSentences } from "@/lib/scan/source-sentences";
import { createFrameworkApp, FRAMEWORK_ANSWERS, LOG_SECRET } from "../fixtures/framework-app.mjs";

const servers: { close: () => void; closeAllConnections: () => void }[] = [];
afterEach(() => {
  for (const one of servers.splice(0)) {
    one.closeAllConnections();
    one.close();
  }
});

async function run(kind: "laravel" | "nextjs", mode: "open" | "closed" | "every", over: Partial<Parameters<typeof checkFramework>[0]> = {}) {
  const app = createFrameworkApp({ kind, mode });
  servers.push(app.server);
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  const ask = async (url: string): Promise<ConfigAnswer> => {
    const got = await fetch(url, { redirect: "manual" });
    return { status: got.status, headers: Object.fromEntries(got.headers), body: await got.text() };
  };
  const result = await checkFramework({ baseUrl: `${base}/`, packs: [kind], ask, local: false, ...over });
  return { ...result, base, app, rules: result.drafts.map((one) => one.ruleId.replace("config:", "")).sort() };
}

describe("the live checks of the Laravel pack", () => {
  it("find each thing that the open copy hands out, once, with one read each", async () => {
    const got = await run("laravel", "open");
    expect(got.rules).toEqual(FRAMEWORK_ANSWERS.laravel);
    expect(got.requests).toBe(5);
    expect(got.ran).toEqual({ laravel: { checks: 5, found: 5 } });
    expect(got.app.opened.every((one) => one.startsWith("GET "))).toBe(true);
    const by = Object.fromEntries(got.drafts.map((one) => [one.ruleId, one]));
    expect(by["config:laravel-debug"]).toMatchObject({ tool: "config", severity: "high", confidence: "high", category: "config", cwe: "CWE-489", title: "Laravel runs in debug mode", location: { kind: "url", value: `${got.base}/_ignition/health-check`, method: "GET" } });
    expect(by["config:laravel-debug"]?.description).toContain("It says can_execute_commands: false.");
    expect(by["config:laravel-telescope"]).toMatchObject({ severity: "high", category: "info_leak", cwe: "CWE-200" });
    expect(by["config:laravel-horizon"]?.severity).toBe("medium");
    expect(by["config:laravel-log"]?.description).toContain("The answer has 3 lines of the form that Laravel writes into its log. The text was not kept.");
    expect(by["config:laravel-vendor"]?.description).toContain("It names 3 packages. The list was not kept.");
  });

  it("keep nothing of what a log or a list holds", async () => {
    const got = await run("laravel", "open");
    const everything = JSON.stringify(got.drafts);
    expect(everything).not.toContain(LOG_SECRET);
    expect(everything).not.toContain("SQLSTATE");
    expect(everything).not.toContain("guzzlehttp");
  });

  it("report nothing for the same application set up for others, and nothing for one that answers every address with its front page", async () => {
    expect((await run("laravel", "closed")).drafts).toEqual([]);
    const every = await run("laravel", "every");
    expect(every.drafts).toEqual([]);
    expect(every.ran).toEqual({ laravel: { checks: 5, found: 0 } });
  });

  it("are not sent where the pack was not picked", async () => {
    const got = await run("laravel", "open", { packs: [] });
    expect(got).toMatchObject({ drafts: [], requests: 0, ran: {} });
    expect(got.app.opened).toEqual([]);
    expect((await run("laravel", "open", { packs: ["nextjs"] })).drafts).toEqual([]);
  });

  it("rate a tool for development as Info on a local address, and a file that is handed out as what it is", async () => {
    const got = await run("laravel", "open", { local: true });
    const by = Object.fromEntries(got.drafts.map((one) => [one.ruleId.replace("config:", ""), one]));
    for (const rule of ["laravel-debug", "laravel-telescope", "laravel-horizon"]) {
      expect(by[rule]?.severity, rule).toBe("info");
      expect(by[rule]?.severityReasons.at(-1)).toContain("Lowered to Info");
    }
    expect(by["laravel-log"]?.severity).toBe("high");
    expect(by["laravel-vendor"]?.severity).toBe("medium");
  });

  it("an answer that the proxy made is not the target's", async () => {
    const got = await checkFramework({ baseUrl: "http://heron.test/", packs: ["laravel"], local: false, ask: async () => ({ status: 200, headers: {}, body: '{"can_execute_commands":true}', blocked: "the proxy answered" }) });
    expect(got.drafts).toEqual([]);
  });

  it("ask under the folder of the target first, and at the root of the site second", async () => {
    const asked: string[] = [];
    await checkFramework({ baseUrl: "http://heron.test/shop/", packs: ["nextjs"], local: false, ask: async (url) => (asked.push(url), { status: 404, headers: {}, body: "" }) });
    expect(asked).toEqual(["http://heron.test/shop/_next/static/development/_buildManifest.js", "http://heron.test/_next/static/development/_buildManifest.js"]);
  });
});

describe("the live check of the Next.js pack", () => {
  it("knows a development server by the list of pages that only it writes", async () => {
    const got = await run("nextjs", "open");
    expect(got.rules).toEqual(FRAMEWORK_ANSWERS.nextjs);
    expect(got.drafts[0]).toMatchObject({ severity: "medium", cwe: "CWE-489", title: "The target is a Next.js development server" });
    expect((await run("nextjs", "closed")).drafts).toEqual([]);
    expect((await run("nextjs", "every")).drafts).toEqual([]);
  });
});

describe("the form of each thing", () => {
  it("is read narrowly", () => {
    expect(ignitionHealth('{"can_execute_commands":true}')).toBe(true);
    expect(ignitionHealth(' {"can_execute_commands": false}\n')).toBe(false);
    expect(ignitionHealth('{"status":"ok"}')).toBeNull();
    expect(ignitionHealth('<html>{"can_execute_commands":true}</html>')).toBeNull();
    expect(looksLikeDashboard('<div id="telescope"></div><script src="/vendor/telescope/app.js"></script>', "telescope")).toBe(true);
    expect(looksLikeDashboard("<h1>Telescope</h1><p>Our telescope shop</p>", "telescope")).toBe(false);
    expect(looksLikeDashboard('<div id="telescope"></div>', "horizon")).toBe(false);
    expect(laravelLogLines("[2026-12-01 08:00:01] local.ERROR: x\n[2026-12-01T08:00:02+00:00] production.INFO: y\n")).toBe(2);
    expect(laravelLogLines("<html>[2026-12-01 08:00:01] local.ERROR: x</html>")).toBe(0);
    expect(laravelLogLines("2026-12-01 a line of another log")).toBe(0);
    expect(composerInstalled('{"packages":[{"name":"a/b"},{"name":"c/d"}]}')).toBe(2);
    expect(composerInstalled('{"name":"a/b"}')).toBe(0);
    expect(composerInstalled("<html>")).toBe(0);
    expect(looksLikeDevManifest("self.__BUILD_MANIFEST = {}")).toBe(true);
    expect(looksLikeDevManifest("<html>self.__BUILD_MANIFEST = {}</html>")).toBe(false);
  });

  it("every check is one read of a fixed address, names a CWE, and says why and what to do", () => {
    expect(new Set(FRAMEWORK_CHECKS.map((one) => one.rule)).size).toBe(FRAMEWORK_CHECKS.length);
    expect(FRAMEWORK_CHECKS.map((one) => one.rule).sort()).toEqual([...FRAMEWORK_ANSWERS.laravel, ...FRAMEWORK_ANSWERS.nextjs].sort());
    for (const one of FRAMEWORK_CHECKS) {
      expect(one.path, one.rule).toMatch(/^[\w./-]+$/);
      expect(one.path.startsWith("/"), one.rule).toBe(false);
      expect(one.cwe, one.rule).toMatch(/^CWE-\d+$/);
      expect(one.why.length, one.rule).toBeGreaterThan(40);
      expect(one.remediation.length, one.rule).toBeGreaterThan(40);
      expect(one.rule.startsWith(one.pack === "nextjs" ? "next-" : "laravel-"), one.rule).toBe(true);
    }
  });

  it("the page of a finding says that the check is of a pack", () => {
    expect(foundLines([{ tool: "config", ruleId: "config:laravel-telescope", identity: null }], { verification: "unverified" }).join(" ")).toContain("asked for one address that only Laravel has, because the scan saw that the target is built on it");
    expect(foundLines([{ tool: "config", ruleId: "config:env-file", identity: null }], { verification: "unverified" }).join(" ")).toContain("files and folders that a server should not hand out");
  });
});

describe("a setting in the source and the same setting on the running target", () => {
  const source: Ruled = { id: "s", location: { kind: "file", value: "config/app.php", line: 5 }, cwe: "CWE-489", lastSeenAt: 10, rules: ["opengrep:laravel-debug-on-by-default"], severity: "medium" };
  const running: Ruled = { id: "r", location: { kind: "url", value: "http://heron.test/_ignition/health-check", method: "GET" }, cwe: "CWE-489", lastSeenAt: 10, rules: ["config:laravel-debug"], severity: "high" };

  it("are one pair, with the running finding in front", () => {
    expect(correlateSettings([source], [running])).toEqual([{ sourceId: "s", runningId: "r", route: "", file: "config/app.php", about: "the debug mode of Laravel, which config/app.php sets" }]);
  });

  it("are not joined by anything less than both rules of one line", () => {
    expect(correlateSettings([{ ...source, rules: ["opengrep:laravel-csrf-off"] }], [running])).toEqual([]);
    expect(correlateSettings([source], [{ ...running, rules: ["config:laravel-telescope"] }])).toEqual([]);
    expect(correlateSettings([source], [])).toEqual([]);
  });

  it("the source finding does not go behind one that was seen less lately, or one that is rated lower", () => {
    expect(correlateSettings([source], [{ ...running, lastSeenAt: 9 }])).toEqual([]);
    // On a local address the running finding is Info. What the source says still counts for the next server.
    expect(correlateSettings([source], [{ ...running, severity: "info" }])).toEqual([]);
    expect(correlateSettings([source], [{ ...running, severity: "medium" }])).toHaveLength(1);
  });
});

describe("what the scan says of a pack", () => {
  it("knows Laravel by its pair of cookies where the session cookie has the name of the application", () => {
    expect(detectStack({ manifests: {}, files: [], headers: { "set-cookie": "XSRF-TOKEN=a; path=/, heron_session=b; path=/; httponly" } })).toEqual([{ pack: "laravel", label: "Laravel", why: ["The running target sets the cookie XSRF-TOKEN and a session cookie, as Laravel does."], source: false }]);
    expect(detectStack({ manifests: {}, files: [], headers: { "set-cookie": "heron_session=b; path=/" } })).toEqual([]);
    expect(detectStack({ manifests: {}, files: [], headers: { "set-cookie": "XSRF-TOKEN=a; path=/" } })).toEqual([]);
  });

  it("says what the rules and the checks of a pack did, each only where it ran", () => {
    const base = { pack: "laravel", label: "Laravel", why: [] };
    expect(packSentences({ ...base, rules: 6, found: 2, live: { checks: 5, found: 1 } })).toEqual(["The 6 rules for Laravel read the source and reported 2 places.", "The 5 checks for Laravel asked the running target, and 1 found what it looks for."]);
    expect(packSentences({ ...base, live: { checks: 5, found: 0 } })).toEqual(["The 5 checks for Laravel asked the running target, and none found what they look for."]);
    expect(packSentences({ ...base, rules: 6, found: 0 })).toEqual(["The 6 rules for Laravel read the source and reported nothing."]);
  });
});

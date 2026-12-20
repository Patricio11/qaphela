import { describe, expect, it } from "vitest";
import { LINES, type Reported, sameWeakness, serverOf } from "@/lib/engine/same-weakness";
import type { FindingLocation } from "@/lib/engine/types";

let made = 0;
/** A finding as the rule sees it. Each one made is a moment younger than the one before. */
function finding(id: string, rule: string, location: FindingLocation | string, more: Partial<Reported> = {}): Reported {
  const [tool = ""] = rule.split(":");
  made += 1;
  return {
    id,
    rules: [{ tool, ruleId: rule }],
    location: typeof location === "string" ? { kind: "url", value: location, method: "GET" } : location,
    createdAt: made,
    lastSeenAt: 100,
    ...more,
  };
}
const cookie = (value: string, param: string): FindingLocation => ({ kind: "url", value, method: "GET", param });
/** `a>b`: a stands behind b. */
const pairs = (findings: Reported[]) => sameWeakness(findings).map((one) => `${one.findingId}>${one.leaderId}`);

const SITE = "http://shop.test";

describe("two tools, one weakness", () => {
  it("puts nuclei's cookie finding behind ZAP's, which names the cookie", () => {
    expect(pairs([finding("n", "nuclei:cookies-without-httponly", `${SITE}/`), finding("z", "zap:10010", cookie(`${SITE}/api/me`, "sid"))])).toEqual(["n>z"]);
  });

  it("says which weakness it is, in words", () => {
    const [one] = sameWeakness([finding("n", "nuclei:cookies-without-secure", `${SITE}/`), finding("z", "zap:10011", cookie(`${SITE}/`, "sid"))]);
    expect(one).toEqual({ findingId: "n", leaderId: "z", weakness: "cookie-secure", label: "a cookie that is also sent without encryption" });
  });

  it("puts ZAP and nuclei both behind our own check", () => {
    const all = [finding("n", "nuclei:missing-cookie-samesite-strict", `${SITE}/`), finding("z", "zap:10054-1", cookie(`${SITE}/a`, "sid")), finding("h", "headers:cookie-samesite", cookie(`${SITE}/`, "sid"))];
    expect(pairs(all)).toEqual(["n>h", "z>h"]);
  });

  it("makes no chain: what stands behind another leads nothing", () => {
    const all = [finding("n", "nuclei:cookies-without-httponly", `${SITE}/`), finding("z", "zap:10010", cookie(`${SITE}/`, "sid")), finding("h", "session:cookie-httponly", cookie(`${SITE}/login`, "sid"))];
    const leaders = new Set(sameWeakness(all).map((one) => one.leaderId));
    expect([...leaders]).toEqual(["h"]);
  });

  it("joins the host's finding of testssl to the address's finding of ZAP", () => {
    const all = [finding("t", "testssl:HSTS", { kind: "host", value: "shop.test", port: 443, protocol: "tls" }), finding("z", "zap:10035-1", "https://shop.test/")];
    expect(pairs(all)).toEqual(["t>z"]);
  });

  it("joins the Server header of httpx to ZAP's, though one names a parameter and the other a different page", () => {
    expect(pairs([finding("x", "httpx:server-header", cookie(`${SITE}/`, "server")), finding("z", "zap:10036-2", `${SITE}/api/me`)])).toEqual(["x>z"]);
  });

  it("joins the .git folder as three tools found it, each at another file of it", () => {
    const all = [finding("n", "nuclei:git-config", `${SITE}/.git/config`), finding("z", "zap:40035", `${SITE}/.git/config`), finding("c", "config:git-folder", `${SITE}/.git/HEAD`)];
    expect(pairs(all)).toEqual(["n>c", "z>c"]);
  });

  it("joins a file of settings and a folder that lists its files by their route", () => {
    expect(pairs([finding("z", "zap:40034", `${SITE}/.env`), finding("c", "config:env-file", `${SITE}/.env`)])).toEqual(["z>c"]);
    expect(pairs([finding("z", "zap:10033", `${SITE}/uploads/`), finding("c", "config:directory-listing", `${SITE}/uploads/`)])).toEqual(["z>c"]);
  });

  it("puts the younger of two that say it equally well behind the older", () => {
    expect(pairs([finding("a", "zap:10036", `${SITE}/`), finding("b", "zap:10036", `${SITE}/api/me`)])).toEqual(["b>a"]);
  });

  it("puts a finding that names no cookie behind every leader, whichever tool each is from", () => {
    const all = [finding("n", "nuclei:cookies-without-httponly", `${SITE}/`), finding("z", "zap:10010", cookie(`${SITE}/`, "sid")), finding("h", "headers:cookie-httponly", cookie(`${SITE}/`, "theme"))];
    expect(pairs(all)).toEqual(["n>h", "n>z"]);
  });

  it("puts a finding that names no cookie behind every one that names one", () => {
    const all = [finding("n", "nuclei:cookies-without-httponly", `${SITE}/`), finding("s", "zap:10010", cookie(`${SITE}/`, "sid")), finding("t", "zap:10010", cookie(`${SITE}/`, "theme"))];
    expect(pairs(all)).toEqual(["n>s", "n>t"]);
  });
});

describe("what is not joined", () => {
  it("two cookies with two names", () => {
    expect(pairs([finding("s", "zap:10010", cookie(`${SITE}/`, "sid")), finding("t", "headers:cookie-httponly", cookie(`${SITE}/`, "theme"))])).toEqual([]);
  });

  it("a finding that names a cookie, behind one that names none", () => {
    const all = [finding("n", "nuclei:cookies-without-httponly", `${SITE}/`), finding("o", "nuclei:cookies-without-httponly", cookie(`${SITE}/`, "sid"))];
    expect(pairs(all)).toEqual([]);
  });

  it("two weaknesses of one cookie", () => {
    expect(pairs([finding("a", "zap:10010", cookie(`${SITE}/`, "sid")), finding("b", "nuclei:cookies-without-secure", `${SITE}/`)])).toEqual([]);
  });

  it("the same weakness on two servers, or on two ports of one", () => {
    expect(pairs([finding("n", "nuclei:git-config", "http://a.test/.git/config"), finding("c", "config:git-folder", "http://b.test/.git/HEAD")])).toEqual([]);
    expect(pairs([finding("x", "httpx:server-header", "http://a.test:8080/"), finding("z", "zap:10036", "http://a.test/")])).toEqual([]);
  });

  it("a .git folder that is reached through a fault of the server's paths", () => {
    const all = [finding("o", "nuclei:git-config-nginxoffbyslash", `${SITE}//static../.git/config`), finding("c", "config:git-folder", `${SITE}/.git/HEAD`)];
    expect(pairs(all)).toEqual([]);
    // Also when a rule of the table reports such an address.
    expect(pairs([finding("n", "nuclei:git-config", `${SITE}//static../.git/config`), finding("c", "config:git-folder", `${SITE}/.git/HEAD`)])).toEqual([]);
  });

  it("a file whose name only begins with .git", () => {
    expect(pairs([finding("z", "zap:40035", `${SITE}/.gitignore`), finding("c", "config:git-folder", `${SITE}/.git/HEAD`)])).toEqual([]);
  });

  it("two .git folders in two folders", () => {
    expect(pairs([finding("n", "nuclei:git-config", `${SITE}/old/.git/config`), finding("c", "config:git-folder", `${SITE}/.git/HEAD`)])).toEqual([]);
  });

  it("another hidden file of ZAP's rule for many files", () => {
    expect(pairs([finding("z", "zap:40035", `${SITE}/.htpasswd`), finding("c", "config:git-folder", `${SITE}/.git/HEAD`)])).toEqual([]);
    expect(pairs([finding("z", "zap:40035", `${SITE}/.git/config`), finding("c", "config:env-file", `${SITE}/.env`)])).toEqual([]);
  });

  it("a hidden file of ZAP's that is a file of settings goes behind the file of settings, not the .git folder", () => {
    const all = [finding("z", "zap:40035", `${SITE}/.env`), finding("e", "config:env-file", `${SITE}/.env`), finding("c", "config:git-folder", `${SITE}/.git/HEAD`)];
    expect(pairs(all)).toEqual(["z>e"]);
  });

  it("two folders that each list their files", () => {
    expect(pairs([finding("z", "zap:10033", `${SITE}/backup/`), finding("c", "config:directory-listing", `${SITE}/uploads/`)])).toEqual([]);
  });

  it("a rule that only begins like one of the table", () => {
    expect(pairs([finding("a", "zap:100101", cookie(`${SITE}/`, "sid")), finding("h", "headers:cookie-httponly", cookie(`${SITE}/`, "sid"))])).toEqual([]);
    expect(pairs([finding("a", "zap:10010-x", cookie(`${SITE}/`, "sid")), finding("h", "headers:cookie-httponly", cookie(`${SITE}/`, "sid"))])).toEqual([]);
    expect(pairs([finding("a", "nuclei:cookies-without-httponly-2", `${SITE}/`), finding("h", "headers:cookie-httponly", cookie(`${SITE}/`, "sid"))])).toEqual([]);
  });

  it("a rule that is in no line", () => {
    expect(pairs([finding("a", "zap:10038-1", `${SITE}/`), finding("b", "nuclei:http-missing-security-headers", `${SITE}/`)])).toEqual([]);
  });

  it("a tool that has no rank, also under a rule name of the table", () => {
    const stranger = finding("s", "nuclei:cookies-without-httponly", `${SITE}/`, { rules: [{ tool: "other", ruleId: "nuclei:cookies-without-httponly" }] });
    expect(pairs([stranger, finding("z", "zap:10010", cookie(`${SITE}/`, "sid"))])).toEqual([]);
  });

  it("a finding in a file or of a package", () => {
    const file = finding("f", "config:git-folder", { kind: "file", value: ".git/config" });
    const pack = finding("p", "config:git-folder", { kind: "package", value: "git" });
    expect(pairs([file, pack, finding("n", "nuclei:git-config", `${SITE}/.git/config`)])).toEqual([]);
  });

  it("a finding behind one that the last scan did not see any more", () => {
    const old = finding("h", "headers:cookie-httponly", cookie(`${SITE}/`, "sid"), { lastSeenAt: 50 });
    expect(pairs([old, finding("z", "zap:10010", cookie(`${SITE}/`, "sid"), { lastSeenAt: 100 })])).toEqual([]);
    // The other way round it does: the one seen lately leads the one seen less lately.
    const late = finding("h", "headers:cookie-httponly", cookie(`${SITE}/`, "sid"), { lastSeenAt: 100 });
    expect(pairs([late, finding("z", "zap:10010", cookie(`${SITE}/`, "sid"), { lastSeenAt: 50 })])).toEqual(["z>h"]);
  });

  it("an address that cannot be read", () => {
    expect(pairs([finding("a", "zap:10036", "not an address"), finding("b", "httpx:server-header", "not an address")])).toEqual([]);
  });
});

describe("the parts", () => {
  it("a finding that several tools reported leads by the best of them", () => {
    const both = finding("b", "zap:10010", cookie(`${SITE}/`, "sid"), { rules: [{ tool: "zap", ruleId: "zap:10010" }, { tool: "headers", ruleId: "headers:cookie-httponly" }] });
    const alone = finding("a", "zap:10010", cookie(`${SITE}/x`, "sid"), { createdAt: 0 });
    expect(pairs([alone, both])).toEqual(["a>b"]);
  });

  it("gives the same answer in any order", () => {
    const all = [finding("n", "nuclei:git-config", `${SITE}/.git/config`), finding("z", "zap:40035", `${SITE}/.git/config`), finding("c", "config:git-folder", `${SITE}/.git/HEAD`)];
    expect(pairs([...all].reverse())).toEqual(pairs(all));
  });

  it("knows the port an address has without saying it", () => {
    expect(serverOf({ kind: "url", value: "https://Shop.test/a" })).toBe("shop.test:443");
    expect(serverOf({ kind: "url", value: "http://shop.test/a" })).toBe("shop.test:80");
    expect(serverOf({ kind: "host", value: "Shop.test", port: 443 })).toBe("shop.test:443");
    expect(serverOf({ kind: "file", value: "a.php" })).toBeNull();
  });

  it("has no rule in a line twice, and every rule names its tool", () => {
    for (const line of LINES) {
      expect(new Set(line.rules).size).toBe(line.rules.length);
      for (const rule of line.rules) expect(rule).toMatch(/^(headers|session|config|payment-pages|zap|httpx|testssl|nuclei|routes|opengrep):\S+$/);
    }
    expect(new Set(LINES.map((line) => line.weakness)).size).toBe(LINES.length);
  });
});

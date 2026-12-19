import { describe, expect, it } from "vitest";
import { type Candidate, judgeFile, judgeScript, LINES, markerUrl, MOST_FILES, MOST_SCRIPTS, planVerification, type Probe, type Stored, verdictDraft } from "@/lib/engine/verify";
import { browserName, dumpDomCommand } from "@/lib/runners/chromium";
import { planFor } from "@/lib/scan/plan";

const SITE = "http://shop.test";
const NUMBERS: [number, number] = [10_007, 20_011];
const PRODUCT = String(10_007 * 20_011);
const XSS = `${SITE}/search?q=${encodeURIComponent("</p><scrIpt>alert(1);</scRipt><p>")}&page=2`;

function candidate(rule: string, url: string, more: Partial<Candidate> & { param?: string; method?: string } = {}): Candidate {
  const { param, method, ...rest } = more;
  return { fingerprint: `${rule} ${url}`, rules: [rule], location: { kind: "url", value: url, method: method ?? "GET", ...(param ? { param } : {}) }, signedInOnly: false, ...rest };
}
const plan = (candidates: Candidate[], scripts = true) => planVerification(candidates, { scripts, numbers: () => NUMBERS });
const file = (url: string, form: Extract<Probe, { method: "file" }>["form"]): Extract<Probe, { method: "file" }> => ({ method: "file", fingerprint: "f", url, form, rule: "nuclei:git-config" });
const answer = (body: string, status = 200, contentType = "text/plain") => ({ status, body, contentType });

const GIT_CONFIG = '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote "origin"]\n\turl = https://example.test/shop.git\n';

describe("what is tested again", () => {
  it("fetches a file again that a scanner said is handed out, without the query", () => {
    expect(plan([candidate("nuclei:git-config", `${SITE}/.git/config?x=1`)]).probes).toEqual([
      { method: "file", fingerprint: `nuclei:git-config ${SITE}/.git/config?x=1`, url: `${SITE}/.git/config`, form: "git-config", rule: "nuclei:git-config" },
    ]);
  });

  it("knows the form by the path, for ZAP's rule of many hidden files too", () => {
    const forms = (url: string, rule = "zap:40035") => plan([candidate(rule, url)]).probes.map((probe) => (probe.method === "file" ? probe.form : probe.method));
    expect(forms(`${SITE}/.git/config`)).toEqual(["git-config"]);
    expect(forms(`${SITE}/old/.git/HEAD`)).toEqual(["git-head"]);
    expect(forms(`${SITE}/.env.bak`)).toEqual(["env"]);
    expect(forms(`${SITE}/.env`, "zap:40034")).toEqual(["env"]);
    expect(forms(`${SITE}/openapi.json`, "nuclei:openapi")).toEqual(["openapi"]);
    expect(forms(`${SITE}/api/swagger`, "nuclei:swagger-api")).toEqual(["openapi"]);
    expect(forms(`${SITE}/metrics`, "nuclei:prometheus-metrics")).toEqual(["metrics"]);
    // A hidden file whose form is not known is not tested.
    expect(forms(`${SITE}/.htpasswd`)).toEqual([]);
    expect(forms(`${SITE}/.git/index`, "nuclei:git-config")).toEqual([]);
  });

  it("stands a ZAP rule for its numbered forms, and for nothing that only begins like it", () => {
    expect(plan([candidate("zap:40012-1", XSS, { param: "q" })]).probes).toHaveLength(1);
    expect(plan([candidate("zap:400121", XSS, { param: "q" })]).probes).toHaveLength(0);
    expect(plan([candidate("zap:40012-x", XSS, { param: "q" })]).probes).toHaveLength(0);
    expect(plan([candidate("nuclei:git-config-2", `${SITE}/.git/config`)]).probes).toHaveLength(0);
    expect(plan([candidate("nuclei:git-config-nginxoffbyslash", `${SITE}/.git/config`)]).probes).toHaveLength(0);
  });

  it("leaves a rule alone that is not in the table, and says nothing of it", () => {
    expect(plan([candidate("zap:10038-1", `${SITE}/`), candidate("nuclei:tech-detect", `${SITE}/.git/config`)])).toEqual({ probes: [], left: [] });
  });

  it("leaves a finding alone that was seen signed in only, and says why", () => {
    const result = plan([candidate("nuclei:git-config", `${SITE}/.git/config`, { signedInOnly: true })]);
    expect(result.probes).toEqual([]);
    expect(result.left).toEqual(["Not tested again: nuclei:git-config at /.git/config was seen signed in only, and this step asks as a visitor."]);
  });

  it("leaves a finding alone that was not found with a read", () => {
    const result = plan([candidate("zap:40012", XSS, { param: "q", method: "POST" })]);
    expect(result.probes).toEqual([]);
    expect(result.left[0]).toMatch(/was found with POST, and this step only reads\.$/);
  });

  it("leaves a finding in a file or of a package alone", () => {
    expect(plan([{ fingerprint: "f", rules: ["nuclei:git-config"], location: { kind: "file", value: ".git/config" }, signedInOnly: false }])).toEqual({ probes: [], left: [] });
  });

  it("loads a page in a browser on a Deep scan only", () => {
    const one = [candidate("zap:40012", XSS, { param: "q" })];
    expect(plan(one, true).probes.map((probe) => probe.method)).toEqual(["script"]);
    const standard = plan(one, false);
    expect(standard.probes).toEqual([]);
    expect(standard.left[0]).toMatch(/A page with a script in its address is loaded on a Deep scan only\.$/);
    // A file is fetched again on every profile.
    expect(plan([candidate("nuclei:git-config", `${SITE}/.git/config`)], false).probes).toHaveLength(1);
  });

  it("stops at the most pages and the most files, and says what was left", () => {
    const pages = Array.from({ length: MOST_SCRIPTS + 2 }, (_, n) => candidate("zap:40012", `${SITE}/p${String(n).padStart(2, "0")}?q=${encodeURIComponent("<script>alert(1)</script>")}`, { param: "q" }));
    const many = plan(pages);
    expect(many.probes).toHaveLength(MOST_SCRIPTS);
    expect(many.left).toHaveLength(2);
    expect(many.left[0]).toMatch(/This step loads 20 pages in a browser at most\.$/);
    const files = Array.from({ length: MOST_FILES + 1 }, (_, n) => candidate("nuclei:git-config", `${SITE}/d${String(n).padStart(2, "0")}/.git/config`));
    expect(plan(files).probes).toHaveLength(MOST_FILES);
    expect(plan(files).left).toHaveLength(1);
  });

  it("gives the same plan in any order", () => {
    const all = [candidate("nuclei:git-config", `${SITE}/.git/config`), candidate("nuclei:openapi", `${SITE}/openapi.json`), candidate("zap:40012", XSS, { param: "q" })];
    expect(plan([...all].reverse())).toEqual(plan(all));
  });
});

describe("the mark that a script leaves", () => {
  it("puts the mark where the scanner's alert was, and changes nothing else of the address", () => {
    const marked = markerUrl(XSS, "q", NUMBERS)!;
    const url = new URL(marked.url);
    expect(url.searchParams.get("q")).toBe("</p><scrIpt>document.documentElement.dataset.qaphela=10007*20011;</scRipt><p>");
    expect(url.searchParams.get("page")).toBe("2");
    expect(`${url.origin}${url.pathname}`).toBe(`${SITE}/search`);
    expect(marked.expected).toBe(PRODUCT);
  });

  it("never has the product in the address, and no quote in the mark", () => {
    const marked = markerUrl(XSS, "q", NUMBERS)!;
    expect(decodeURIComponent(marked.url)).not.toContain(PRODUCT);
    expect(new URL(marked.url).searchParams.get("q")!.replace("</p><scrIpt>", "").replace(";</scRipt><p>", "")).not.toMatch(/['"`]/);
  });

  it("knows the other calls that scanners use", () => {
    for (const call of ["alert(1)", "alert( 1 )", "ALERT(1)", "alert(document.domain)", "alert('XSS')", 'alert("x")', "alert()"]) {
      const marked = markerUrl(`${SITE}/?q=${encodeURIComponent(`"><img src=x onerror=${call}>`)}`, "q", NUMBERS);
      expect(new URL(marked!.url).searchParams.get("q"), call).toBe('"><img src=x onerror=document.documentElement.dataset.qaphela=10007*20011>');
    }
  });

  it("sends nothing when the scanner's script has no call that it knows", () => {
    expect(markerUrl(`${SITE}/?q=${encodeURIComponent("<script>fetch('/x')</script>")}`, "q", NUMBERS)).toBeNull();
    expect(markerUrl(`${SITE}/?q=${encodeURIComponent("<script>myalert(1)</script>")}`, "q", NUMBERS)).toBeNull();
    expect(markerUrl(`${SITE}/?q=plain`, "q", NUMBERS)).toBeNull();
    expect(markerUrl(`${SITE}/?other=${encodeURIComponent("<script>alert(1)</script>")}`, "q", NUMBERS)).toBeNull();
    expect(markerUrl("not an address", "q", NUMBERS)).toBeNull();
    const result = plan([candidate("zap:40012", `${SITE}/?q=plain`, { param: "q" }), candidate("zap:40012", `${SITE}/a?q=${encodeURIComponent("<script>alert(1)</script>")}`)]);
    expect(result.probes).toEqual([]);
    expect(result.left).toHaveLength(2);
    expect(result.left[0]).toMatch(/has no call that can be changed into a harmless mark\.$/);
  });
});

describe("a file, fetched again", () => {
  it("is verified by its form", () => {
    const verdict = judgeFile(file(`${SITE}/.git/config`, "git-config"), answer(GIT_CONFIG));
    expect(verdict.verification).toBe("verified");
    expect(verdict.reason).toBe("Verified by a second fetch: the answer has the form of the configuration of a git repository.");
    expect(verdict.evidence).toEqual([`GET ${SITE}/.git/config`, "Signed in: no", "Status: 200", "Content type: text/plain", "The answer has the form of the configuration of a git repository.", "Content: not kept"]);
  });

  it("keeps nothing of the file", () => {
    const verdict = judgeFile(file(`${SITE}/.env`, "env"), answer("DB_PASSWORD=hunter2-very-secret\nAPP_KEY=base64:abcdef\n"));
    expect(verdict.verification).toBe("verified");
    expect(JSON.stringify(verdict)).not.toMatch(/hunter2|abcdef|DB_PASSWORD/);
  });

  it("is refuted when the answer is another thing with the scanner's word in it", () => {
    // The planted false positive: a page of notes that has the word a template looks for.
    for (const body of ["[core]\nNotes of the core team. Nothing of git is here.\n", "<html><body><pre>[core]\n\tbare = false</pre></body></html>", "<html><body><pre>\n[core]\n\tbare = false\n</pre></body></html>", "repositoryformatversion = 0\n", ""]) {
      const verdict = judgeFile(file(`${SITE}/.git/config`, "git-config"), answer(body));
      expect(verdict.verification, body).toBe("refuted");
      expect(verdict.reason).toBe("A second fetch did not find it: the answer does not have the form of the configuration of a git repository. The scanner matched a text in an answer. It may have changed since, or it was never such a file.");
    }
  });

  it("is refuted when the file is not there any more", () => {
    for (const status of [301, 401, 403, 404, 410]) {
      const verdict = judgeFile(file(`${SITE}/.git/config`, "git-config"), answer(GIT_CONFIG, status));
      expect(verdict.verification, String(status)).toBe("refuted");
      expect(verdict.reason).toContain(`the target answered ${status}.`);
    }
  });

  it("cannot tell when the target did not answer, is overloaded or has a fault, and never calls that refuted", () => {
    expect(judgeFile(file(`${SITE}/.git/config`, "git-config"), { status: 0, body: "", contentType: "", blocked: "the target did not answer" })).toEqual({
      reason: "A second fetch could not tell: the target did not answer.",
      evidence: [`GET ${SITE}/.git/config`, "Signed in: no", "No answer of the target."],
    });
    // The proxy's own answer has a status and is still not the target's.
    expect(judgeFile(file(`${SITE}/.git/config`, "git-config"), { status: 403, body: "", contentType: "", blocked: "out of scope" }).verification).toBeUndefined();
    expect(judgeFile(file(`${SITE}/.git/config`, "git-config"), answer("", 0)).verification).toBeUndefined();
    for (const status of [429, 500, 502, 503]) {
      const verdict = judgeFile(file(`${SITE}/.git/config`, "git-config"), answer(GIT_CONFIG, status));
      expect(verdict.verification, String(status)).toBeUndefined();
      expect(verdict.reason).toBe(`A second fetch could not tell: the target answered ${status}.`);
    }
  });

  it("knows each form, and what only looks like it", () => {
    const is = (form: Extract<Probe, { method: "file" }>["form"], body: string) => judgeFile(file(`${SITE}/x`, form), answer(body)).verification;
    expect(is("git-head", "ref: refs/heads/main\n")).toBe("verified");
    expect(is("git-head", "0123456789abcdef0123456789abcdef01234567\n")).toBe("verified");
    expect(is("git-head", "<html>ref: refs/heads/main</html>")).toBe("refuted");
    expect(is("git-head", "ref: refs/heads/main\nand more words\n")).toBe("refuted");
    expect(is("env", "A=1\nB=2\n")).toBe("verified");
    expect(is("env", "<p>A=1</p>")).toBe("refuted");
    expect(is("openapi", '{"openapi":"3.0.0","paths":{}}')).toBe("verified");
    expect(is("openapi", '{"swagger":"2.0","paths":{"/a":{}}}')).toBe("verified");
    expect(is("openapi", "openapi: 3.1.0\ninfo:\n  title: x\npaths:\n  /a: {}\n")).toBe("verified");
    expect(is("openapi", '{"openapi":"3.0.0"}')).toBe("refuted");
    expect(is("openapi", "openapi: 3.1.0\ninfo:\n  title: notes\n")).toBe("refuted");
    expect(is("openapi", '{"openapi":3,"paths":{}}')).toBe("refuted");
    expect(is("openapi", '{"openapi":"3.0.0","paths":null}')).toBe("refuted");
    expect(is("openapi", '{"openapi":"3.0.0","paths":{}')).toBe("refuted");
    expect(is("openapi", "<html>swagger: 2 paths:</html>")).toBe("refuted");
    expect(is("metrics", "# HELP http_requests_total The total.\n# TYPE http_requests_total counter\nhttp_requests_total{code=\"200\"} 1027\n")).toBe("verified");
    expect(is("metrics", "# TYPE up gauge\nup NaN\n")).toBe("verified");
    expect(is("metrics", "# TYPE of page: notes\n")).toBe("refuted");
    expect(is("metrics", "up 1\n")).toBe("refuted");
  });
});

describe("a page, loaded in a browser", () => {
  const probe: Extract<Probe, { method: "script" }> = { method: "script", fingerprint: "f", url: `${SITE}/search?q=x`, param: "q", expected: PRODUCT, rule: "zap:40012" };

  it("is verified when the mark is on the page", () => {
    const verdict = judgeScript(probe, `<html data-qaphela="${PRODUCT}"><head></head><body></body></html>`, "Chromium 158");
    expect(verdict.verification).toBe("verified");
    expect(verdict.reason).toBe("Verified in a browser: a script in the parameter q ran in the page. It set a mark and did nothing else.");
    expect(verdict.evidence).toEqual([
      `GET ${SITE}/search?q=x`,
      "Signed in: no",
      "Loaded in Chromium 158, in a container, through the proxy.",
      `The script in the parameter q multiplied two numbers and wrote the product to the page: ${PRODUCT}. Only a script that ran can do that.`,
    ]);
  });

  it("finds the mark among the other things a page has on that tag", () => {
    expect(judgeScript(probe, `<!DOCTYPE html><HTML lang="en" data-qaphela="${PRODUCT}" class="x"><body></body></html>`, "Chromium 158").verification).toBe("verified");
  });

  it("is refuted when the page came back and the script did not run", () => {
    // The planted false positive: the page shows the script as text.
    const shown = `<html><head></head><body><p>You searched for &lt;script&gt;document.documentElement.dataset.qaphela=10007*20011&lt;/script&gt;</p></body></html>`;
    const verdict = judgeScript(probe, shown, "Chromium 158");
    expect(verdict.verification).toBe("refuted");
    expect(verdict.reason).toMatch(/^A browser did not run it: the page came back, and the script in the parameter q did not run in Chromium 158\./);
    expect(verdict.evidence.at(-1)).toBe("The page was shown and the mark was not set.");
  });

  it("is not taken in by a mark that is anywhere but on the page's own tag, or that is another number", () => {
    expect(judgeScript(probe, `<html><body><div data-qaphela="${PRODUCT}"></div></body></html>`, "Chromium").verification).toBe("refuted");
    expect(judgeScript(probe, `<html><body>&lt;html data-qaphela="${PRODUCT}"&gt;</body></html>`, "Chromium").verification).toBe("refuted");
    expect(judgeScript(probe, `<html data-qaphela="1${PRODUCT}"><body></body></html>`, "Chromium").verification).toBe("refuted");
    expect(judgeScript(probe, `<html data-qaphela="10007*20011"><body></body></html>`, "Chromium").verification).toBe("refuted");
    expect(judgeScript(probe, `<html xdata-qaphela="${PRODUCT}"><body></body></html>`, "Chromium").verification).toBe("refuted");
  });

  it("cannot tell when the script is in the page and waits for a person, and never calls that refuted", () => {
    const mark = "document.documentElement.dataset.qaphela=10007*20011";
    const verdict = judgeScript(probe, `<html><body><a onmouseover="${mark}">x</a></body></html>`, "Chromium 158");
    expect(verdict).toEqual({
      reason: "A browser could not tell: the script in the parameter q is in the page, in onmouseover, which runs only when a person acts. This step loads the page and touches nothing.",
      evidence: [`GET ${SITE}/search?q=x`, "Signed in: no", "Loaded in Chromium 158, in a container, through the proxy.", "The page was shown and the mark was not set. The script is in the attribute onmouseover."],
    });
    for (const tag of [`<a HREF="javascript:${mark}">x</a>`, `<button onClick="1;${mark};2">x</button>`, `<form action="javascript:${mark}"></form>`, `<button formaction="javascript:${mark}">x</button>`]) {
      expect(judgeScript(probe, `<html><body>${tag}</body></html>`, "Chromium").verification).toBeUndefined();
    }
    // A handler the browser runs by itself had its chance. So had a script between tags, and text that is only shown.
    for (const tag of [`<img src="x" onerror="${mark}">`, `<IMG ONERROR="${mark}">`, `<body onload="${mark}">`, `<script>${mark}</script>`, `<p>onclick="${mark}"</p>`.replace(/"/g, "&quot;"), `<a title="${mark}">x</a>`, `<a data-onclick="${mark}">x</a>`]) {
      expect(judgeScript(probe, `<html><body>${tag}</body></html>`, "Chromium").verification).toBe("refuted");
    }
    // One that waits is enough, also next to one that does not.
    expect(judgeScript(probe, `<html><body><img onerror="${mark}"><a onclick="${mark}">x</a></body></html>`, "Chromium").verification).toBeUndefined();
  });

  it("cannot tell when the browser showed no page, and never calls that refuted", () => {
    for (const dom of [null, "", "Error: net::ERR_PROXY_CONNECTION_FAILED"]) {
      expect(judgeScript(probe, dom, "Chromium 158")).toEqual({
        reason: "A browser could not tell: it showed no page for the address.",
        evidence: [`GET ${SITE}/search?q=x`, "Signed in: no", "Loaded in Chromium 158, in a container, through the proxy.", "No page."],
      });
    }
  });
});

describe("what is stored", () => {
  const stored: Stored = {
    fingerprint: "abc",
    title: "Git Configuration - Detect",
    category: "info_leak",
    cwe: "CWE-200",
    severity: "medium",
    severityReasons: ["The nuclei template `git-config` rates this medium."],
    confidence: "medium",
    location: { kind: "url", value: `${SITE}/.git/config`, method: "GET" },
    description: "What nuclei said.",
    remediation: "How to fix it.",
    references: ["https://example.test/a"],
  };
  const probe = file(`${SITE}/.git/config`, "git-config");

  it("is an observation of its own on the same finding, and changes nothing but the verdict", () => {
    const draft = verdictDraft(stored, probe, judgeFile(probe, answer(GIT_CONFIG)));
    expect(draft).toMatchObject({ ...stored, tool: "verifier", ruleId: "verifier:second-fetch", toolSeverity: null, verification: "verified", seenAs: null });
    expect(draft.evidence).toEqual({
      kind: "text",
      text: `Verified by a second fetch: the answer has the form of the configuration of a git repository.\n\nGET ${SITE}/.git/config\nSigned in: no\nStatus: 200\nContent type: text/plain\nThe answer has the form of the configuration of a git repository.\nContent: not kept`,
    });
  });

  it("says refuted, and leaves the severity and the confidence as the scanner gave them", () => {
    const draft = verdictDraft(stored, probe, judgeFile(probe, answer("<html></html>")));
    expect([draft.verification, draft.severity, draft.confidence, draft.severityReasons]).toEqual(["refuted", "medium", "medium", stored.severityReasons]);
  });

  it("takes an older verdict back when it could not tell this time", () => {
    expect(verdictDraft(stored, probe, judgeFile(probe, answer("", 503))).verification).toBe("unverified");
  });

  it("names the browser's test by another rule", () => {
    const script: Probe = { method: "script", fingerprint: "abc", url: XSS, param: "q", expected: PRODUCT, rule: "zap:40012" };
    expect(verdictDraft(stored, script, judgeScript(script, null, "Chromium")).ruleId).toBe("verifier:browser");
  });
});

describe("the parts", () => {
  it("runs the browser without a window, through the proxy for local addresses too, and prints the page", () => {
    const cmd = dumpDomCommand({ url: XSS, proxyUrl: "http://egress:8080" });
    expect(cmd.at(-1)).toBe(XSS);
    expect(cmd.at(-2)).toBe("--dump-dom");
    expect(cmd).toEqual(expect.arrayContaining(["--headless", "--proxy-server=http://egress:8080", "--proxy-bypass-list=<-loopback>", "--user-data-dir=/tmp/profile", "--disable-background-networking"]));
    expect(cmd.filter((one) => /ignore-cert|disable-web-security|remote-debugging|allow-running-insecure/.test(one))).toEqual([]);
  });

  it("names the browser by its first number", () => {
    expect(browserName("Chromium 158.0.8127.36 Alpine Linux\n")).toBe("Chromium 158");
    expect(browserName("")).toBe("Chromium");
  });

  it("comes after every scanner, on Standard and Deep, and before the templates that change the target", () => {
    const tools = (profile: "recon" | "standard" | "deep") => planFor(profile, { changeTemplates: [{ id: "x" } as never] }).map((step) => step.tool);
    expect(tools("recon")).not.toContain("verify");
    for (const profile of ["standard", "deep"] as const) {
      const steps = tools(profile);
      expect(steps.filter((tool) => tool === "verify")).toHaveLength(1);
      for (const scanner of ["zap", "nuclei", "schemathesis", "config", "headers"]) expect(steps.indexOf("verify"), scanner).toBeGreaterThan(steps.lastIndexOf(scanner));
      expect(steps.indexOf("verify")).toBeLessThan(steps.indexOf("change-templates"));
    }
    expect(tools("deep").indexOf("verify")).toBeGreaterThan(tools("deep").indexOf("oob"));
  });

  it("has every rule once, each with its tool", () => {
    const rules = LINES.flatMap((line) => line.rules);
    expect(new Set(rules).size).toBe(rules.length);
    for (const rule of rules) expect(rule).toMatch(/^(zap|nuclei):\S+$/);
  });
});

import { describe, expect, it } from "vitest";
import type { ScanSummary } from "@/db/schema";
import type { FindingView } from "@/lib/findings/view";
import { csvCell, notTestedCsv, toCsv } from "@/lib/report/csv";
import { NEVER, notTested, type NotTestedInput, reasonOf, sentencesOf, SHOWN } from "@/lib/report/not-tested";
import { SARIF_VERSION, toSarif } from "@/lib/report/sarif";
import { buildScanReport, fileName, REPORT_SCHEMA, type ScanReportInput } from "@/lib/report/scan-report";

const egress = (more: Partial<ScanSummary["egress"]> = {}): ScanSummary["egress"] => ({ allowed: 100, refused: 0, refusedHosts: [], ...more });
const summary = (more: Partial<ScanSummary> = {}): ScanSummary => ({ egress: egress(), observations: 0, findingsNew: 0, findingsSeenBefore: 0, ...more });

/** A Standard scan that ran to its end, signed in as two accounts, with a source folder, that left nothing out. */
const whole = (more: Partial<NotTestedInput> = {}): NotTestedInput => ({
  kind: "scan",
  status: "done",
  profile: "standard",
  steps: [{ tool: "katana", identity: null, title: "Crawl the target and map what is there", status: "done", summary: "22 URLs in scope." }],
  summary: summary({ source: { state: "read", routes: 10, changing: 0, changingRoutes: [], unread: 0, unreadFiles: [], cut: false, tested: { routes: 10, asked: 10, never: [] } } }),
  identities: [{ label: "alice" }, { label: "bob" }],
  activeSignedIn: false,
  disposable: false,
  approved: false,
  notInProfile: [],
  access: [],
  accessNotes: [],
  held: [],
  unverified: 0,
  findings: 0,
  ...more,
});

const ids = (input: NotTestedInput) => notTested(input).map((group) => group.id);
const groupOf = (input: NotTestedInput, id: string) => notTested(input).find((group) => group.id === id);

describe("changes on a test system outside Docker (level 3)", () => {
  it("says that nobody checked whether anything left that system, and only then", () => {
    expect(ids(whole({ disposable: true, approved: true, uncontained: true }))).toContain("uncontained");
    expect(groupOf(whole({ disposable: true, approved: true, uncontained: true }), "uncontained")?.why).toContain("did not check its containment");
    expect(ids(whole({ disposable: true, approved: true }))).not.toContain("uncontained");
  });
});

describe("what a scan did not test", () => {
  it("always ends with what no scan of this kind tests, and never says that nothing was left", () => {
    const groups = notTested(whole());
    expect(groups.at(-1)?.id).toBe("never");
    expect(groups.at(-1)?.items).toEqual(NEVER.slice(0, SHOWN));
    // Even the most complete scan of this test only read, and changed nothing: both are said.
    expect(ids(whole())).toEqual(["profile", "signed-in", "changes", "never"]);
  });

  it("says that nothing behind a sign-in was tested when the scan had no identity", () => {
    expect(groupOf(whole({ identities: [] }), "signed-in")?.title).toBe("Nothing behind a sign-in");
  });

  it("says that one identity alone compares nothing between accounts", () => {
    expect(groupOf(whole({ identities: [{ label: "alice" }] }), "signed-in")?.items[0]).toContain("that takes two");
  });

  it("has no line about reading only where a person allowed attack requests as the identities", () => {
    expect(ids(whole({ profile: "deep", activeSignedIn: true }))).not.toContain("signed-in");
  });

  it("names a step that did not run with the step's own reason, and a step that failed apart from it", () => {
    const input = whole({
      steps: [
        { tool: "schemathesis", identity: null, title: "Test the API", status: "skipped", summary: "Not run: no OpenAPI specification was found on the target." },
        { tool: "zap", identity: "alice", title: "Scan with ZAP as alice", status: "failed", summary: "ZAP ended with 137." },
        { tool: "nuclei", identity: null, title: "Check for known CVEs", status: "queued", summary: null },
      ],
    });
    expect(groupOf(input, "steps-not-run")?.items).toEqual(["Test the API. Not run: no OpenAPI specification was found on the target.", "Check for known CVEs. It did not start."]);
    expect(groupOf(input, "steps-failed")?.items).toEqual(["Scan with ZAP as alice. ZAP ended with 137."]);
  });

  it("quotes the sentences in which a finished step says what it left, and no other sentence", () => {
    const input = whole({
      steps: [
        { tool: "katana", identity: null, title: "Crawl", status: "done", summary: "22 URLs in scope (21 new). The proxy refused 49 request(s) to 8 address(es) outside the scope. It did not open 6 address(es) that look like they sign out or change something." },
        { tool: "gitleaks", identity: null, title: "Secrets", status: "done", summary: "Read every commit: 4 places found. No value was read or tried." },
        { tool: "session", identity: "alice", title: "Session of alice", status: "done", summary: "Nothing could be tested. Signing out was not tested: Qaphela cannot make this kind of session again." },
      ],
    });
    expect(groupOf(input, "steps-said")?.items).toEqual([
      "Crawl: The proxy refused 49 request(s) to 8 address(es) outside the scope.",
      "Crawl: It did not open 6 address(es) that look like they sign out or change something.",
      "Session of alice: Nothing could be tested.",
      "Session of alice: Signing out was not tested: Qaphela cannot make this kind of session again.",
    ]);
  });

  it("does not cut a sentence at the point of a version or an address", () => {
    expect(sentencesOf("ZAP 2.17.1 passive scan of 12 URLs. It did not open /a.php there.")).toEqual(["ZAP 2.17.1 passive scan of 12 URLs.", "It did not open /a.php there."]);
  });

  it("says what the profile does not send, with the steps of other profiles and the methods the proxy refused", () => {
    const standard = groupOf(whole({ notInProfile: ["Probe with the out-of-band listener"], summary: summary({ egress: egress({ refusedMethods: { POST: 3, DELETE: 1 } }) }) }), "profile");
    expect(standard?.why).toContain("only reads");
    expect(standard?.items).toEqual(["Probe with the out-of-band listener", "1 request with DELETE refused by the proxy", "3 requests with POST refused by the proxy"]);
    expect(groupOf(whole({ profile: "deep" }), "profile")?.why).toContain("never PUT, DELETE or PATCH");
  });

  it("says that no test changed anything, and why, unless the target is disposable and the scan was approved", () => {
    expect(groupOf(whole(), "changes")?.why).toContain("not marked as holding only test data");
    expect(groupOf(whole({ disposable: true }), "changes")?.why).toContain("nobody approved");
    expect(ids(whole({ disposable: true, approved: true }))).not.toContain("changes");
  });

  it("says that the source was not read when the project has no source folder", () => {
    expect(groupOf(whole({ summary: summary() }), "source")?.title).toBe("The source was not read");
    expect(groupOf(whole({ summary: summary({ source: { state: "no-routes", routes: 0, changing: 0, changingRoutes: [], unread: 0, unreadFiles: [], cut: false } }) }), "source")?.title).toBe("No routes were read from the source");
    // Recon reads no source on purpose: its profile says so, and this group would say it twice.
    expect(ids(whole({ profile: "recon", summary: summary() }))).not.toContain("source");
  });

  it("counts every route of the source that no request went to, though the list it was given is cut", () => {
    const never = Array.from({ length: 40 }, (_, at) => ({ template: `/r${at}`, refused: at === 0 }));
    const group = groupOf(whole({ summary: summary({ source: { state: "read", routes: 2290, changing: 951, changingRoutes: [], unread: 0, unreadFiles: [], cut: false, tested: { routes: 2290, asked: 430, never } } }) }), "source-routes");
    expect(group?.count).toBe(1860);
    expect(group?.items).toHaveLength(SHOWN);
    expect(group?.items[0]).toBe("/r0 (refused)");
    expect(group?.more).toBe(1860 - SHOWN);
  });

  it("names what of the source was not read to the end and what was not understood", () => {
    const input = whole({
      summary: summary({ source: { state: "read", routes: 5, changing: 0, changingRoutes: [], unread: 2, unreadFiles: ["a.php", "b.php"], unfinished: ["/orders"], packages: { read: 3, unread: ["vendor/x"] }, cut: false, yii: { missed: 12, missedList: ["the rule dstv"], elsewhere: 24, packages: [], crowded: false, apps: [] } } }),
    });
    expect(groupOf(input, "source-unread")?.items).toEqual(["a.php", "b.php", "/orders (more code than is followed)", "the package vendor/x"]);
    expect(groupOf(input, "source-missed")).toMatchObject({ count: 12, items: ["the rule dstv"], more: 11 });
    // A group that names nothing says how many, and never "and 24 more" after an empty list.
    expect(groupOf(input, "source-elsewhere")).toMatchObject({ count: 24, items: [], more: 0 });
  });

  it("groups the routes that the access comparison did not open by their reason, the largest group first", () => {
    const cell = (label: string, outcome: "untested" | "allowed", detail: string) => ({ label, outcome, detail });
    const groups = notTested(
      whole({
        access: [
          { route: "/pay/refund", cells: [cell("Signed out", "untested", "Its source changes something when it is opened ($model->save in a.php)"), cell("alice", "untested", "Its source changes something when it is opened ($model->save in a.php)")] },
          { route: "/pay/void", cells: [cell("Signed out", "untested", "Its source changes something when it is opened (parent::save in b.php)"), cell("alice", "untested", "Its source changes something when it is opened (parent::save in b.php)")] },
          { route: "/orders", cells: [cell("Signed out", "allowed", "Links lead it to this page."), cell("alice", "untested", 'Not asked: not opened: its link says "Reset".')] },
          { route: "/home", cells: [cell("Signed out", "allowed", "Links lead it to this page."), cell("alice", "allowed", "Links lead it to this page.")] },
        ],
        accessNotes: ["1211 route(s) of the source that were not opened are not listed: the table holds 1000."],
      }),
    ).filter((group) => group.id.startsWith("access-"));
    expect(groups.map((group) => [group.title, group.items])).toEqual([
      ["Not opened by the access comparison: its source changes something when it is opened", ["/pay/refund", "/pay/void"]],
      ["Not opened by the access comparison: its link says a word that changes something", ["/orders (for alice)"]],
      ["Routes that are not in the access table", ["1211 route(s) of the source that were not opened are not listed: the table holds 1000."]],
    ]);
  });

  it("reads a reason without the code and the word that differ from route to route", () => {
    expect(reasonOf("Its source changes something when it is opened ($a->save in x.php)")).toBe("Its source changes something when it is opened.");
    expect(reasonOf("Not asked: The egress proxy did not answer in time..")).toBe("Not asked: The egress proxy did not answer in time.");
  });

  it("lists what the guard, the floor, the budget and the scope held back", () => {
    const input = whole({
      summary: summary({ egress: egress({ guardedPaths: ["/logout", "/orders/delete"], guardedProbes: 22, budget: { limit: 12000, refused: 40 }, refusedHosts: ["cdn.example:443"], refusedPaths: 3 }) }),
      held: ["POST https://shop.test/payments/pay"],
    });
    expect(groupOf(input, "guarded")).toMatchObject({ count: 2, items: ["/logout", "/orders/delete"] });
    expect(groupOf(input, "guarded")?.why).toContain("22 more were a scanner's own guess");
    expect(groupOf(input, "held")?.items).toEqual(["POST https://shop.test/payments/pay"]);
    expect(groupOf(input, "budget")?.count).toBe(40);
    expect(groupOf(input, "scope")?.why).toContain("3 requests to a path outside the scope of the target were refused");
  });

  it("says that a scan which failed or was cancelled did not reach its end, first of all", () => {
    expect(notTested(whole({ status: "failed" }))[0]?.id).toBe("scan-ended");
    expect(notTested(whole({ status: "cancelled" }))[0]?.title).toBe("The scan was cancelled");
  });

  it("counts the findings that no second method tested", () => {
    expect(groupOf(whole({ unverified: 7, findings: 9 }), "unverified")?.why).toContain('Of the 9 findings, 7 say "not verified"');
  });
});

const view = (more: Partial<FindingView> = {}): FindingView => ({
  id: "11111111-1111-4111-8111-111111111111",
  title: "SQL injection",
  category: "injection",
  cwe: "CWE-89",
  severity: "high",
  severityReasons: ["ZAP rated it High."],
  confidence: "medium",
  verification: "unverified",
  location: { kind: "url", value: "https://shop.test/search", method: "GET", param: "q" },
  description: "The parameter reaches a query.",
  remediation: "Use a prepared statement.",
  references: ["https://owasp.org/sqli"],
  status: "new",
  knownExploited: null,
  imported: null,
  targetName: "Shop",
  isNew: true,
  alsoReportedBy: ["nuclei"],
  evidence: [{ tool: "zap", ruleId: "40018", identity: null, evidence: { kind: "http", request: "GET /search?q=' HTTP/1.1", response: "HTTP/1.1 500" } }],
  ...more,
});

const input = (findings: FindingView[]): ScanReportInput => ({
  now: new Date("2026-12-25T10:00:00Z"),
  version: "0.1.0",
  scan: { id: "b1ac0a65-4fe8-4315-a2ef-6f005c377c97", kind: "scan", status: "done", profile: "standard", queuedAt: new Date("2026-12-25T09:00:00Z"), startedAt: new Date("2026-12-25T09:00:05Z"), finishedAt: new Date("2026-12-25T09:30:00Z"), error: null, imageSet: [{ key: "zap", ref: "zap@sha256:abc", id: null }], summary: summary({ observations: 4, urls: 22 }) },
  target: { name: "Shop", baseUrl: "https://shop.test/", scope: "shop.test:443 under /" },
  identities: [{ label: "alice", role: "customer" }],
  steps: [{ tool: "zap", identity: null, title: "Scan with ZAP", status: "done", summary: "Done." }],
  findings,
  more: new Map(findings.map((one) => [one.id, { fingerprint: `print-${one.id.slice(0, 4)}`, cvssVector: null }])),
  reach: new Map(),
  comparison: null,
  notTested: notTested(whole({ identities: [] })),
});

const fileFinding = view({ id: "22222222-2222-4222-8222-222222222222", title: "Raw query", severity: "medium", location: { kind: "file", value: "..\\app\\Http\\Orders Controller.php", line: 12 }, status: "false_positive", isNew: false, alsoReportedBy: [], evidence: [{ tool: "opengrep", ruleId: "php-raw-query", identity: null, evidence: { kind: "code", path: "app/Http/Orders Controller.php", startLine: 10, snippet: "DB::raw($q)" } }] });
const packageFinding = view({ id: "33333333-3333-4333-8333-333333333333", title: "lodash: prototype pollution", severity: "low", category: "deps", location: { kind: "package", value: "lodash", ecosystem: "npm" }, isNew: false, alsoReportedBy: [], evidence: [{ tool: "trivy", ruleId: "CVE-2020-8203", identity: null, evidence: { kind: "package", name: "lodash", version: "4.17.0" } }] });

describe("the report of a scan", () => {
  const report = buildScanReport(input([view(), fileFinding, packageFinding]));

  it("counts its own findings by severity and names every tool that reported one", () => {
    expect(report.schema).toBe(REPORT_SCHEMA);
    expect(report.counts).toEqual({ info: 0, low: 1, medium: 1, high: 1, critical: 0 });
    expect(report.totals).toMatchObject({ findings: 3, fresh: 1, observations: 4, urls: 22, requestsAllowed: 100 });
    expect(report.findings[0]).toMatchObject({ where: "GET https://shop.test/search [q]", tools: ["nuclei", "zap"], fingerprint: "print-1111" });
    expect(report.notTested.at(-1)?.id).toBe("never");
  });

  it("names its files by the scan and by nothing that a target chose", () => {
    expect(fileName(report, "sarif")).toBe("qaphela-scan-b1ac0a65.sarif");
  });
});

describe("the findings as SARIF", () => {
  const sarif = toSarif(buildScanReport(input([view(), fileFinding, packageFinding]))) as { version: string; $schema: string; runs: { tool: { driver: { name: string; rules: { id: string; properties: { tags: string[] } }[] } }; results: Record<string, unknown>[]; invocations: { executionSuccessful: boolean; toolExecutionNotifications: { descriptor: { id: string }; level: string; message: { text: string } }[] }[] }[] };
  const [run] = sarif.runs;
  const result = (at: number) => run!.results[at] as { ruleId: string; level: string; locations: Record<string, unknown>[]; partialFingerprints: Record<string, string>; baselineState: string; suppressions?: { kind: string }[]; properties: Record<string, unknown> };

  it("is one run of version 2.1.0 with a rule for every result", () => {
    expect(sarif.version).toBe(SARIF_VERSION);
    expect(sarif.$schema).toContain("sarif-schema-2.1.0");
    expect(sarif.runs).toHaveLength(1);
    expect(run!.tool.driver.name).toBe("Qaphela");
    const rules = run!.tool.driver.rules.map((rule) => rule.id);
    expect(rules).toEqual(["zap/40018", "opengrep/php-raw-query", "trivy/CVE-2020-8203"]);
    for (const one of run!.results) expect(rules).toContain((one as { ruleId: string }).ruleId);
    expect(run!.tool.driver.rules[0]?.properties.tags).toContain("external/cwe/cwe-89");
  });

  it("gives a severity as a level and in words, and makes up no score", () => {
    expect([result(0).level, result(1).level, result(2).level]).toEqual(["error", "warning", "note"]);
    expect(result(0).properties.severity).toBe("high");
    expect(JSON.stringify(sarif)).not.toContain("security-severity");
    expect(result(0).properties.cvssVector).toBeUndefined();
  });

  it("keeps the identity of a finding across scans, and says which are new", () => {
    expect(result(0).partialFingerprints).toEqual({ "qaphela/v1": "print-1111" });
    expect([result(0).baselineState, result(1).baselineState]).toEqual(["new", "unchanged"]);
  });

  it("places a finding of the source by a relative address that cannot climb out of the folder", () => {
    expect(result(1).locations).toEqual([{ physicalLocation: { artifactLocation: { uri: "app/Http/Orders%20Controller.php", uriBaseId: "SRCROOT" }, region: { startLine: 12 } } }]);
    expect(result(2).locations).toEqual([{ logicalLocations: [{ name: "lodash", kind: "package", fullyQualifiedName: "npm/lodash" }] }]);
  });

  it("keeps a finding that a person marked as a false positive, as suppressed", () => {
    expect(result(1).suppressions?.[0]?.kind).toBe("external");
    expect(result(0).suppressions).toBeUndefined();
  });

  it("carries what was not tested, so that the file alone does not say the rest is fine", () => {
    const [invocation] = run!.invocations;
    expect(invocation?.executionSuccessful).toBe(true);
    const notes = invocation!.toolExecutionNotifications;
    expect(notes.map((note) => note.descriptor.id)).toContain("not-tested/signed-in");
    expect(notes.at(-1)?.message.text).toContain("Not tested: What a scan of this kind does not test");
    expect(notes.every((note) => note.level === "note")).toBe(true);
  });
});

describe("the findings as CSV", () => {
  it("writes a cell that a spreadsheet would run as a formula so that it is shown as text", () => {
    expect(csvCell("=HYPERLINK(\"http://evil.test\")")).toBe("\"'=HYPERLINK(\"\"http://evil.test\"\")\"");
    expect(csvCell("+1")).toBe("'+1");
    expect(csvCell("-1")).toBe("'-1");
    expect(csvCell("@sum")).toBe("'@sum");
    expect(csvCell("plain, with a comma")).toBe('"plain, with a comma"');
    expect(csvCell("two\nlines")).toBe('"two\nlines"');
  });

  it("has one row for a finding under one row of headers", () => {
    const csv = toCsv(buildScanReport(input([view({ title: "=cmd|' /C calc'!A0" }), packageFinding])));
    const lines = csv.replace(/^\uFEFF/, "").trimEnd().split("\r\n");
    expect(csv.startsWith("\uFEFF")).toBe(true);
    expect(lines).toHaveLength(3);
    expect(lines[0]?.startsWith("Severity,Title,Category,CWE")).toBe(true);
    expect(lines[1]?.startsWith("high,'=cmd|' /C calc'!A0,injection,CWE-89,medium,unverified,new,yes,GET https://shop.test/search [q],nuclei zap")).toBe(true);
  });

  it("has what was not tested as a table of its own", () => {
    const lines = notTestedCsv(buildScanReport(input([]))).replace(/^\uFEFF/, "").trimEnd().split("\r\n");
    expect(lines[0]).toBe("Group,Why,Count,Item");
    expect(lines.some((line) => line.startsWith("Nothing behind a sign-in,"))).toBe(true);
    expect(lines.filter((line) => line.startsWith("What a scan of this kind does not test,")).length).toBe(NEVER.length);
  });
});

describe("the container images in what was not tested", () => {
  it("names an image that could not be read, from the sentence of the step that ran", () => {
    const summary = "shop:1: 165 packages, 41 known vulnerabilities. Not checked: the image not-here:1, because this computer does not have it (nothing is pulled: build or pull it first). Java archives in an image are not checked.";
    const items = groupOf(whole({ steps: [{ tool: "trivy-image", identity: null, title: "Check the images", status: "done", summary }] }), "steps-said")?.items.join(" ");
    expect(items).toContain("Not checked: the image not-here:1");
    expect(items).toContain("Java archives");
    expect(items).not.toContain("165 packages");
  });

  it("no longer says that images are not checked at all", () => {
    expect(NEVER.join(" ")).not.toContain("The container images of the project (not built yet");
  });
});

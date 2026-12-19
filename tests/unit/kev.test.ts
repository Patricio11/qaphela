import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { cvesIn, type KevList, markExploited, parseKev, sayExploited } from "@/lib/engine/kev";
import { normaliseOsv, normaliseTrivyPackages } from "@/lib/engine/normalisers/deps";
import type { ObservationDraft } from "@/lib/engine/types";
import { parseOsvOutput } from "@/lib/runners/osv-scanner";
import { parseTrivyOutput, type TrivyReport } from "@/lib/runners/trivy";
import { normaliseZap } from "@/lib/engine/normalisers/zap";
import { parseZapReport, type ZapAlert } from "@/lib/runners/zap";
import { isStale, KEV_FETCH_SCRIPT, KEV_URL, parseDbState, STATE_SCRIPT } from "@/lib/runners/vuln-db";
import { PLANTED_EXPLOITED } from "../fixtures/planted-repo.mjs";

// Four entries of CISA's catalogue, as CISA wrote them.
const raw = readFileSync("tests/fixtures/kev.json", "utf8");
const list = parseKev(raw) as KevList;
const trivy = normaliseTrivyPackages(parseTrivyOutput(readFileSync("tests/fixtures/trivy.json", "utf8")) as TrivyReport);
const osv = normaliseOsv(parseOsvOutput(readFileSync("tests/fixtures/osv-scanner.json", "utf8")) ?? { files: [], vulnerabilities: [] });
const draft = (cves?: string[]): ObservationDraft => ({ ...(trivy[0] as ObservationDraft), cves });

describe("reading the catalogue", () => {
  it("keeps what a finding shows, in CISA's words", () => {
    expect(list.released).toBe("2026-12-17T20:04:47.453Z");
    expect([...list.entries.keys()].sort()).toEqual(["CVE-2017-9841", "CVE-2018-15133", "CVE-2021-3129", "CVE-2021-44228"]);
    expect(list.entries.get("CVE-2021-3129")).toEqual({
      cve: "CVE-2021-3129",
      name: "Laravel Ignition File Upload Vulnerability",
      product: "Laravel Ignition",
      added: "2023-09-18",
      action: "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
      due: "2023-10-09",
      ransomware: true,
    });
    expect(list.entries.get("CVE-2017-9841")?.ransomware).toBe(false);
  });

  it("what is not the catalogue is not read as an empty one", () => {
    for (const text of ["", "<html>Access denied</html>", "{}", '{"dateReleased":"2026-12-17T20:04:47Z","vulnerabilities":[]}', '{"dateReleased":"soon","vulnerabilities":[{"cveID":"CVE-2021-3129","dateAdded":"2023-09-18"}]}', '{"dateReleased":"2026-12-17T20:04:47Z","vulnerabilities":"none"}']) {
      expect(parseKev(text), text).toBeNull();
    }
  });

  it("leaves out an entry that names no CVE or no day, and cuts a text that is too long", () => {
    const made = parseKev(
      JSON.stringify({
        dateReleased: "2026-12-17T20:04:47Z",
        vulnerabilities: [null, { cveID: "not-a-cve", dateAdded: "2023-09-18" }, { cveID: "CVE-2024-0001", dateAdded: "last week" }, { cveID: "cve-2024-0002", dateAdded: "2024-01-02", vulnerabilityName: "x".repeat(5000), knownRansomwareCampaignUse: "Unknown", dueDate: "later" }],
      }),
    );
    expect([...(made?.entries.keys() ?? [])]).toEqual(["CVE-2024-0002"]);
    expect(made?.entries.get("CVE-2024-0002")?.name).toHaveLength(300);
    expect(made?.entries.get("CVE-2024-0002")).not.toHaveProperty("due");
  });
});

describe("marking observations", () => {
  it("both tools' observations of the planted packages are marked, and no other", () => {
    for (const drafts of [trivy, osv]) {
      const marked = markExploited(drafts, list);
      expect(marked.filter((one) => one.knownExploited).map((one) => one.title).sort()).toEqual(Object.entries(PLANTED_EXPLOITED).map(([name, cve]) => `${name}: ${cve}`).sort());
      // Looked up and not there is null, which is not the same as never looked up.
      expect(marked.filter((one) => one.knownExploited === null).length).toBe(drafts.filter((one) => one.cves?.length).length - 3);
      // An advisory that has no CVE number cannot be looked up.
      expect(marked.filter((one) => one.knownExploited === undefined).map((one) => one.cves)).toEqual(drafts.filter((one) => !one.cves?.length).map(() => []));
    }
  });

  it("an observation that names no CVE is left as it is", () => {
    expect(markExploited([draft(undefined), draft([])], list).map((one) => "knownExploited" in one)).toEqual([false, false]);
  });

  it("a CVE is found in any case, and of several the one that was added first is given", () => {
    expect(markExploited([draft(["cve-2021-3129"])], list)[0]?.knownExploited?.cve).toBe("CVE-2021-3129");
    expect(markExploited([draft(["CVE-2021-3129", "CVE-2017-9841", "CVE-2000-0001"])], list)[0]?.knownExploited?.cve).toBe("CVE-2017-9841");
  });

  it("the CVE numbers are read out of whatever names a tool gives", () => {
    expect(cvesIn(["GHSA-xvch-5gv4-984h", "cve-2021-44906", "CVE-2014-0160 CVE-2014-0346", null, "CVE-2021-44906", "CVE-12-1"])).toEqual(["CVE-2014-0160", "CVE-2014-0346", "CVE-2021-44906"]);
  });

  it("a ZAP alert is looked up by the CVE numbers ZAP names for it, and one that names none is not", () => {
    const alerts = parseZapReport(readFileSync("tests/fixtures/zap-report.txt", "utf8"))?.alerts ?? [];
    const scope = { origins: [...new Set(alerts.flatMap((one) => one.instances.map((each) => new URL(each.uri))).map((url) => `${url.hostname}:${url.port || "80"}`))].map((one) => ({ host: one.split(":")[0] as string, port: Number(one.split(":")[1]) })), pathPrefixes: ["/"] };
    const drafts = normaliseZap(alerts, scope).drafts;
    const naming = drafts.filter((one) => one.cves);
    // The one alert of the fixture that names any: the server's version in a header, and the list it stands for.
    expect(naming.map((one) => one.ruleId)).toEqual(["zap:20020-5"]);
    expect(naming[0]?.cves).toContain("CVE-2021-23017");
    expect(naming[0]?.cves?.length).toBeGreaterThan(20);
    expect(drafts.length).toBeGreaterThan(5);
    // It rests only on that version, and says so, so that nothing known of those CVEs raises it (lib/engine/risk.ts). No other alert does.
    expect(drafts.filter((one) => one.restsOn).map((one) => [one.ruleId, one.restsOn, one.severity])).toEqual([["zap:20020-5", "version", "medium"]]);

    const made = (over: Partial<ZapAlert>): ZapAlert => ({ ...(alerts[0] as ZapAlert), ...over });
    const cvesOf = (alert: ZapAlert) => normaliseZap([alert], scope).drafts[0]?.cves;
    expect(cvesOf(made({ name: "Log4Shell (CVE-2021-44228)" }))).toEqual(["CVE-2021-44228"]);
    expect(cvesOf(made({ description: "The flaw known as cve-2021-44228." }))).toEqual(["CVE-2021-44228"]);
    expect(cvesOf(made({ references: ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"] }))).toEqual(["CVE-2021-44228"]);
    const instance = (alerts[0] as ZapAlert).instances[0] as ZapAlert["instances"][number];
    expect(cvesOf(made({ instances: [{ ...instance, otherInfo: "High: CVE-2021-44228" }] }))).toEqual(["CVE-2021-44228"]);
    expect(markExploited(normaliseZap([made({ name: "Log4Shell (CVE-2021-44228)" })], scope).drafts, list)[0]?.knownExploited?.cve).toBe("CVE-2021-44228");
    expect("knownExploited" in (markExploited(normaliseZap([made({})], scope).drafts, list)[0] ?? {})).toBe(false);
  });

  it("says why, and says ransomware only where CISA knows of it", () => {
    expect(sayExploited(list.entries.get("CVE-2021-3129") as never)).toBe("CVE-2021-3129 is in CISA's catalogue of vulnerabilities that are known to have been used in attacks, since 2023-09-18: Laravel Ignition File Upload Vulnerability. It is known to be used in ransomware campaigns.");
    expect(sayExploited(list.entries.get("CVE-2017-9841") as never)).not.toContain("ransomware");
  });
});

describe("fetching the catalogue", () => {
  it("comes from CISA over https, and replaces the copy only when it looks like the catalogue", () => {
    expect(KEV_URL).toBe("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
    const lines = KEV_FETCH_SCRIPT.split("\n");
    expect(lines[1]).toContain(`-O new.json '${KEV_URL}' || { rm -f new.json; exit 1; }`);
    expect(lines[1]).not.toContain("--no-check-certificate");
    expect(lines[2]).toContain(`! grep -q '"cveID"' new.json; then rm -f new.json; exit 1; fi`);
    expect(lines[2]).toMatch(/-gt \d+ \]/);
    // The copy is replaced after the checks, and the time is noted after that.
    expect(lines[3]).toMatch(/^mv new\.json \/db\/kev\/known_exploited_vulnerabilities\.json && date -u/);
    expect(KEV_FETCH_SCRIPT).not.toContain("/repo");
  });

  it("is there only with its file and the note of when", () => {
    expect(STATE_SCRIPT).toContain("if [ -s /db/kev/known_exploited_vulnerabilities.json ] && [ -f /db/kev/fetched ]; then");
    expect(parseDbState("trivy \nkev 2026-12-18T03:26:10Z\n").kev).toBe("2026-12-18T03:26:10Z");
    expect(parseDbState("trivy \nkev yesterday\n").kev).toBeNull();
    expect(parseDbState("trivy \n").kev).toBeNull();
    expect(isStale(parseDbState("trivy \n").kev, new Date("2026-12-18T12:00:00Z"))).toBe(true);
  });
});

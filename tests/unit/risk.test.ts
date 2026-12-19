import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { scoreCvss } from "@/lib/engine/cvss";
import { type EpssList, markEpss, parseEpss, sayEpss, sayScore } from "@/lib/engine/epss";
import { alsoLooked, EPSS_RAISES_AT, EXPLOITED_AT_LEAST, type Held, rate, sayReach, type Signals, signalsOf } from "@/lib/engine/risk";
import type { Epss, KnownExploited, ObservationDraft, Severity } from "@/lib/engine/types";
import { EPSS_FETCH_SCRIPT, EPSS_MOST_CVES, EPSS_URL, epssReadScript, parseDbState, STATE_SCRIPT } from "@/lib/runners/vuln-db";

// Lines of the file that FIRST published for 2026-12-18, as FIRST wrote them.
const raw = readFileSync("tests/fixtures/epss.csv", "utf8");
const list = parseEpss(raw) as EpssList;

// Pairs of the fixture where the publisher's score is not what the specification gives its own vector. For both,
// the `cvss` library of Red Hat gives what is worked out here (checked 2026-12-19).
const OFF: string[] = ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H 10 here 9.9", "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H 8.1 here 8"];

describe("the base score of a CVSS vector", () => {
  // The scores are those that the `cvss` library of Red Hat gives the same vectors (checked 2026-12-19).
  const known: [string, number, Severity][] = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10, "critical"],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, "critical"],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, "high"],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "high"],
    ["CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2, "high"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9, "medium"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "medium"],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "medium"],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7, "low"],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, "info"],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4, "medium"],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, "medium"],
    ["CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H", 8, "high"],
  ];
  it.each(known)("%s is %f, %s", (vector, score, severity) => {
    expect(scoreCvss(vector)).toEqual({ version: "3.1", score, severity });
  });

  it("agrees with the scores that NVD, GitHub and Red Hat published beside their vectors", () => {
    // Trivy's report of the planted repository gives each advisory's vector and the score its publisher worked out.
    const report = readFileSync("tests/fixtures/trivy.json", "utf8");
    const pairs = [...new Set([...report.matchAll(/"V3Vector":\s*"([^"]+)",\s*(?:"V40Vector":\s*"[^"]+",\s*)?(?:"V2Score":\s*[\d.]+,\s*)?"V3Score":\s*([\d.]+)/g)].map((found) => `${found[1]} ${found[2]}`))];
    expect(pairs.length).toBeGreaterThanOrEqual(40);
    const off = pairs.filter((pair) => scoreCvss(pair.split(" ")[0])?.score !== Number(pair.split(" ")[1]));
    expect(off.map((pair) => `${pair} here ${scoreCvss(pair.split(" ")[0])?.score}`)).toEqual(OFF);
  });

  it("reads version 3.0 the same way, and leaves the temporal and environmental metrics alone", () => {
    expect(scoreCvss("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toEqual({ version: "3.0", score: 9.8, severity: "critical" });
    expect(scoreCvss(" CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C/CR:H/MAV:L ")?.score).toBe(9.8);
  });

  it("the order of the metrics does not matter", () => {
    expect(scoreCvss("CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N")?.score).toBe(9.8);
  });

  it("privileges weigh more when the scope changes", () => {
    expect(scoreCvss("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")?.score).toBe(5.4);
    expect(scoreCvss("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N")?.score).toBe(6.4);
  });

  it("a vector of another version, or one that is not whole, has no score", () => {
    const none = [
      "",
      null,
      undefined,
      "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
      "AV:N/AC:L/Au:N/C:P/I:P/A:P",
      "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
      "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1",
      "CVSS:3.1/AV:N:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "CVSS:3.10/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "9.8",
    ];
    for (const vector of none) expect(scoreCvss(vector), String(vector)).toBeNull();
  });
});

describe("reading the EPSS file", () => {
  it("keeps the day and the score of each CVE, as FIRST wrote them", () => {
    expect(list.date).toBe("2026-12-18");
    expect(list.scores.size).toBe(8);
    expect(list.scores.get("CVE-2021-3129")).toEqual({ score: 0.99943, percentile: 0.99973 });
    expect(list.scores.get("CVE-2021-44228")).toEqual({ score: 0.99999, percentile: 1 });
    expect(list.scores.get("CVE-2021-4422")).toEqual({ score: 0.00541, percentile: 0.47052 });
  });

  it("is not the file without the line that says the day", () => {
    for (const text of ["", "cve,epss,percentile\nCVE-2021-3129,0.9,0.9\n", "<html>Not found</html>", "#model_version:v1\ncve,epss,percentile\n"]) expect(parseEpss(text), text).toBeNull();
  });

  it("leaves out a line that is not a CVE with two parts of one", () => {
    const made = parseEpss(
      ["#model_version:v2026.06.15,score_date:2026-12-18T12:00:23Z", "cve,epss,percentile", "cve-2020-0001,0.5,0.9", "CVE-2020-0002,1.5,0.9", "CVE-2020-0003,0.5", "CVE-2020-0004,0.5,0.9,7", "GHSA-xxxx,0.5,0.9", "CVE-2020-0005,-0.1,0.9", "CVE-2020-0006,abc,0.9", "CVE-2020-0007,1.2e-05,0.001", "CVE-2020-0008,0.5,2", "CVE-2020-0009,5e-0,0.5", "CVE-2020-0010,,0.5", "CVE-2020-0011,0x1,0.5", "CVE-2020-0012, 0.5,0.5", ""].join("\r\n"),
    );
    expect([...(made?.scores ?? [])]).toEqual([
      ["CVE-2020-0001", { score: 0.5, percentile: 0.9 }],
      ["CVE-2020-0007", { score: 0.000012, percentile: 0.001 }],
    ]);
  });

  it("a file with the day and no line asked for is the file, with nothing in it", () => {
    expect(parseEpss("#model_version:v2026.06.15,score_date:2026-12-18T12:00:23Z\n")).toEqual({ date: "2026-12-18", scores: new Map() });
  });
});

const draft = (cves?: string[]): ObservationDraft => ({
  tool: "trivy",
  ruleId: "trivy:x",
  toolSeverity: "MEDIUM",
  fingerprint: "f",
  title: "t",
  category: "deps",
  cwe: null,
  severity: "medium",
  severityReasons: ["Trivy rates it MEDIUM."],
  confidence: "high",
  location: { kind: "package", value: "p", ecosystem: "npm" },
  description: "",
  remediation: "",
  references: [],
  evidence: { kind: "text", text: "" },
  ...(cves ? { cves } : {}),
});

describe("giving a finding its EPSS score", () => {
  it("gives the highest of its CVEs, null when the file has none, and nothing when it names no CVE", () => {
    const [none, empty, one, two, unknown] = markEpss([draft(), draft([]), draft(["cve-2021-23337"]), draft(["CVE-2020-8203", "CVE-2018-15133", "CVE-2021-23337"]), draft(["CVE-2099-0001"])], list);
    expect("epss" in (none as ObservationDraft)).toBe(false);
    expect("epss" in (empty as ObservationDraft)).toBe(false);
    expect(one?.epss).toEqual({ cve: "CVE-2021-23337", score: 0.20608, percentile: 0.97636, date: "2026-12-18" });
    expect(two?.epss?.cve).toBe("CVE-2018-15133");
    expect(unknown?.epss).toBeNull();
  });

  it("of two with the same score, the first by its number", () => {
    expect(markEpss([draft(["CVE-2021-44228", "CVE-2017-9841"])], list)[0]?.epss?.cve).toBe("CVE-2017-9841");
  });

  it("says a score as it was written, never rounder", () => {
    expect([sayScore(0.99943), sayScore(0.5), sayScore(0.20608), sayScore(0.00541), sayScore(0.000012), sayScore(0.0000002), sayScore(1), sayScore(0)]).toEqual(["0.99943", "0.5", "0.20608", "0.00541", "0.000012", "0.0000002", "1", "0"]);
    expect(sayEpss({ cve: "CVE-2021-23337", score: 0.20608, percentile: 0.97636, date: "2026-12-18" })).toBe(
      "EPSS gives CVE-2021-23337 a probability of 0.20608 that it is used in an attack in the 30 days after 2026-12-18. 97.6 in 100 scored CVEs have that score or a lower one.",
    );
  });
});

const epss = (score: number): Epss => ({ cve: "CVE-2021-3129", score, percentile: 0.9, date: "2026-12-18" });
const kev: KnownExploited = { cve: "CVE-2021-3129", name: "Laravel Ignition File Upload Vulnerability", product: "Laravel Ignition", added: "2023-09-18", action: "", ransomware: false };
const said = (severity: Severity, more: Partial<Signals> = {}): Signals => ({ severity, reasons: ["The tool rates it so."], ...more });
const CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";

describe("rating a finding", () => {
  it("with nothing known, it is what the tool said, for the tool's reasons", () => {
    for (const severity of ["info", "low", "medium", "high", "critical"] as const) expect(rate(said(severity))).toEqual({ severity, reasons: ["The tool rates it so."], looked: [] });
    expect(rate(said("medium", { verification: "unverified", cvssVector: null }))).toEqual({ severity: "medium", reasons: ["The tool rates it so."], looked: [] });
  });

  it("the numbers are the ones that were decided", () => {
    expect([EPSS_RAISES_AT, EXPLOITED_AT_LEAST]).toEqual([0.5, "high"]);
  });

  it("a CVSS vector that came with it raises the severity to what the specification calls its score", () => {
    expect(rate(said("medium", { cvssVector: CRITICAL }))).toEqual({
      severity: "critical",
      reasons: ["The tool rates it so.", `Raised from Medium to Critical: it came with the CVSS 3.1 vector ${CRITICAL}, whose base score is 9.8. The CVSS specification calls that Critical.`],
      looked: [],
    });
    expect(rate(said("info", { cvssVector: MEDIUM })).severity).toBe("medium");
  });

  it("a vector lowers nothing: an advisory can rate a flaw High beside a vector without any impact", () => {
    expect(rate(said("critical", { cvssVector: MEDIUM }))).toEqual({
      severity: "critical",
      reasons: ["The tool rates it so."],
      looked: ["Its CVSS 3.1 vector has a base score of 5.3, which the CVSS specification calls Medium. That is less than Critical, which the tool said, and a vector lowers no severity here."],
    });
    // The vector of GHSA-gv7v-rgg6-548h (CVE-2024-52301), which the advisory itself rates High.
    expect(rate(said("high", { cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N" }))).toEqual({
      severity: "high",
      reasons: ["The tool rates it so."],
      looked: ["Its CVSS 3.1 vector has a base score of 0.0, which the CVSS specification calls None. That is less than High, which the tool said, and a vector lowers no severity here."],
    });
  });

  it("a vector that says the same moves nothing, and one that cannot be worked out is said", () => {
    expect(rate(said("medium", { cvssVector: MEDIUM }))).toEqual({ severity: "medium", reasons: ["The tool rates it so."], looked: ["Its CVSS 3.1 vector has a base score of 5.3, which the CVSS specification calls Medium: the same."] });
    const four = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    expect(rate(said("medium", { cvssVector: four }))).toEqual({ severity: "medium", reasons: ["The tool rates it so."], looked: [`It came with a CVSS vector that is not worked out here (${four}). Only versions 3.0 and 3.1 are.`] });
  });

  it("EPSS of 0.5 and more raises one step, and less does not", () => {
    expect(rate(said("medium", { epss: epss(0.5) })).severity).toBe("high");
    expect(rate(said("medium", { epss: epss(0.49999) })).severity).toBe("medium");
    expect(rate(said("info", { epss: epss(0.9) })).severity).toBe("low");
    expect(rate(said("high", { epss: epss(1) })).severity).toBe("critical");
    expect(rate(said("medium", { epss: epss(0.77) })).reasons[1]).toBe(
      "Raised from Medium to High: EPSS gives CVE-2021-3129 a probability of 0.77 that it is used in an attack in the 30 days after 2026-12-18. 90 in 100 scored CVEs have that score or a lower one. From 0.5 on, use in an attack is more likely than not, and Qaphela raises the finding one step. The threshold is Qaphela's own: FIRST publishes none.",
    );
    expect(rate(said("medium", { epss: epss(0.2) }))).toEqual({
      severity: "medium",
      reasons: ["The tool rates it so."],
      looked: ["EPSS gives CVE-2021-3129 a probability of 0.2 that it is used in an attack in the 30 days after 2026-12-18. 90 in 100 scored CVEs have that score or a lower one. That is below 0.5, so the severity is not changed."],
    });
  });

  it("nothing goes above Critical", () => {
    const top = rate(said("critical", { epss: epss(0.99) }));
    expect(top.severity).toBe("critical");
    expect(top.reasons).toEqual(["The tool rates it so."]);
    expect(top.looked[0]).toMatch(/The finding is Critical already\.$/);
  });

  it("a CVE that is known to be exploited is at least High, and no higher for it", () => {
    for (const [from, to] of [["info", "high"], ["low", "high"], ["medium", "high"], ["high", "high"], ["critical", "critical"]] as const) expect(rate(said(from, { knownExploited: kev })).severity, from).toBe(to);
    expect(rate(said("low", { knownExploited: kev })).reasons[1]).toBe("Raised from Low to High: CVE-2021-3129 is in CISA's catalogue of vulnerabilities that are known to have been used in attacks. Qaphela rates such a finding at least High.");
    expect(rate(said("critical", { knownExploited: kev }))).toEqual({
      severity: "critical",
      reasons: ["The tool rates it so."],
      looked: ["CVE-2021-3129 is in CISA's catalogue of known exploited vulnerabilities. The finding is Critical already, and the catalogue raises a finding to High and no further."],
    });
  });

  it("looked up and not there is said, and not looked up is not", () => {
    expect(rate(said("medium", { epss: null, knownExploited: null })).looked).toEqual(["EPSS has no score for its CVE.", "Its CVE is not in CISA's catalogue of known exploited vulnerabilities."]);
    expect(rate(said("medium", { epss: undefined, knownExploited: undefined })).looked).toEqual([]);
  });

  it("the order is the vector, then EPSS, then the catalogue: each starts from what the one before left", () => {
    // The vector says Low, EPSS raises that to Medium, the catalogue raises that to High.
    const all = rate(said("info", { cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", epss: epss(0.9), knownExploited: kev }));
    expect(all.severity).toBe("high");
    expect(all.reasons.map((one) => one.split(":")[0])).toEqual(["The tool rates it so.", "Raised from Info to Low", "Raised from Low to Medium", "Raised from Medium to High"]);
    // EPSS before the catalogue: a Medium that both speak of is High, not Critical.
    const both = rate(said("medium", { epss: epss(0.9), knownExploited: kev }));
    expect(both.severity).toBe("high");
    expect(both.reasons).toHaveLength(2);
    expect(both.looked[0]).toMatch(/^CVE-2021-3129 is in CISA's catalogue .* The finding is High already/);
    // A High goes to Critical by EPSS, and the catalogue has nothing to add.
    expect(rate(said("high", { epss: epss(0.9), knownExploited: kev })).severity).toBe("critical");
  });

  it("a finding that rests only on a version number is a lead: what is known of its CVEs is said and raises nothing", () => {
    const LEAD = "The finding rests only on a version number, and nothing showed that this flaw is here, so it is not raised.";
    const lead = rate(said("medium", { restsOn: "version", cvssVector: CRITICAL, epss: epss(0.9), knownExploited: kev }));
    expect(lead).toEqual({
      severity: "medium",
      reasons: ["The tool rates it so."],
      looked: [
        `Its CVSS 3.1 vector has a base score of 9.8, which the CVSS specification calls Critical. ${LEAD}`,
        `EPSS gives CVE-2021-3129 a probability of 0.9 that it is used in an attack in the 30 days after 2026-12-18. 90 in 100 scored CVEs have that score or a lower one. ${LEAD}`,
        `CVE-2021-3129 is in CISA's catalogue of known exploited vulnerabilities. ${LEAD}`,
      ],
    });
    // Each of the three alone, so that none of them slips through.
    expect(rate(said("medium", { restsOn: "version", cvssVector: CRITICAL })).severity).toBe("medium");
    expect(rate(said("medium", { restsOn: "version", epss: epss(0.9) })).severity).toBe("medium");
    expect(rate(said("medium", { restsOn: "version", knownExploited: kev })).severity).toBe("medium");
    // The same finding with a check that saw the flaw is raised.
    expect(rate(said("medium", { restsOn: null, cvssVector: CRITICAL, epss: epss(0.9), knownExploited: kev })).severity).toBe("critical");
    // What would not have moved it says what it always says, and refuted is still Info.
    expect(rate(said("medium", { restsOn: "version", epss: epss(0.1) })).looked[0]).toMatch(/That is below 0\.5, so the severity is not changed\.$/);
    expect(rate(said("high", { restsOn: "version", knownExploited: kev })).looked[0]).toMatch(/The finding is High already/);
    expect(rate(said("medium", { restsOn: "version", cvssVector: MEDIUM })).looked[0]).toMatch(/: the same\.$/);
    expect(rate(said("high", { restsOn: "version", cvssVector: MEDIUM })).looked[0]).toMatch(/That is less than High, which the tool said, and a vector lowers no severity here\.$/);
    expect(rate(said("medium", { restsOn: "version", verification: "refuted" })).severity).toBe("info");
  });

  it("a finding that a second method did not find again is Info, whatever else is known", () => {
    const refuted = rate(said("high", { verification: "refuted", cvssVector: CRITICAL, epss: epss(0.99), knownExploited: kev }));
    expect(refuted).toEqual({
      severity: "info",
      reasons: ["The tool rates it so.", "Rated Info, not High: a second method did not find it again, so the verification stage refuted it. What the first tool said is kept, and a person can still confirm the finding."],
      looked: [],
    });
    expect(rate(said("info", { verification: "refuted" }))).toEqual({ severity: "info", reasons: ["The tool rates it so."], looked: ["A second method did not find it again. It is Info already."] });
  });

  it("verified raises nothing", () => {
    expect(rate(said("medium", { verification: "verified" }))).toEqual({ severity: "medium", reasons: ["The tool rates it so."], looked: ["It is verified: a second look proved it. That raises no severity."] });
  });

  it("rating again what was rated gives the same: the reasons of the tool are not added to twice", () => {
    const signals = said("medium", { epss: epss(0.9), knownExploited: kev });
    expect(rate(signals)).toEqual(rate(signals));
    expect(signals.reasons).toEqual(["The tool rates it so."]);
  });
});

describe("what a report is rated from", () => {
  const held: Held = { cvssVector: MEDIUM, epss: epss(0.9), knownExploited: kev, verification: "refuted", restsOn: null };
  const nothing: Held = { cvssVector: null, epss: null, knownExploited: null, verification: "unverified", restsOn: null };
  const report = (more: Partial<ObservationDraft> = {}) => ({ ...draft(), ...more });

  it("a new finding is rated from the report alone", () => {
    expect(signalsOf(report(), undefined)).toEqual({ severity: "medium", reasons: ["Trivy rates it MEDIUM."], cvssVector: undefined, epss: undefined, knownExploited: undefined, verification: undefined, restsOn: undefined });
    expect(signalsOf(report({ restsOn: "version" }), undefined).restsOn).toBe("version");
    expect(signalsOf(report({ cvssVector: CRITICAL, epss: null, knownExploited: null, verification: "verified" }), undefined)).toMatchObject({ cvssVector: CRITICAL, epss: null, knownExploited: null, verification: "verified" });
  });

  it("what the report says nothing of is taken from the finding", () => {
    expect(signalsOf(report(), held)).toEqual({ severity: "medium", reasons: ["Trivy rates it MEDIUM."], cvssVector: MEDIUM, epss: epss(0.9), knownExploited: kev, verification: "refuted", restsOn: undefined });
    // The second method reports on a finding that rests on a version and says nothing of that. It is still not raised.
    const lead: Held = { ...nothing, epss: epss(0.9), restsOn: "version" };
    expect(signalsOf(report(), lead).restsOn).toBe("version");
    expect(rate(signalsOf(report(), lead)).severity).toBe("medium");
    expect(rate(signalsOf(report(), { ...lead, restsOn: null })).severity).toBe("high");
    // So a finding that was refuted stays Info when the scanner reports it again and no second method runs.
    expect(rate(signalsOf(report(), held)).severity).toBe("info");
  });

  it("what the report says stands, also when it says there is nothing", () => {
    expect(signalsOf(report({ cvssVector: CRITICAL, epss: null, knownExploited: null, verification: "unverified" }), held)).toMatchObject({ cvssVector: CRITICAL, epss: null, knownExploited: null, verification: "unverified" });
    expect(signalsOf(report({ epss: epss(0.1) }), held).epss?.score).toBe(0.1);
    // Looked up now and gone from both lists: the finding is what the tool says again.
    expect(rate(signalsOf(report({ epss: null, knownExploited: null, verification: "unverified" }), held)).severity).toBe("medium");
  });

  it("a null in the finding is not a list that was asked", () => {
    expect(signalsOf(report(), nothing)).toEqual({ severity: "medium", reasons: ["Trivy rates it MEDIUM."], cvssVector: undefined, epss: undefined, knownExploited: undefined, verification: "unverified", restsOn: undefined });
    expect(rate(signalsOf(report(), nothing)).looked).toEqual([]);
  });

  it("the severity is always the report's, never what an earlier rating left", () => {
    expect(signalsOf(report({ severity: "low", severityReasons: ["Now Low."] }), held)).toMatchObject({ severity: "low", reasons: ["Now Low."] });
  });
});

describe("who reached it", () => {
  const at = { kind: "url", value: "http://wharf.test/a", method: "GET" } as const;
  it("is said of a finding at an address, and of no other", () => {
    expect(sayReach(at, [null])).toBe("A visitor who is not signed in reached it. That is shown and changes no severity.");
    expect(sayReach(at, ["bob", null, "alice"])).toBe("A visitor who is not signed in reached it. That is shown and changes no severity.");
    expect(sayReach(at, ["bob", "alice", "bob"])).toBe("It was seen signed in only, as alice, bob. Whether a visitor reaches it too was not seen. That changes no severity.");
    expect(sayReach(at, [])).toBeNull();
    expect(sayReach({ kind: "package", value: "lodash", ecosystem: "npm" }, [null])).toBeNull();
    expect(sayReach({ kind: "file", value: "src/a.ts", line: 3 }, [null])).toBeNull();
  });

  it("stands with the rest of what was looked at, and a stored null says nothing of a list that was never asked", () => {
    expect(alsoLooked({ ...said("medium", { epss: null as unknown as undefined, knownExploited: null as unknown as undefined, verification: "verified" }), location: at }, ["bob"], true)).toEqual([
      "It is verified: a second look proved it. That raises no severity.",
      "It was seen signed in only, as bob. Whether a visitor reaches it too was not seen. That changes no severity.",
      "It stands in an attack path with another finding. A path is rated beside its findings and changes no severity.",
    ]);
    expect(alsoLooked({ ...said("medium"), location: { kind: "package", value: "lodash", ecosystem: "npm" } }, [null], false)).toEqual([]);
    expect(alsoLooked({ ...said("medium", { epss: epss(0.1) }), location: at }, [null], false)).toHaveLength(2);
  });
});

describe("fetching and searching the EPSS file", () => {
  it("asks FIRST's server for the file of the day, and the days before when it is not out", () => {
    expect(EPSS_URL).toBe("https://epss.empiricalsecurity.com/epss_scores-$day.csv.gz");
    const lines = EPSS_FETCH_SCRIPT.split("\n");
    expect(lines[2]).toContain("for back in 0 1 2 3; do");
    expect(lines[2]).toContain(`wget -q -T 120 -O new.csv.gz "${EPSS_URL}"`);
    expect(EPSS_FETCH_SCRIPT).not.toContain("--no-check-certificate");
    expect(EPSS_FETCH_SCRIPT).not.toContain("/repo");
  });

  it("replaces the copy only by what starts as the file does", () => {
    const lines = EPSS_FETCH_SCRIPT.split("\n");
    expect(lines[3]).toBe('if [ "$got" != 1 ] || [ "$(wc -c < new.csv.gz)" -gt 67108864 ]; then rm -f new.csv.gz; exit 1; fi');
    expect(lines[5]).toContain("! sed -n 1p new.csv | grep -q 'score_date:' || ! sed -n 2p new.csv | grep -q '^cve,epss,percentile'; then rm -f new.csv; exit 1; fi");
    expect(lines[6]).toMatch(/^mv new\.csv \/db\/epss\/scores\.csv && date -u/);
  });

  it("the state of the volume says when it was fetched", () => {
    expect(STATE_SCRIPT).toContain("if [ -s /db/epss/scores.csv ] && [ -f /db/epss/fetched ]; then");
    expect(parseDbState("trivy \nepss 2026-12-19T09:37:19Z\n").epss).toBe("2026-12-19T09:37:19Z");
    expect(parseDbState("trivy \nepss yesterday\n").epss).toBeNull();
    expect(parseDbState("trivy \nkev 2026-12-19T09:37:19Z\n").epss).toBeNull();
  });

  it("searches for CVE numbers and for nothing else that it was handed", () => {
    const script = epssReadScript(["CVE-2021-3129", "cve-2021-44228", "CVE-2021-3129", "x'; rm -rf /db; echo '", "QAPHELA", "CVE-2021-3129\nQAPHELA\nrm -rf /db", "$(id)", "CVE-20-1", "XCVE-2021-3129", "CVE-2021-3129X"]);
    expect(script).toBe(["sed -n 1p /db/epss/scores.csv", "grep -F -f /dev/stdin /db/epss/scores.csv <<'QAPHELA'", "CVE-2021-3129,", "CVE-2021-44228,", "QAPHELA", "true"].join("\n"));
    expect(epssReadScript([])).toBe("sed -n 1p /db/epss/scores.csv\ntrue");
    expect(epssReadScript(["nothing"])).toBe("sed -n 1p /db/epss/scores.csv\ntrue");
  });

  it("no more than the most at once", () => {
    const many = Array.from({ length: EPSS_MOST_CVES + 50 }, (_, n) => `CVE-2020-${String(10_000 + n)}`);
    expect(epssReadScript(many).split("\n")).toHaveLength(EPSS_MOST_CVES + 4);
  });
});

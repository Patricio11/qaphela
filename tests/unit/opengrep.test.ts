import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CATEGORIES } from "@/lib/engine/types";
import { normaliseOpengrep } from "@/lib/engine/normalisers/opengrep";
import { READS_THE_SOURCE, RETESTED_ALONE } from "@/lib/engine/retest";
import { opengrepCommand, parseOpengrep, RULES_DIR, type SourceMatch } from "@/lib/runners/opengrep";
import { SENDS_NOTHING } from "@/lib/scan/budget";
import { planFor } from "@/lib/scan/plan";
import { PLANTED_SAST } from "../fixtures/sast-repo.mjs";

/** A real report: Opengrep 2.1.0 with our rules over the planted source (tests/fixtures/sast-repo.mjs). */
const REAL = readFileSync("tests/fixtures/opengrep.json", "utf8");
const RULES = ["javascript", "php"].map((name) => readFileSync(`scanner-images/opengrep/rules/${name}.yaml`, "utf8")).join("\n");

describe("reading what Opengrep prints", () => {
  const report = parseOpengrep(REAL);

  it("every planted mistake is in the real report, at its line, and nothing else is", () => {
    expect(report?.version).toBe("2.1.0");
    expect(report?.errors).toEqual([]);
    const found = (report?.matches ?? []).map(({ rule, file, startLine }) => ({ rule, file, line: startLine })).sort((a, b) => a.file.localeCompare(b.file));
    expect(found).toEqual([...PLANTED_SAST].sort((a, b) => a.file.localeCompare(b.file)));
    // The safe twin of each file was read, and nothing in it was reported.
    expect(report?.scanned).toBe(PLANTED_SAST.length * 2);
    expect(found.filter((one) => one.file.includes("-safe"))).toEqual([]);
  });

  it("a match carries the words of our rule, the code as it is in the file, and where the value came from", () => {
    const sql = report?.matches.find((one) => one.rule === "js-sql-from-request");
    expect(sql).toMatchObject({ file: "src/routes/search.js", startLine: 4, category: "injection", cwe: "CWE-89", level: "ERROR", sourceLine: 3, message: "A value from the request is built into the text of a database query." });
    expect(sql?.code).toContain("db.query(");
    expect(sql?.fix).toContain("parameter");
  });

  it("what is not a report, a rule that is not ours and a path outside the source are not taken", () => {
    expect(parseOpengrep("")).toBeNull();
    expect(parseOpengrep("[]")).toBeNull();
    expect(parseOpengrep('{"results":{}}')).toBeNull();
    const result = (over: object) => ({ check_id: "opt.qaphela-rules.js-sql-from-request", path: "/repo/a.js", start: { line: 2 }, end: { line: 2 }, extra: { lines: "x", message: "m", severity: "ERROR", metadata: {} }, ...over });
    const read = (over: object) => parseOpengrep(JSON.stringify({ results: [result(over)] }))?.matches ?? [];
    expect(read({})).toHaveLength(1);
    expect(read({ check_id: "p.security.audit.eval" })).toEqual([]);
    expect(read({ check_id: "opt.qaphela-rules.Bad Rule" })).toEqual([]);
    expect(read({ path: "/etc/passwd" })).toEqual([]);
    expect(read({ path: "/repo/../etc/passwd" })).toEqual([]);
    expect(read({ start: { line: 0 } })).toEqual([]);
    // Where the value came from is kept only when it is in the same file.
    expect(read({ extra: { lines: "x", message: "m", severity: "ERROR", metadata: {}, dataflow_trace: [{ kind: "source", location: { path: "/repo/b.js", start: { line: 9 } } }] } })[0]?.sourceLine).toBeNull();
  });

  it("an error of the report is said with its file and without the rest of its text", () => {
    const read = parseOpengrep(JSON.stringify({ results: [], errors: [{ type: "Syntax error", path: "/repo/src/broken.js", message: "unexpected token\n  at line 3\n  more" }], paths: { scanned: ["/repo/a.js"] } }));
    expect(read).toMatchObject({ scanned: 1, errors: ["Syntax error in src/broken.js: unexpected token"] });
  });

  it("the command reads the rules of the image only, and leaves out the folders of other people's code", () => {
    const command = opengrepCommand();
    expect(command.slice(0, 3)).toEqual(["scan", "--config", RULES_DIR]);
    expect(command.filter((one) => one === "--config")).toHaveLength(1);
    expect(command).toContain("--disable-version-check");
    for (const folder of ["node_modules", "vendor"]) expect(command[command.indexOf(folder) - 1]).toBe("--exclude");
    expect(command.at(-1)).toBe("/repo");
    // Nothing that would fetch a rule or send a count of what was found.
    expect(command.join(" ")).not.toMatch(/https?:|auto|p\/|--metrics/);
  });
});

describe("what a match becomes", () => {
  const matches = parseOpengrep(REAL)?.matches ?? [];
  const drafts = normaliseOpengrep(matches);

  it("one finding for each planted mistake, with the code as evidence and no word that it can be used", () => {
    expect(drafts).toHaveLength(PLANTED_SAST.length);
    const sql = drafts.find((one) => one.ruleId === "opengrep:php-sql-from-request");
    expect(sql).toMatchObject({ tool: "opengrep", category: "injection", cwe: "CWE-89", severity: "high", confidence: "medium", toolSeverity: "ERROR", location: { kind: "file", value: "public/find.php", line: 3 }, title: "A value from the request is built into the text of a database query: public/find.php" });
    expect(sql?.evidence).toMatchObject({ kind: "code", path: "public/find.php", startLine: 3, flaggedLine: 3 });
    expect(sql?.description).toContain("The value comes from the request on line 2.");
    expect(sql?.severityReasons.join(" ")).toContain("Nothing was asked of the running target");
    expect(sql?.remediation).toContain("prepared statement");
    expect(drafts.find((one) => one.ruleId === "opengrep:js-redirect-from-request")).toMatchObject({ severity: "medium", category: "other", cwe: "CWE-601" });
    for (const draft of drafts) expect(draft.verification).toBeUndefined();
  });

  it("the finding stays the same one when the code moves, and is another when the code changes", () => {
    const one = matches.find((match) => match.rule === "js-code-from-request") as SourceMatch;
    const print = (over: Partial<SourceMatch>) => normaliseOpengrep([{ ...one, ...over }])[0]?.fingerprint;
    expect(print({ startLine: 40, endLine: 40, sourceLine: 39 })).toBe(print({}));
    expect(print({ code: `    ${one.code.replace(/ /g, "  ")}` })).toBe(print({}));
    expect(print({ code: one.code.replace("sum", "total") })).not.toBe(print({}));
    expect(print({ file: "src/other.js" })).not.toBe(print({}));
    // The same code reported twice is one finding.
    expect(normaliseOpengrep([one, { ...one, startLine: 9 }])).toHaveLength(1);
  });

  it("nothing is guessed for a rule that does not say it: no severity, no CWE, no category of its own", () => {
    const one = matches[0] as SourceMatch;
    expect(normaliseOpengrep([{ ...one, level: "INFO" }])).toEqual([]);
    expect(normaliseOpengrep([{ ...one, message: "" }])).toEqual([]);
    expect(normaliseOpengrep([{ ...one, cwe: "CWE-many" }])[0]?.cwe).toBeNull();
    expect(normaliseOpengrep([{ ...one, category: "magic" }])[0]?.category).toBe("other");
  });
});

describe("the rules themselves", () => {
  const ids = [...RULES.matchAll(/^ {2}- id: (\S+)$/gm)].map((match) => match[1]);

  it("every rule has a planted mistake that it must find, and every planted mistake a rule", () => {
    expect([...ids].sort()).toEqual(PLANTED_SAST.map((one) => one.rule).sort());
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("every rule names a category of ours, a CWE, a fix and how bad it is", () => {
    const blocks = RULES.split(/^ {2}- id: /m).slice(1);
    expect(blocks).toHaveLength(ids.length);
    for (const block of blocks) {
      const name = block.split("\n")[0];
      expect(CATEGORIES as readonly string[], name).toContain(/^ {6}category: (\S+)$/m.exec(block)?.[1]);
      expect(block, name).toMatch(/^ {6}cwe: CWE-\d+$/m);
      expect(block, name).toMatch(/^ {6}fix: \S/m);
      expect(block, name).toMatch(/^ {4}severity: (ERROR|WARNING)$/m);
      expect(block, name).toMatch(/^ {4}message: \S/m);
    }
  });
});

describe("where the step stands", () => {
  it("it runs on Standard and Deep with the other steps that read the source, sends nothing, and is retested without a crawl", () => {
    expect(planFor("recon").map((step) => step.tool)).not.toContain("opengrep");
    for (const profile of ["standard", "deep"] as const) {
      const tools = planFor(profile).map((step) => step.tool);
      expect(tools.indexOf("opengrep")).toBe(tools.indexOf("gitleaks") + 1);
    }
    expect(SENDS_NOTHING.has("opengrep")).toBe(true);
    expect(READS_THE_SOURCE).toContain("opengrep");
    expect(RETESTED_ALONE).toContain("opengrep");
  });
});

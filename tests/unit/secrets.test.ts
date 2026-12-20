import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { IMAGES } from "@/lib/docker/images";
import { normaliseScriptLeaks, normaliseSourceLeaks } from "@/lib/engine/normalisers/secrets";
import { GITLEAKS_ENV, gitleaksScriptsCommand, gitleaksSourceCommand, type Leak, MOST_SCRIPTS, parseGitleaks } from "@/lib/runners/gitleaks";
import { planFor, toolsFor } from "@/lib/scan/plan";

// Real output of gitleaks over a small repository with two made-up keys, one of them only in an older commit.
const raw = readFileSync("tests/fixtures/gitleaks.json", "utf8");
const leaks = parseGitleaks(raw, "/repo") as Leak[];
const report = (over: Record<string, unknown>[]) => JSON.stringify(over.map((one) => ({ RuleID: "stripe-access-token", Description: "Found a Stripe Access Token, posing a risk.", StartLine: 3, Match: "REDACTED", Secret: "REDACTED", File: "/repo/a.php", Commit: "", Date: "", ...one })));

describe("the commands", () => {
  it("always hide the value, and never fail the step for a match", () => {
    for (const cmd of [gitleaksSourceCommand(true), gitleaksSourceCommand(false), gitleaksScriptsCommand(["http://t/a.js"]).cmd[0]?.split(/\s+/) ?? []]) {
      expect(cmd).toContain("--redact=100");
      expect(cmd.join(" ")).toContain("--exit-code 0");
      expect(cmd.join(" ")).toContain("--report-path /dev/stdout");
    }
  });

  it("read every commit where there is a history, and the files where there is none", () => {
    expect(gitleaksSourceCommand(true).slice(0, 2)).toEqual(["git", "/repo"]);
    expect(gitleaksSourceCommand(false).slice(0, 2)).toEqual(["dir", "/repo"]);
    expect(GITLEAKS_ENV).toMatchObject({ GIT_CONFIG_KEY_0: "safe.directory" });
  });

  it("the addresses of the scripts are arguments, never a part of the script's text", () => {
    const urls = ["http://t/a.js", "https://t:8443/b.js?v=1&x=2"];
    const { entrypoint, cmd } = gitleaksScriptsCommand(urls);
    expect(entrypoint).toEqual(["sh", "-c"]);
    expect(cmd.slice(1)).toEqual(["sh", ...urls]);
    for (const url of urls) expect(cmd[0]).not.toContain(url);
    expect(cmd[0]).toContain('for u in "$@"');
    expect(cmd[0]).toContain("head -c 4194304");
    for (const bad of ["-O /etc/passwd", "file:///etc/passwd", "http://t/a.js; rm -rf /", "http://t/$(id).js", "http://t/`id`.js", "http://t/a b.js", 'http://t/".js', "ftp://t/a.js"]) expect(() => gitleaksScriptsCommand([bad]), bad).toThrow();
    expect(() => gitleaksScriptsCommand(Array.from({ length: MOST_SCRIPTS + 1 }, (_, i) => `http://t/${i}.js`))).toThrow();
  });
});

describe("reading the report", () => {
  it("takes the rule, the file, the line and the commit, and nothing of the author", () => {
    expect(leaks.map((one) => [one.rule, one.file, one.line])).toEqual([
      ["github-pat", "public/js/app.js", 1],
      ["stripe-access-token", "config.php", 1],
    ]);
    for (const one of leaks) {
      expect(one.commit).toMatch(/^[0-9a-f]{40}$/);
      expect(one.date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(Object.keys(one).sort()).toEqual(["commit", "date", "description", "file", "line", "rule"]);
    }
    expect(JSON.stringify(leaks)).not.toMatch(/example\.test|"two"|"one"/);
  });

  it("refuses a report whose values are not hidden, whole", () => {
    expect(parseGitleaks(report([{}, { Secret: "sk_live_abc" }]), "/repo")).toBeNull();
    expect(parseGitleaks(report([{ Match: "KEY=sk_live_abc" }]), "/repo")).toBeNull();
    expect(parseGitleaks(report([{ Secret: undefined }]), "/repo")).toBeNull();
    expect(parseGitleaks(report([{ Match: undefined }]), "/repo")).toBeNull();
    expect(parseGitleaks(report([{ Secret: "REDACTED'" }]), "/repo")).toBeNull();
    // What stands around the value on the line is in `Match` with it, and is never read.
    expect(parseGitleaks(report([{ Match: "'REDACTED'," }]), "/repo")).toHaveLength(1);
  });

  it("what is not a report is not read as an empty one", () => {
    for (const not of ["", "no report", "{}", '{"a":[1]', "[1", "[1]", "[null]", `leaks found: 1\n${report([{}])}`]) expect(parseGitleaks(not, "/repo"), not).toBeNull();
    expect(parseGitleaks("[]", "/repo")).toEqual([]);
    expect(parseGitleaks(`\n${report([{}])}\n`, "/repo")).toHaveLength(1);
  });

  it("a file is named from the folder that was read, and an entry that names none or leaves the folder is left out", () => {
    const read = parseGitleaks(report([{ File: "/repo/src/a.php" }, { File: "src\\b.php" }, { File: "/tmp/scripts/3.js" }, { File: "" }, { File: "/repo/../etc/passwd" }, { RuleID: "bad rule" }, { StartLine: -4 }, { Commit: "not-a-commit", Date: "yesterday" }]), "/repo") as Leak[];
    expect(read.map((one) => one.file)).toEqual(["src/a.php", "src/b.php", "tmp/scripts/3.js", "a.php", "a.php"]);
    expect(read[3]?.line).toBe(0);
    expect(read[4]).toMatchObject({ commit: null, date: null });
    expect(parseGitleaks(report([{ File: "/tmp/scripts/3.js" }]), "/tmp/scripts")?.[0]?.file).toBe("3.js");
  });
});

describe("secrets in the source", () => {
  const drafts = normaliseSourceLeaks(leaks, true);

  it("one finding for one rule in one file by one commit, with no value in it", () => {
    expect(drafts.map((one) => one.title)).toEqual(["Secret in the source: github-pat in public/js/app.js", "Secret in the source: stripe-access-token in config.php"]);
    for (const one of drafts) {
      expect(one).toMatchObject({ tool: "gitleaks", category: "secrets", cwe: "CWE-798", severity: "high", confidence: "medium" });
      expect(one.evidence).toMatchObject({ kind: "text" });
      expect(JSON.stringify(one)).toContain("Value: not kept");
      expect(one.severityReasons.join(" ")).toContain("Qaphela did not try the value, and never does.");
      expect(one.severityReasons.join(" ")).toContain("It is in the history of the source.");
      expect(one.remediation).toContain("make a new one where it was issued and end the old one");
    }
    expect(drafts[1]?.location).toEqual({ kind: "file", value: "config.php", line: 1 });
    expect(drafts[1]?.description).toMatch(/It was written into config\.php, line 1, by commit [0-9a-f]{12} of \d{4}-\d{2}-\d{2}\. The file may look different today, or be gone: the commit still has it\./);
  });

  it("is the same finding in every later scan, and another one for another commit, line, file or rule", () => {
    const first = leaks[1] as Leak;
    const print = (leak: Leak, history = true) => normaliseSourceLeaks([leak], history)[0]?.fingerprint;
    expect(print({ ...first })).toBe(print(first));
    expect(print({ ...first, description: "other words", date: "2001-01-01" })).toBe(print(first));
    for (const other of [{ commit: "a".repeat(40) }, { line: 2 }, { file: "other.php" }, { rule: "github-pat" }]) expect(print({ ...first, ...other }), JSON.stringify(other)).not.toBe(print(first));
    // The same commit seen twice is one finding.
    expect(normaliseSourceLeaks([first, { ...first }], true)).toHaveLength(1);
    // Two commits that wrote the same kind of secret into one file are two findings.
    expect(normaliseSourceLeaks([first, { ...first, commit: "b".repeat(40) }, { ...first, line: 5 }], true)).toHaveLength(3);
  });

  it("without a history it is one finding for a rule in a file, whatever the lines", () => {
    const here: Leak[] = [3, 9, 3].map((line) => ({ rule: "stripe-access-token", description: "Found a Stripe Access Token, posing a risk.", file: "a.php", line, commit: null, date: null }));
    const made = normaliseSourceLeaks(here, false);
    expect(made).toHaveLength(1);
    expect(made[0]?.description).toContain("It is in a.php, lines 3, 9. The folder has no history, so the file was read as it lies.");
    expect(made[0]?.severityReasons.join(" ")).not.toContain("history");
    expect(made[0]?.fingerprint).toBe(normaliseSourceLeaks([{ ...(here[0] as Leak), line: 40 }], false)[0]?.fingerprint);
    expect(made[0]?.evidence).toEqual({ kind: "text", text: "Rule: stripe-access-token\nFile: a.php\nLines: 3, 9\nValue: not kept" });
  });

  it("a rule that only guesses is Medium with low confidence, and says why", () => {
    const guess = normaliseSourceLeaks([{ rule: "generic-api-key", description: "Detected a Generic API Key.", file: "a.js", line: 1, commit: null, date: null }], false)[0];
    expect(guess).toMatchObject({ severity: "medium", confidence: "low" });
    expect(guess?.severityReasons[0]).toContain("It is often wrong");
  });
});

describe("secrets in the scripts the target sends", () => {
  const found: Leak[] = [
    { rule: "stripe-access-token", description: "Found a Stripe Access Token, posing a risk.", file: "2.js", line: 1, commit: null, date: null },
    { rule: "stripe-access-token", description: "Found a Stripe Access Token, posing a risk.", file: "2.js", line: 7, commit: null, date: null },
    { rule: "github-pat", description: "Uncovered a GitHub Personal Access Token.", file: "2.js", line: 7, commit: null, date: null },
    { rule: "github-pat", description: "Uncovered a GitHub Personal Access Token.", file: "9.js", line: 1, commit: null, date: null },
    { rule: "github-pat", description: "Uncovered a GitHub Personal Access Token.", file: "other.txt", line: 1, commit: null, date: null },
  ];
  const urls = ["http://t/a.js", "http://t/assets/app.js"];
  const urlOf = (file: string) => urls[Number(/^(\d+)\.js$/.exec(file)?.[1] ?? 0) - 1];
  const drafts = normaliseScriptLeaks(found, urlOf);

  it("one finding for a rule in a script, at the script's address, and nothing that has no address", () => {
    expect(drafts.map((one) => [one.title, one.location])).toEqual([
      ["Secret in a script sent to the browser: stripe-access-token", { kind: "url", value: "http://t/assets/app.js", method: "GET" }],
      ["Secret in a script sent to the browser: github-pat", { kind: "url", value: "http://t/assets/app.js", method: "GET" }],
    ]);
    expect(drafts[0]?.description).toContain("It is in the script at http://t/assets/app.js, lines 1, 7, 2 times.");
    expect(drafts[0]?.severityReasons.at(-1)).toBe("The target sends this script to every visitor, so every visitor can read what is in it.");
    expect(drafts[0]).toMatchObject({ severity: "high", confidence: "medium", category: "secrets" });
    expect(drafts[0]?.fingerprint).not.toBe(drafts[1]?.fingerprint);
    expect(drafts[0]?.fingerprint).not.toBe(normaliseSourceLeaks([found[0] as Leak], false)[0]?.fingerprint);
  });
});

describe("where the steps are", () => {
  it("on Standard and Deep, after the crawl and before the tools that send the most, with a pinned image", () => {
    expect(toolsFor("recon").map((one) => one.tool)).not.toContain("gitleaks");
    for (const profile of ["standard", "deep"] as const) {
      const plan = planFor(profile).map((one) => one.tool);
      expect(plan.indexOf("gitleaks")).toBe(plan.indexOf("osv-scanner") + 1);
      // The source rules and the routes against the middleware stand between the two: they read the source too.
      expect(plan.indexOf("gitleaks-scripts")).toBe(plan.indexOf("gitleaks") + 3);
      expect(plan.indexOf("katana")).toBeLessThan(plan.indexOf("gitleaks-scripts"));
      expect(plan.indexOf("gitleaks-scripts")).toBeLessThan(plan.indexOf("zap"));
    }
    expect(IMAGES.gitleaks.ref).toMatch(/^ghcr\.io\/gitleaks\/gitleaks@sha256:[0-9a-f]{64}$/);
  });
});

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { foundLines } from "@/lib/engine/impact";
import { normaliseOpengrep } from "@/lib/engine/normalisers/opengrep";
import { detectStack, PACKS } from "@/lib/engine/stack";
import { CATEGORIES } from "@/lib/engine/types";
import { opengrepCommand, PACK_RULES, PACKS_DIR, parseOpengrep } from "@/lib/runners/opengrep";
import { PLANTED_GENERAL, PLANTED_PACKS } from "../fixtures/pack-repo.mjs";

/** Real reports: Opengrep 2.1.0 with the general rules and both packs over each planted folder (tests/fixtures/pack-repo.mjs). */
const real = (pack: string) => parseOpengrep(readFileSync(`tests/fixtures/opengrep-${pack}.json`, "utf8"));
const yaml = (pack: string) => readFileSync(`scanner-images/opengrep/packs/${pack}.yaml`, "utf8");

describe("the stack detector", () => {
  const next = { "package.json": '{ "dependencies": { "next": "15.0.0" } }' };
  const laravel = { "composer.json": '{ "require": { "laravel/framework": "^11.0" } }' };

  it("picks a pack by what the source names", () => {
    expect(detectStack({ manifests: next, files: ["package.json", "app/page.tsx"] })).toEqual([{ pack: "nextjs", label: "Next.js", why: ["package.json names the package next."], source: true }]);
    expect(detectStack({ manifests: laravel, files: ["composer.json"] }).map((one) => one.pack)).toEqual(["laravel"]);
    expect(detectStack({ manifests: { "apps/web/package.json": '{ "devDependencies": { "next": "15" } }' }, files: [] })[0]?.why).toEqual(["apps/web/package.json names the package next."]);
  });

  it("picks both for a folder that holds both, in a fixed order", () => {
    expect(detectStack({ manifests: { ...laravel, ...next }, files: [] }).map((one) => one.pack)).toEqual(["nextjs", "laravel"]);
  });

  it("knows the files that only the framework has", () => {
    expect(detectStack({ manifests: {}, files: ["web/next.config.mjs"] })[0]?.why).toEqual(["The source has a web/next.config.mjs."]);
    expect(detectStack({ manifests: {}, files: ["artisan", "bootstrap/app.php"] })[0]?.why).toEqual(["The source has artisan and bootstrap/app.php."]);
    // A file called artisan alone is no Laravel.
    expect(detectStack({ manifests: {}, files: ["artisan"] })).toEqual([]);
  });

  it("picks a pack by what the running target showed, and says that the source did not", () => {
    expect(detectStack({ manifests: {}, files: [], technologies: ["Next.js:15.0.0", "React"] })).toEqual([{ pack: "nextjs", label: "Next.js", why: ["httpx named Next.js on the running target."], source: false }]);
    expect(detectStack({ manifests: {}, files: [], headers: { "x-powered-by": "Next.js" }, paths: ["/_next/static/chunks/main.js"] })[0]?.why).toHaveLength(2);
    expect(detectStack({ manifests: {}, files: [], headers: { "set-cookie": "XSRF-TOKEN=a; path=/, laravel_session=b; path=/; httponly" } })[0]?.pack).toBe("laravel");
    expect(detectStack({ manifests: {}, files: [], technologies: ["Laravel"] })[0]).toMatchObject({ pack: "laravel", source: false });
  });

  it("picks nothing where nothing was seen, and is not misled", () => {
    expect(detectStack({ manifests: {}, files: [] })).toEqual([]);
    expect(detectStack({ manifests: { "package.json": '{ "dependencies": { "next-auth": "5", "express": "4" } }', "composer.json": '{ "require": { "laravel/pint": "1" } }' }, files: ["src/next.config.txt"], technologies: ["Express", "PHP"], paths: ["/next/page"] })).toEqual([]);
    expect(detectStack({ manifests: { "package.json": "not json", "composer.json": "[]" }, files: [] })).toEqual([]);
  });
});

describe("the rules of the packs", () => {
  it("the command names a pack only by a file of the image, from our own list", () => {
    expect(opengrepCommand(["laravel", "nextjs"]).slice(0, 7)).toEqual(["scan", "--config", "/opt/qaphela-rules", "--config", `${PACKS_DIR}/nextjs.yaml`, "--config", `${PACKS_DIR}/laravel.yaml`]);
    expect(opengrepCommand(["../../etc" as never]).filter((one) => one === "--config")).toHaveLength(1);
  });

  for (const pack of PACKS) {
    const text = yaml(pack);
    const ids = [...text.matchAll(/^ {2}- id: (\S+)$/gm)].map((match) => match[1]);

    it(`${pack}: the list of rules is the file of the image, and every rule has a planted mistake`, () => {
      expect(ids).toEqual([...PACK_RULES[pack]]);
      expect([...ids].sort()).toEqual(PLANTED_PACKS[pack].map((one) => one.rule).sort());
    });

    it(`${pack}: every rule names a category of ours, a CWE, a fix, how bad it is and why`, () => {
      for (const block of text.split(/^ {2}- id: /m).slice(1)) {
        const name = block.split("\n")[0];
        expect(CATEGORIES as readonly string[], name).toContain(/^ {6}category: (\S+)$/m.exec(block)?.[1]);
        expect(block, name).toMatch(/^ {6}cwe: CWE-\d+$/m);
        expect(block, name).toMatch(/^ {6}fix: \S/m);
        expect(block, name).toMatch(/^ {6}rated: \S/m);
        expect(block, name).toMatch(/^ {4}severity: (ERROR|WARNING)$/m);
        // A rule that only sees that something is missing, or does not know where a value comes from, says that it is less sure.
        if (/without-check|not-cleaned|not-escaped|joined/.test(name ?? "")) expect(block, name).toMatch(/^ {6}confidence: low$/m);
      }
    });

    it(`${pack}: the real report has every planted mistake at its line, and nothing in a safe file`, () => {
      const report = real(pack);
      expect(report?.errors).toEqual([]);
      const found = (report?.matches ?? []).map(({ rule, file, startLine }) => `${rule} ${file}:${startLine}`).sort();
      expect(found).toEqual([...PLANTED_PACKS[pack], ...PLANTED_GENERAL[pack]].map((one) => `${one.rule} ${one.file}:${one.line}`).sort());
      expect(found.filter((one) => /safe/i.test(one))).toEqual([]);
    });
  }

  it("a finding of a pack says why in the words of its rule, is never more than medium sure, and never says that it can be used", () => {
    const drafts = normaliseOpengrep(real("nextjs")?.matches ?? []);
    expect(drafts).toHaveLength(PLANTED_PACKS.nextjs.length);
    const action = drafts.find((one) => one.ruleId === "opengrep:next-action-without-check");
    expect(action).toMatchObject({ category: "access_control", cwe: "CWE-862", severity: "medium", confidence: "low", location: { kind: "file", value: "app/orders/actions.ts", line: 5 } });
    expect(action?.severityReasons[0]).toContain("A check in a function that the action calls is not seen");
    expect(action?.severityReasons[1]).toBe("A rule read this one file of the source as text. Nothing was asked of the running target, and what stands in other files is not known to the rule.");
    expect(drafts.find((one) => one.ruleId === "opengrep:next-public-secret")).toMatchObject({ category: "secrets", confidence: "medium" });
    for (const draft of drafts) expect(draft.verification).toBeUndefined();
    // A rule cannot make itself more sure than a rule is.
    const one = real("nextjs")?.matches[0];
    expect(one && normaliseOpengrep([{ ...one, confidence: "high" }])[0]?.confidence).toBe("medium");
  });

  it("the general rule reports a value of a Laravel request, and the pack's rule leaves that line to it", () => {
    const drafts = normaliseOpengrep(real("laravel")?.matches ?? []);
    const search = drafts.filter((one) => one.location.kind === "file" && one.location.value === "app/Http/Controllers/SearchController.php");
    expect(search.map((one) => one.ruleId)).toEqual(["opengrep:php-sql-from-request"]);
    expect(search[0]).toMatchObject({ severity: "high", confidence: "medium" });
    expect(search[0]?.severityReasons[1]).toContain("followed the value inside this one file");
  });

  it("the page of a finding says that the rule is of a pack", () => {
    expect(foundLines([{ tool: "opengrep", ruleId: "opengrep:laravel-csrf-off", identity: null }], { verification: "unverified" }).join(" ")).toContain("It is one of the rules for Laravel, which ran because the scan saw that the project is built on it.");
    expect(foundLines([{ tool: "opengrep", ruleId: "opengrep:php-sql-from-request", identity: null }], { verification: "unverified" }).join(" ")).toContain("which follows a value from a request inside one file");
  });
});

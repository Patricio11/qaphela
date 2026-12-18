import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildImportIndex, isReadForImports, namesOfPhp, namespacesOfComposerLock, packageOfSpecifier, packagesOfScript, sayImported, importOf, withImports } from "@/lib/engine/imports";
import { normaliseOsv, normaliseTrivyConfig, normaliseTrivyPackages } from "@/lib/engine/normalisers/deps";
import { parseOsvOutput } from "@/lib/runners/osv-scanner";
import { parseTrivyOutput, SKIPPED_DIRS, type TrivyReport } from "@/lib/runners/trivy";
import { PLANTED_FILES, PLANTED_IMPORTS } from "../fixtures/planted-repo.mjs";

// The planted folder as a step reads it: without the folders of other people's code.
const own = Object.entries(PLANTED_FILES)
  .filter(([file]) => !file.split("/").some((part) => SKIPPED_DIRS.includes(part)))
  .map(([file, text]) => ({ path: file, text }));
const index = buildImportIndex(own);
const trivy = parseTrivyOutput(readFileSync("tests/fixtures/trivy.json", "utf8")) as TrivyReport;
const packages = [...normaliseTrivyPackages(trivy), ...normaliseOsv(parseOsvOutput(readFileSync("tests/fixtures/osv-scanner.json", "utf8")) ?? { files: [], vulnerabilities: [] })];

describe("the package a file names", () => {
  it("is the first part of what is imported, or the first two with a scope", () => {
    expect(packageOfSpecifier("lodash")).toBe("lodash");
    expect(packageOfSpecifier("lodash/fp")).toBe("lodash");
    expect(packageOfSpecifier("@Scope/Name/sub/file.js")).toBe("@scope/name");
    for (const not of ["./lodash", "../lodash", "/lodash", "node:fs", "@/lib/x", "", "https://example.test/x.js", "#internal"]) expect(packageOfSpecifier(not), not).toBeNull();
  });

  it("is read from every way a script names a package", () => {
    const text = [
      'import a from "pkg-a";',
      "import { b } from 'pkg-b/sub';",
      'import "pkg-c/styles.css";',
      'export * from "@scope/pkg-d";',
      'const e = require("pkg-e");',
      "const f = await import('pkg-f');",
      "const g = require.resolve(`pkg-g`);",
      'import type { H } from "pkg-h";',
      'import own from "./pkg-own";',
      'const text = "pkg-text";',
    ].join("\n");
    expect(packagesOfScript(text)).toEqual(["@scope/pkg-d", "pkg-a", "pkg-b", "pkg-c", "pkg-e", "pkg-f", "pkg-g", "pkg-h"]);
  });

  it("in PHP is every name with a namespace, and what `use` names alone", () => {
    const text = "<?php\nnamespace App\\Http;\nuse GuzzleHttp\\Client;\nuse Symfony\\Component\\{Yaml\\Yaml, Finder};\nuse Monolog;\nuse Carbon as C;\n$x = new \\Illuminate\\Support\\Collection();\nuse function Safe\\json_decode;\n$plain = strlen('x');";
    const names = namesOfPhp(text);
    for (const one of ["guzzlehttp\\client", "symfony\\component", "illuminate\\support\\collection", "monolog", "carbon", "safe\\json_decode", "app\\http"]) expect(names, one).toContain(one);
    expect(names).not.toContain("strlen");
  });
});

describe("the namespaces of a composer.lock", () => {
  it("are those of PSR-4 and PSR-0, of both lists, and of nothing else", () => {
    const lock = JSON.stringify({
      packages: [
        { name: "Vendor/Four", autoload: { "psr-4": { "Vendor\\Four\\": "src/", "Vendor\\Other\\": "lib/" } } },
        { name: "vendor/zero", autoload: { "psr-0": { "Zero\\Thing": "src/", Twig_: "lib/", "": "x/" } } },
        { name: "vendor/classmap", autoload: { classmap: ["src/"], files: ["a.php"] } },
        { name: "vendor/none" },
        { autoload: { "psr-4": { "No\\Name\\": "" } } },
      ],
      "packages-dev": [{ name: "vendor/dev", autoload: { "psr-4": { "Dev\\": "src/" } } }],
    });
    expect([...namespacesOfComposerLock(lock)]).toEqual([
      ["vendor/four", ["vendor\\four", "vendor\\other"]],
      ["vendor/zero", ["zero\\thing"]],
      ["vendor/dev", ["dev"]],
    ]);
    for (const not of ["", "not json", "[]", "null", '{"packages":"x"}']) expect(namespacesOfComposerLock(not).size).toBe(0);
  });
});

describe("whether the source imports a package", () => {
  it("is told for the planted packages, with the files that name them", () => {
    for (const [name, files] of Object.entries(PLANTED_IMPORTS.imported)) expect(importOf(index, name.includes("/") ? "Packagist" : "npm", name), name).toEqual({ state: "imported", files, fileCount: files.length });
    for (const name of PLANTED_IMPORTS.notImported) expect(importOf(index, name.includes("/") ? "Packagist" : "npm", name), name).toEqual({ state: "not-imported", files: [], fileCount: 0 });
    for (const name of PLANTED_IMPORTS.cannotTell) expect(importOf(index, "Packagist", name), name).toBeNull();
  });

  it("does not take what other people's code names for the project's", () => {
    expect(PLANTED_FILES["node_modules/handlebars/index.js"]).toContain("minimist");
    expect(importOf(index, "npm", "minimist")?.state).toBe("not-imported");
    expect(isReadForImports("src/a.tsx") && isReadForImports("x/composer.lock") && isReadForImports("A.PHP") && isReadForImports("b.vue")).toBe(true);
    expect(isReadForImports("package-lock.json") || isReadForImports("readme.md") || isReadForImports("composer.json")).toBe(false);
  });

  it("is not told where it cannot be", () => {
    expect(importOf(index, "PyPI", "django")).toBeNull();
    expect(importOf(index, "Go", "lodash")).toBeNull();
    // A source without a file of the language: nothing was read that could name the package.
    expect(importOf(buildImportIndex(own.filter((one) => !one.path.endsWith(".js"))), "npm", "minimist")).toBeNull();
    expect(importOf(buildImportIndex(own.filter((one) => !one.path.endsWith(".php"))), "Packagist", "guzzlehttp/guzzle")).toBeNull();
    expect(importOf(buildImportIndex(own.filter((one) => !one.path.endsWith(".lock"))), "Packagist", "guzzlehttp/guzzle")).toBeNull();
  });

  it("a namespace is matched whole, in any case, and a name is found in any case", () => {
    const made = buildImportIndex([
      { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "a/guzzle", autoload: { "psr-4": { "Guzzle\\": "" } } }, { name: "a/exact", autoload: { "psr-4": { "Exact\\Thing\\": "" } } }] }) },
      { path: "a.php", text: "<?php use GuzzleHttp\\Client; use EXACT\\thing;" },
      { path: "b.js", text: 'require("Lodash")' },
    ]);
    expect(importOf(made, "Packagist", "a/guzzle")?.state).toBe("not-imported");
    expect(importOf(made, "packagist", "A/Exact")).toEqual({ state: "imported", files: ["a.php"], fileCount: 1 });
    expect(importOf(made, "NPM", "lodash")?.state).toBe("imported");
    // A file that names two classes of one package is one file.
    const twice = buildImportIndex([
      { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "a/b", autoload: { "psr-4": { "A\\B\\": "" } } }] }) },
      { path: "x.php", text: "<?php use A\\B\\One; use A\\B\\Two;" },
    ]);
    expect(importOf(twice, "Packagist", "a/b")).toEqual({ state: "imported", files: ["x.php"], fileCount: 1 });
  });

  it("shows the first five files, each once, and says how many there are", () => {
    const made = buildImportIndex(["g", "a", "c", "b", "e", "d", "f"].map((name) => ({ path: `${name}.js`, text: 'import "x"; require("x");' })));
    const use = importOf(made, "npm", "x");
    expect(use).toEqual({ state: "imported", files: ["a.js", "b.js", "c.js", "d.js", "e.js"], fileCount: 7 });
    expect(sayImported("x", use as NonNullable<typeof use>)).toBe("The source imports x: a.js, b.js, c.js, d.js, e.js, and 2 more. Whether it uses the part that has the flaw is not known.");
  });
});

describe("marking the findings", () => {
  const marked = withImports(packages, index);
  const of = (name: string) => marked.filter((one) => one.location.value === name);

  it("every finding of a planted package says which it is, and its severity stays", () => {
    expect(marked.map((one) => one.severity)).toEqual(packages.map((one) => one.severity));
    for (const name of Object.keys(PLANTED_IMPORTS.imported)) {
      expect(of(name).length, name).toBeGreaterThan(0);
      for (const one of of(name)) {
        expect(one.imported?.state).toBe("imported");
        expect(one.severityReasons.at(-1)).toMatch(new RegExp(`^The source imports ${name.replace("/", "\\/")}: `));
      }
    }
    for (const name of PLANTED_IMPORTS.notImported) {
      expect(of(name).length, name).toBeGreaterThan(0);
      for (const one of of(name)) {
        expect(one.imported).toEqual({ state: "not-imported", files: [], fileCount: 0 });
        expect(one.severityReasons.at(-1)).toBe(`No file of the source imports ${name} by name, so this is listed below the findings of the same severity. It can still run, as a part of another package: it is not hidden, and its severity is not changed.`);
      }
    }
  });

  it("one for which it cannot be told is left as it is, and so is what is not a package", () => {
    const unsure = packages.filter((one) => PLANTED_IMPORTS.cannotTell.includes(one.location.value));
    expect(unsure.length).toBeGreaterThan(0);
    expect(withImports(unsure, index)).toEqual(unsure);
    const config = normaliseTrivyConfig(trivy);
    expect(config.length).toBeGreaterThan(0);
    expect(withImports(config, index)).toEqual(config);
    expect(marked.length).toBe(packages.length);
  });
});

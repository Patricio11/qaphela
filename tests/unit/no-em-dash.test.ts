import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

// House style: no em-dash anywhere. Built from its code point so this file passes its own test.
const EM_DASH = String.fromCharCode(0x2014);
const ROOT = process.cwd();
const SKIP_DIRS = new Set(["node_modules", ".next", ".git", "playwright-report", "test-results", "coverage", "scan-output"]);
const TEXT = /\.(ts|tsx|mjs|js|json|md|css|sql|yml|yaml|html|txt|example)$|^(Dockerfile|\.gitignore)$/;

function* walk(dir: string): Generator<string> {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(join(dir, entry.name));
    } else if (TEXT.test(entry.name) && entry.name !== "package-lock.json") {
      yield join(dir, entry.name);
    }
  }
}

describe("house style", () => {
  it("has no em-dash in any source, doc or config file", () => {
    const offenders: string[] = [];
    for (const file of walk(ROOT)) {
      const lines = readFileSync(file, "utf8").split("\n");
      lines.forEach((line, index) => {
        if (line.includes(EM_DASH)) offenders.push(`${relative(ROOT, file)}:${index + 1}`);
      });
    }
    expect(offenders).toEqual([]);
  });
});

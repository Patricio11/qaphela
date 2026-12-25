import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { promises as nodeFs } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { systemClock } from "@/lib/clock";
import { codeOfTheReaders, FRESH_ENV, type Kept, readSourceKept, sayKept } from "@/lib/scan/source-kept";
import { readSource } from "@/lib/scan/source-routes";
import { firstChange, STILL_SETTLING_MS, type Witness, witnessed } from "@/lib/scan/source-witness";
import { ACCESS_SOURCE } from "../fixtures/access-app.mjs";
import { LARAVEL_SOURCE } from "../fixtures/laravel-app.mjs";
import { YII_SOURCE } from "../fixtures/yii-app.mjs";

const made: string[] = [];
afterAll(() => made.forEach((one) => rmSync(one, { recursive: true, force: true })));

/** Long enough ago that no file counts as still settling. */
const THEN = new Date(systemClock.now().getTime() - 3_600_000);
const aged = (file: string, at = THEN) => utimesSync(file, at, at);

function repoOf(files: Record<string, string>): string {
  const root = mkdtempSync(path.join(tmpdir(), "qaphela-kept-repo-"));
  made.push(root);
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    writeFileSync(path.join(root, file), text);
    aged(path.join(root, file));
  }
  return root;
}

describe("a reading of the source that is kept while nothing that was read has changed", () => {
  let repo = "";
  let folder = "";
  const read = (options: { fresh?: boolean; code?: string | null } = {}, allowances: Parameters<typeof readSourceKept>[2] = []) => readSourceKept(systemClock, repo, allowances, "/", {}, { folder, code: "code-1", ...options });
  const why = (kept: Kept) => (kept.reused ? "reused" : kept.why);
  beforeEach(() => {
    repo = repoOf(ACCESS_SOURCE);
    folder = mkdtempSync(path.join(tmpdir(), "qaphela-kept-"));
    made.push(folder);
  });

  it("reads once, and gives the same reading again without reading", async () => {
    const first = await read();
    expect(first.kept).toEqual({ reused: false, why: "no reading of this folder was kept for these allowances and this code", kept: true });
    const second = await read();
    expect(second.kept).toMatchObject({ reused: true });
    expect(second.kept.reused && second.kept.asked).toBeGreaterThan(Object.keys(ACCESS_SOURCE).length);
    // What comes out of the file is what a reading of now gives, and what the first one gave.
    expect(second.reading).toEqual(JSON.parse(JSON.stringify(await readSource(repo))));
    expect(second.reading).toEqual(JSON.parse(JSON.stringify(first.reading)));
    expect(second.reading.routes.length).toBeGreaterThan(5);
    expect(second.reading.changes.length).toBeGreaterThan(0);
    expect(sayKept(second.kept)).toMatch(/^The source was not read again: the reading of \d{4}-/);
    expect(sayKept(first.kept)).toBe("The source was read: no reading of this folder was kept for these allowances and this code. The reading is kept for the next scan, for as long as no file or folder that was read changes.");
  });

  it("reads again when a file that was read has changed, also where its size stayed", async () => {
    await read();
    const file = path.join(repo, "lib/offers.ts");
    const text = readFileSync(file, "utf8");
    // The same length, another call, and a time of its own.
    writeFileSync(file, text.replace("db.insert(trials)", "db.select(trials)"));
    expect(statSync(file).size).toBe(Buffer.byteLength(text));
    aged(file, new Date(THEN.getTime() + 60_000));
    const after = await read();
    expect(why(after.kept)).toMatch(/^lib\/offers\.ts has changed since the reading of /);
    expect(after.kept).toMatchObject({ reused: false, kept: true });
    expect(JSON.stringify(after.reading.changes)).not.toContain("db.insert(trials) in lib/offers.ts");
    expect((await read()).kept.reused).toBe(true);
  });

  it("reads again when a file is new in a folder that was listed, or one that was read is gone", async () => {
    await read();
    const added = path.join(repo, "app/refunds/page.tsx");
    mkdirSync(path.dirname(added), { recursive: true });
    writeFileSync(added, "export default async function Page() {\n  await db.delete(refunds);\n  return null;\n}");
    aged(added);
    const after = await read();
    expect(after.kept.reused).toBe(false);
    expect(after.reading.routes.map((route) => route.template)).toContain("/refunds");
    expect((await read()).kept.reused).toBe(true);
    rmSync(path.join(repo, "app/offers/end/page.tsx"));
    const gone = await read();
    expect(gone.kept.reused).toBe(false);
    expect(gone.reading.routes.map((route) => route.template)).not.toContain("/offers/end");
  });

  it("leaves a file alone that the reader never asked about", async () => {
    await read();
    writeFileSync(path.join(repo, "README.md"), "# Notes");
    mkdirSync(path.join(repo, "docs"));
    writeFileSync(path.join(repo, "docs/plan.txt"), "nothing that a route reads");
    expect((await read()).kept.reused).toBe(true);
  });

  it("does not trust a file that was changed just before the reading began", async () => {
    const file = path.join(repo, "lib/offers.ts");
    writeFileSync(file, readFileSync(file, "utf8"));
    await read();
    const again = await read();
    expect(why(again.kept)).toMatch(/lib\/offers\.ts has changed since the reading of .*, or was changed too shortly before it to be sure$/);
    expect(STILL_SETTLING_MS).toBeGreaterThanOrEqual(2_000);
  });

  it("reads again when the code of the readers changed, when a person allowed something else, and when it is told to", async () => {
    await read();
    expect(why((await read({ code: "code-2" })).kept)).toBe("no reading of this folder was kept for these allowances and this code");
    expect(why((await read({}, [{ place: "/offers/welcome", writes: ["db.insert(trials)"], reason: "A test." }])).kept)).toBe("no reading of this folder was kept for these allowances and this code");
    // Each of them has its own file, and the first one is still good.
    expect((await read()).kept.reused).toBe(true);
    expect(readdirSync(folder).filter((name) => name.endsWith(".json"))).toHaveLength(3);
    expect(why((await read({ fresh: true })).kept)).toBe(`${FRESH_ENV} is set`);
    process.env[FRESH_ENV] = "1";
    try {
      expect((await readSourceKept(systemClock, repo, [], "/", {}, { folder, code: "code-1" })).kept.reused).toBe(false);
    } finally {
      delete process.env[FRESH_ENV];
    }
  });

  it("keeps nothing where the code of the readers cannot be told, and says so", async () => {
    const got = await read({ code: null });
    expect(got.kept).toEqual({ reused: false, why: "the code of the readers is not there to compare a kept reading with", kept: false, whyNot: "it could not be told later whether the same code made it" });
    expect(readdirSync(folder)).toEqual([]);
    expect(sayKept(got.kept)).toMatch(/The reading is not kept: it could not be told later whether the same code made it\.$/);
    expect(await codeOfTheReaders(repo)).toBeNull();
    const here = await codeOfTheReaders();
    expect(here).toMatch(/^[0-9a-f]{64}$/);
    expect(await codeOfTheReaders()).toBe(here);
  });

  it("sets a damaged file aside, and one that is of another folder or another code", async () => {
    await read();
    const [name = ""] = readdirSync(folder);
    const file = path.join(folder, name);
    const whole = readFileSync(file, "utf8");
    for (const damaged of [whole.slice(0, whole.length / 2), "", "[]", JSON.stringify({ ...JSON.parse(whole), root: "/somewhere/else" }), JSON.stringify({ ...JSON.parse(whole), code: "code-0" }), JSON.stringify({ ...JSON.parse(whole), witness: [] }), JSON.stringify({ ...JSON.parse(whole), reading: { routes: "none" } })]) {
      writeFileSync(file, damaged);
      const got = await read();
      expect(got.kept, damaged.slice(0, 40)).toEqual({ reused: false, why: "the kept reading could not be read back, so it was set aside", kept: true });
      expect(got.reading.routes.length).toBeGreaterThan(5);
      expect((await read()).kept.reused).toBe(true);
    }
    // No half file and no leftover of the writing is left behind.
    expect(readdirSync(folder)).toEqual([name]);
  });

  it("gives back a reading of a Laravel and of a Yii application as it was made", async () => {
    for (const source of [LARAVEL_SOURCE, YII_SOURCE]) {
      repo = repoOf(source);
      const first = await readSourceKept(systemClock, repo, [], "/", { sends: true }, { folder, code: "code-1" });
      expect(first.kept).toMatchObject({ reused: false, kept: true });
      const second = await readSourceKept(systemClock, repo, [], "/", { sends: true }, { folder, code: "code-1" });
      expect(second.kept.reused).toBe(true);
      expect(second.reading).toEqual(JSON.parse(JSON.stringify(first.reading)));
      expect(second.reading.routes.length).toBeGreaterThan(3);
      // With and without what is read for signed-in attack requests are two readings.
      expect((await readSourceKept(systemClock, repo, [], "/", {}, { folder, code: "code-1" })).kept.reused).toBe(false);
    }
  });
});

describe("the witness of a reading", () => {
  it("writes down what was asked, and a file that could not be opened never reads the same again", async () => {
    const repo = repoOf({ "a.txt": "one", "sub/b.txt": "two" });
    const witness: Witness = new Map();
    const fs = witnessed(nodeFs, witness);
    await fs.lstat(path.join(repo, "a.txt"));
    await fs.readFile(path.join(repo, "sub/b.txt"), "utf8");
    await fs.readdir(path.join(repo, "sub"), { withFileTypes: true });
    await fs.readdir(repo);
    await fs.realpath(repo);
    await fs.readFile(path.join(repo, "none.txt"), "utf8").catch(() => null);
    await fs.readFile(path.join(repo, "sub"), "utf8").catch(() => null);
    expect([...witness.keys()].map((key) => key.split(" ")[0])).toEqual(["lstat", "readFile", "readdir", "readdir-names", "realpath", "readFile", "readFile"]);
    expect(witness.get(`readFile ${path.join(repo, "none.txt")}`)).toBe("!ENOENT");
    expect(witness.get(`readFile ${path.join(repo, "sub")}`)).toMatch(/^not opened !/);
    const all = [...witness];
    // Everything but the folder that was opened as a file is answered as it was.
    expect(await firstChange(all.slice(0, 6), systemClock.now().getTime())).toBeNull();
    expect(await firstChange(all, systemClock.now().getTime())).toBe(path.join(repo, "sub"));
    // A name that is new in a listed folder is a change, also when no file that was read is touched.
    writeFileSync(path.join(repo, "sub/c.txt"), "three");
    expect(await firstChange(all.slice(0, 6), systemClock.now().getTime())).toBe(path.join(repo, "sub"));
  });
});

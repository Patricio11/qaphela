import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { IMAGES } from "@/lib/docker/images";
import type { Scope } from "@/lib/scope";
import { CATALOGUE } from "@/lib/runners/nuclei-catalogue";
import { NUCLEI_LEFT_OUT, NUCLEI_RAW } from "@/lib/runners/nuclei-left-out";
import { type Decided, targetKind, type TargetKind, templatePolicy, TEMPLATE_CLASSES } from "@/lib/runners/nuclei-policy";
import { NUCLEI_QUARANTINED } from "@/lib/runners/nuclei-quarantine";
import { type Review, REVIEWS, type ReviewedTemplate, selectChanges, selectTemplates, sumsOf } from "@/lib/runners/nuclei-reviewed";

const TARGETS: TargetKind[] = ["public", "private", "this-computer", "uat", "contained"];
const scopeOf = (host: string): Scope => ({ origins: [{ host, port: 443 }], pathPrefixes: ["/"] });

describe("which templates may run", () => {
  const decided = (about: Partial<NonNullable<Decided>>): Decided => ({ class: "read-only", current: true, standard: true, ...about });

  it("is this table, on Standard and on Deep", () => {
    const expected = {
      "read-only": ["run", "run", "run", "run", "run"],
      additive: ["blocked", "blocked", "blocked", "blocked", "approval"],
      "state-modifying": ["blocked", "blocked", "blocked", "blocked", "approval"],
      never: ["blocked", "blocked", "blocked", "blocked", "blocked"],
    };
    for (const profile of ["standard", "deep"] as const) {
      for (const one of TEMPLATE_CLASSES) expect(TARGETS.map((target) => templatePolicy(decided({ class: one }), target, profile).decision), `${one} on ${profile}`).toEqual(expected[one]);
    }
  });

  it("lets only an additive template be fit for a test system, and only there", () => {
    const fit = TEMPLATE_CLASSES.filter((one) => one !== "read-only").map((one) => TARGETS.map((target) => templatePolicy(decided({ class: one, uat: true }), target, "deep").decision));
    expect(fit).toEqual([
      ["blocked", "blocked", "blocked", "approval", "approval"],
      ["blocked", "blocked", "blocked", "blocked", "approval"],
      ["blocked", "blocked", "blocked", "blocked", "blocked"],
    ]);
  });

  it("blocks what nobody reviewed, what has changed since, and a class it does not know, everywhere", () => {
    for (const target of TARGETS) {
      for (const one of [null, ...TEMPLATE_CLASSES.map((name) => decided({ class: name, current: false })), decided({ class: "harmless" as never }), decided({ class: undefined as never })]) {
        expect(templatePolicy(one, target, "deep").decision).toBe("blocked");
      }
    }
  });

  it("keeps a template of Deep off Standard, and runs none on Recon", () => {
    expect(templatePolicy(decided({ standard: false }), "public", "standard").decision).toBe("blocked");
    expect(templatePolicy(decided({ standard: false }), "public", "deep").decision).toBe("run");
    expect(templatePolicy(decided({}), "public", "recon").decision).toBe("blocked");
  });

  it("never takes an address for a test system or for a contained one", () => {
    expect(targetKind(["localhost", "127.0.0.1", "::1"])).toBe("this-computer");
    expect(targetKind(["10.1.2.3"])).toBe("private");
    expect(targetKind(["localhost", "shop.example"])).toBe("public");
    for (const host of ["shop.example", "uat.example.com", "staging.local", "localhost.example.com", "127.0.0.1.example.com"]) expect(targetKind([host]), host).toBe("public");
    expect(targetKind([])).toBe("public");
  });
});

describe("the templates of a scan", () => {
  const template = (id: string, about: Partial<ReviewedTemplate> = {}): ReviewedTemplate => ({ id, path: `/opt/nuclei-templates/http/${id}.yaml`, sha256: "a".repeat(64), standard: true, posts: false, ...about });
  const review = (about: Partial<Review>): Review => ({ id: "r", class: "read-only", reason: "Only opens a page.", reviewer: "A Person", date: "2026-12-17", leavesBehind: null, uat: false, templates: [], ...about });
  const run = (reviews: Review[], profile: "standard" | "deep" = "deep", host = "shop.example") => selectTemplates(profile, scopeOf(host), reviews).templates.map((one) => one.id);

  it("are none when nothing is reviewed", () => {
    for (const profile of ["standard", "deep"] as const) {
      const none = selectTemplates(profile, scopeOf("localhost"), []);
      expect(none.templates).toEqual([]);
      expect(none.waiting).toBe(CATALOGUE[profile]);
    }
  });

  it("are only the ones reviewed as only reading, whatever the target", () => {
    const reviews = [review({ templates: [template("reads"), template("deep-only", { standard: false })] }), ...(["additive", "state-modifying", "never"] as const).map((one) => review({ id: one, class: one, uat: one === "additive", templates: [template(one)] }))];
    for (const host of ["shop.example", "uat.example.com", "10.1.2.3", "localhost"]) {
      expect(run(reviews, "deep", host), host).toEqual(["deep-only", "reads"]);
      expect(run(reviews, "standard", host), host).toEqual(["reads"]);
    }
  });

  it("leave out one that was decided twice, even when both say it reads", () => {
    expect(run([review({ templates: [template("a"), template("b")] }), review({ id: "r2", templates: [template("a")] })])).toEqual(["b"]);
    expect(run([review({ templates: [template("a")] }), review({ id: "r2", class: "never", templates: [template("a")] })])).toEqual([]);
  });

  it("cannot be one in quarantine, or one that the guard cuts in half, by calling it read-only", () => {
    const held = NUCLEI_QUARANTINED.map(({ id, path, sha256 }) => template(id, { path, sha256 }));
    expect(run([review({ templates: [...held, template(NUCLEI_LEFT_OUT[0]!.id), template("reads")] })])).toEqual(["reads"]);
  });

  it("that make something new are chosen apart, and only those that a person reviewed as additive", () => {
    const additive = (about: Partial<Review>) => review({ class: "additive", leavesBehind: "A text file in /tmp.", ...about });
    const changes = (reviews: Review[], profile: "recon" | "standard" | "deep" = "deep") => selectChanges(profile, reviews).map((one) => one.id);
    const others = (["read-only", "never"] as const).map((one) => review({ id: one, class: one, leavesBehind: "Something.", templates: [template(one)] }));
    expect(changes([...others, additive({ templates: [template("makes"), template("deep-only", { standard: false })] })])).toEqual(["deep-only", "makes"]);
    // A yes is asked for it by name, so it does not go by the list of a profile. Recon sends no probes at all.
    expect(changes([additive({ templates: [template("deep-only", { standard: false })] })], "standard")).toEqual(["deep-only"]);
    expect(changes([additive({ templates: [template("makes")] })], "recon")).toEqual([]);
    expect(changes([])).toEqual([]);
    // Decided twice, with no word on what it leaves, or cut in half by the guard.
    expect(changes([additive({ templates: [template("a")] }), additive({ id: "r2", templates: [template("a")] })])).toEqual([]);
    for (const leavesBehind of [null, " "]) expect(changes([additive({ leavesBehind, templates: [template("a")] })])).toEqual([]);
    for (const id of [NUCLEI_LEFT_OUT[0]!.id, "gradio-ssrf"]) expect(changes([additive({ templates: [template(id)] })]), id).toEqual([]);
    // One in quarantine can be, by a person's decision. It is in no other run for that.
    const held = NUCLEI_QUARANTINED.map(({ id, path, sha256 }) => template(id, { path, sha256 }));
    expect(changes([additive({ templates: held })])).toHaveLength(20);
    expect(run([additive({ templates: held })])).toEqual([]);
    expect(selectChanges("deep", [additive({ templates: [template("a")] })])[0]).toMatchObject({ sha256: "a".repeat(64), leaves: "A text file in /tmp.", reviewer: "A Person" });
  });

  it("that change or delete what is there are chosen with them, under the same rules and with their class", () => {
    const modifying = (about: Partial<Review>) => review({ class: "state-modifying", leavesBehind: " Overwrites config.txt. ", ...about });
    const changes = (reviews: Review[], profile: "recon" | "standard" | "deep" = "deep") => selectChanges(profile, reviews);
    const both = [modifying({ templates: [template("b-changes"), template("deep-only", { standard: false })] }), review({ id: "adds", class: "additive", leavesBehind: "A file.", templates: [template("a-adds")] })];
    expect(changes(both, "standard").map((one) => [one.id, one.class, one.leaves])).toEqual([["a-adds", "additive", "A file."], ["b-changes", "state-modifying", "Overwrites config.txt."], ["deep-only", "state-modifying", "Overwrites config.txt."]]);
    expect(changes(both, "recon")).toEqual([]);
    // Nobody could approve it without a word on what it changes.
    for (const leavesBehind of [null, "", " "]) expect(changes([modifying({ leavesBehind, templates: [template("a")] })])).toEqual([]);
    // Two decisions on one template, also when they differ only in the class.
    expect(changes([modifying({ templates: [template("a")] }), review({ id: "r2", class: "additive", leavesBehind: "A file.", templates: [template("a")] })])).toEqual([]);
    for (const id of [NUCLEI_LEFT_OUT[0]!.id, "gradio-ssrf"]) expect(changes([modifying({ templates: [template(id)] })]), id).toEqual([]);
    // Marked as fit for a test system by mistake, it is so nowhere.
    expect(TARGETS.filter((target) => templatePolicy({ class: "state-modifying", current: true, standard: true, uat: true }, target, "deep").decision !== "blocked")).toEqual(["contained"]);
    // It is in no ordinary run, whatever the target, in quarantine or not.
    const held = NUCLEI_QUARANTINED.map(({ id, path, sha256 }) => template(id, { path, sha256 }));
    for (const host of ["shop.example", "uat.example.com", "10.1.2.3", "localhost"]) expect(run([modifying({ uat: true, templates: [...held, template("a")] })], "deep", host), host).toEqual([]);
    expect(changes([modifying({ templates: held })])).toHaveLength(20);
  });

  it("decide what the proxy lets through: POST only when one of them has it", () => {
    const methods = (templates: ReviewedTemplate[], profile: "standard" | "deep" = "deep") => selectTemplates(profile, scopeOf("shop.example"), [review({ templates })]).methods;
    expect(methods([template("a")])).toEqual(["GET", "HEAD", "OPTIONS"]);
    expect(methods([template("a"), template("b", { posts: true, standard: false })])).toEqual(["GET", "HEAD", "OPTIONS", "POST"]);
    expect(methods([template("a"), template("b", { posts: true, standard: false })], "standard")).toEqual(["GET", "HEAD", "OPTIONS"]);
  });

  it("are written down for sha256sum, and a changed hash gives another digest", () => {
    const [a, b] = [template("a"), template("a", { sha256: "b".repeat(64) })];
    expect(sumsOf([a])).toBe(`${"a".repeat(64)}  /opt/nuclei-templates/http/a.yaml\n`);
    expect(selectTemplates("deep", scopeOf("x.example"), [review({ templates: [a] })]).digest).not.toBe(selectTemplates("deep", scopeOf("x.example"), [review({ templates: [b] })]).digest);
    const raw = NUCLEI_RAW[0]!;
    expect(selectTemplates("deep", scopeOf("x.example"), [review({ templates: [a, template("raw", { path: raw.path })] })]).raw.map((one) => one.id)).toEqual(["raw"]);
  });
});

/** The file that people's decisions are in. Whether it fits the image: `npm run nuclei:review -- check`, which every build of the images runs. */
describe("the decisions", () => {
  const proposed = JSON.parse(readFileSync("lib/runners/nuclei-proposed.json", "utf8")) as { image: string; groups: Record<string, ReviewedTemplate[]>; readOneByOne: { id: string; path: string; why: string }[] };

  it("each say who, when and why, and decide a template once", () => {
    for (const one of REVIEWS) {
      expect(TEMPLATE_CLASSES, one.id).toContain(one.class);
      expect(one.reviewer.length, one.id).toBeGreaterThan(1);
      expect(one.date, one.id).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(one.reason.length, one.id).toBeGreaterThanOrEqual(15);
      if (one.class === "read-only") expect(one.leavesBehind, one.id).toBeNull();
      if (one.uat) expect(one.class, one.id).toBe("additive");
      for (const file of one.templates) expect(file.sha256, file.id).toMatch(/^[0-9a-f]{64}$/);
    }
    const held = new Set(NUCLEI_QUARANTINED.map((one) => one.path));
    for (const one of REVIEWS.filter((review) => review.class === "read-only")) expect(one.templates.filter((file) => held.has(file.path)), one.id).toEqual([]);
    for (const one of REVIEWS.filter((review) => review.class === "additive" || review.class === "state-modifying")) expect(one.leavesBehind, one.id).toBeTruthy();
    const paths = REVIEWS.flatMap((one) => one.templates.map((file) => file.path));
    expect(new Set(paths).size).toBe(paths.length);
  });

  it("and the proposals are for the image that is used, and cover all of it", () => {
    expect([proposed.image, CATALOGUE.image]).toEqual([IMAGES.nuclei.ref, IMAGES.nuclei.ref]);
    const all = [...Object.values(proposed.groups).flat(), ...proposed.readOneByOne].map((one) => one.path);
    expect(all).toHaveLength(CATALOGUE.deep);
    expect(new Set(all).size).toBe(CATALOGUE.deep);
    for (const one of proposed.readOneByOne) expect(one.why.length, one.id).toBeGreaterThan(5);
  });

  it("no scan reads the proposals", () => {
    for (const file of ["lib/runners/nuclei-reviewed.ts", "lib/runners/nuclei.ts", "lib/runners/nuclei-policy.ts", "lib/scan/tools/nuclei.ts", "lib/scan/run-scan.ts"]) {
      expect(readFileSync(file, "utf8"), file).not.toMatch(/from "[^"]*nuclei-propos/);
    }
  });
});

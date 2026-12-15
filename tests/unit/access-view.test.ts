import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AccessCell } from "@/lib/engine/access";
import { cellState, needsDecision, rowRank } from "@/lib/findings/access-view";
import { followed } from "@/lib/scan/tools/katana";
import { readSourceRoutes } from "@/lib/scan/source-routes";

const cell = (over: Partial<AccessCell>): AccessCell => ({ subject: "b", label: "user B", outcome: "allowed", status: 200, detail: "", confirmed: null, proposed: null, finding: null, ...over });

describe("what the access table says", () => {
  it("calls a cell not expected only for a finding, or against a decision", () => {
    expect(cellState(cell({ finding: "f" }), null)).toBe("unexpected");
    expect(cellState(cell({}), "refuse")).toBe("unexpected");
    expect(cellState(cell({ outcome: "refused" }), "allow")).toBe("unexpected");
    expect(cellState(cell({ outcome: "withheld" }), "refuse")).toBe("expected");
    expect(cellState(cell({}), "limited")).toBe("expected");
    expect(cellState(cell({ proposed: "refuse" }), null)).toBe("undecided");
    expect(cellState(cell({ outcome: "untested" }), "refuse")).toBe("undecided");
    // Decided after the scan: the old finding no longer speaks for this cell.
    expect(cellState(cell({ finding: "f" }), "allow")).toBe("expected");
  });
  it("asks a person where it opens and nobody has said whether it should", () => {
    expect(needsDecision(cell({ proposed: "refuse" }), null)).toBe(true);
    expect(needsDecision(cell({ proposed: null }), null)).toBe(true);
    expect(needsDecision(cell({ proposed: "allow" }), null)).toBe(false);
    expect(needsDecision(cell({ proposed: "allow", foreign: true }), null)).toBe(true);
    expect(needsDecision(cell({ proposed: "refuse" }), "refuse")).toBe(false);
    expect(needsDecision(cell({ outcome: "refused", proposed: "refuse" }), null)).toBe(false);
  });
  it("puts what needs a person first", () => {
    expect([cell({ finding: "f" }), cell({ foreign: true }), cell({ proposed: "refuse" }), cell({ outcome: "refused" })].map((c) => rowRank([c], "/x", []))).toEqual([0, 1, 2, 3]);
    expect(rowRank([cell({})], "/x", [{ route: "/x", subject: "b", expected: "refuse" }])).toBe(0);
  });
});

describe("what the crawl came to by itself", () => {
  it("counts links and the page's own reads, not guesses and not writes", () => {
    const result = (url: string, over = {}) => ({ method: "GET", url, statusCode: 200, source: null, guessed: false, headers: {}, forms: [], xhr: [], ...over });
    const xhr = [{ method: "GET", url: "http://a.test/api/list" }, { method: "POST", url: "http://a.test/api/save" }];
    expect(followed([result("http://a.test/about", { xhr }), result("http://a.test/guess", { guessed: true })])).toEqual(["http://a.test/about", "http://a.test/api/list"]);
  });
});

describe("reading routes from a repository", () => {
  let root = "";
  beforeAll(() => {
    root = mkdtempSync(path.join(tmpdir(), "qaphela-routes-"));
    const put = (file: string, text = "") => {
      mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
      writeFileSync(path.join(root, file), text);
    };
    put("repo/next.config.ts", 'export default { basePath: "/shop" };');
    put("repo/src/app/orders/[id]/page.tsx");
    put("repo/src/app/api/orders/route.ts", "export async function GET() {}");
    put("repo/src/app/node_modules/x/page.tsx");
    put("repo/lib/page.tsx");
    put("outside/secret/page.tsx");
    // A junction needs no special right on Windows.
    symlinkSync(path.join(root, "outside"), path.join(root, "repo/src/app/linked"), "junction");
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("walks the route trees, and follows no link out of the folder", async () => {
    expect((await readSourceRoutes(path.join(root, "repo"))).map((r) => `${r.methods.join(",")} ${r.template}`)).toEqual(["GET /shop/api/orders", "GET /shop/orders/{id}"]);
  });
  it("finds nothing in a folder that is not there", async () => {
    expect(await readSourceRoutes(path.join(root, "gone"))).toEqual([]);
  });
});

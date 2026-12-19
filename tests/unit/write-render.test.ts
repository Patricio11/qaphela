import { afterEach, describe, expect, it } from "vitest";
import { judgeRender } from "@/lib/engine/render-check";
import { testWrites } from "@/lib/engine/write-tests";
import { createCanary } from "@/lib/writes/canaries";
import { inputOf, recipeOf } from "@/lib/writes/input";
import { recipeProblemOn } from "@/lib/writes/permission";
import type { WriteAsk } from "@/scanner-images/egress-proxy/ledger";
import type { EgressServer } from "@/scanner-images/egress-proxy/proxy";
import { MARKER, NEVER, recipeBody, recipeProblem, RENDER_ATTRIBUTE, renderedAttribute, renderNumbers, renderText, viewPath, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { attachments, KNOWN_RECIPES, PLANTED_VIEWS, VIEW_RECIPES } from "../fixtures/write-recipes";
import { closeAll, setup } from "./write-setup";

/** How a page shows the text of a record (Phase 5): the recipe, the mark, what is read from a browser, the ledger, and the test itself with a stand-in for the browser. The real browser is in tests/e2e/phase5-render.spec.ts. */

afterEach(closeAll);

const MARK = "qaphela-0123456789abcdef01234567";
const OTHER = "qaphela-fedcba9876543210fedcba98";
const notes = VIEW_RECIPES[0] as WriteRecipe;
const plain = KNOWN_RECIPES[0] as WriteRecipe;

describe("a recipe that names a page", () => {
  const problem = (over: Partial<WriteRecipe>) => recipeProblem({ ...notes, ...over });
  it("is accepted with a page of its own, with a list, and with the address where the record is read", () => {
    for (const recipe of VIEW_RECIPES) expect(recipeProblem(recipe), recipe.id).toBeNull();
    expect(problem({ view: {} })).toBeNull();
    expect(problem({ view: { path: "/show/notes" } })).toBeNull();
    expect(problem({ view: { path: "/show/notes?id={id}" } })).toBeNull();
    expect(viewPath(notes)).toBe("/show/notes/{id}");
    expect(viewPath({ ...notes, view: {} })).toBe("/api/notes/{id}");
    expect(viewPath(plain)).toBeNull();
  });
  it("is refused when the page is not a plain address of the target", () => {
    for (const path of ["/show/../notes/{id}", "/show/notes/%7Bid%7D", "//other.example/notes/{id}", "http://other.example/{id}", "show/notes/{id}", "/show/notes/{id}#x"]) expect(problem({ view: { path } }), path).toContain("not a plain path");
    expect(problem({ view: { path: "/show/notes/{id}/{id}" } })).toContain("must hold {id} once");
    expect(problem({ view: { path: "/show/notes?page=2" } })).toContain("query string that cannot be used");
    expect(problem({ view: { path: "/show/notes?id=7&note={id}" } })).toContain("names a record that the scan did not make");
    expect(problem({ view: { path: 7 as unknown as string } })).toContain("Say which page");
    expect(problem({ view: null as unknown as { path?: string } })).toContain("Say which page");
  });
  it("is held to the never list", () => {
    for (const path of ["/admin/notes/{id}", "/show/users/{id}", "/payments/{id}"]) expect(problem({ view: { path } }), path).toContain(NEVER);
  });
  it("needs a delete, and a marker that is text", () => {
    expect(problem({ remove: null, ownerOnly: true })).toContain("needs a way to delete the record again");
    expect(recipeProblem({ ...attachments, view: { path: "/show/attachments/{id}" } })).toContain("marker is in the file's name");
  });
  it("is held to the path scope of the target", () => {
    const scope = { origins: [{ scheme: "http" as const, host: "localhost", port: 3000 }], pathPrefixes: ["/api"] };
    expect(recipeProblemOn({ baseUrl: "http://localhost:3000", scope }, notes)).toBe("/show/notes/{id} is outside this target's path scope.");
    expect(recipeProblemOn({ baseUrl: "http://localhost:3000", scope }, { ...notes, view: {} })).toBeNull();
  });
  it("goes through the confirm dialog and comes back as it was", () => {
    const kept: WriteRecipe = { ...notes };
    delete kept.ownerOnly;
    for (const one of [kept, { ...kept, view: {} }]) expect(recipeOf(one.id, inputOf(one))).toEqual({ ok: true, recipe: one });
    expect(inputOf(plain)).toMatchObject({ view: "no", viewPath: "" });
    const none = recipeOf(plain.id, { ...inputOf(notes), view: "no" });
    expect(none.ok && none.recipe.view).toBeUndefined();
  });
});

describe("the mark for a browser", () => {
  const text = renderText(MARK);
  it("is the marker and one element, and is made from the marker alone", () => {
    expect(MARKER.test(MARK)).toBe(true);
    expect(text.startsWith(`${MARK} <img `)).toBe(true);
    expect(renderText(MARK)).toBe(text);
    expect(renderText(OTHER)).not.toBe(text.replaceAll(MARK, OTHER));
    const [a, b] = renderNumbers(MARK);
    expect(text).toContain(`setAttribute('data-${MARK}',${a}*${b})`);
    // The product is not in the text: only a script that ran can have it.
    expect(text).not.toContain(String(a * b));
    for (const n of [a, b]) expect(n >= 10_007 && n < 99_996).toBe(true);
  });
  it("shows no dialog, asks for nothing and waits for nobody", () => {
    expect(text).not.toMatch(/alert|confirm|prompt|print\s*\(|debugger|while|for\s*\(|fetch|XMLHttpRequest|location|cookie|http|\/\//i);
    // One handler, and it is one that a browser runs by itself.
    expect(text.match(/\son[a-z]+=/g)).toEqual([" onerror="]);
    expect(text).toContain('src="data:,"');
    expect(text.length).toBeLessThan(260);
  });
});

describe("what is read from the browser", () => {
  const [a, b] = renderNumbers(MARK);
  const product = String(a * b);
  const text = renderText(MARK);
  const escaped = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const page = (body: string, html = "<html>") => `<!DOCTYPE html>${html}<head><title>Record</title></head><body>${body}</body></html>`;
  const shown = (dom: string | null) => judgeRender(MARK, dom).shown;

  it("ran: the product of the two numbers is on the page", () => {
    expect(judgeRender(MARK, page(`<p>${text}</p>`, `<html lang="en" ${renderedAttribute(MARK)}="${product}">`))).toEqual({ shown: "ran", product });
  });
  it("not ran: a page that only repeats the text, whatever it repeats", () => {
    // The sum as it was written, the product of another record, and the attribute on another element.
    expect(shown(page(`<p>${escaped}</p>`, `<html ${renderedAttribute(MARK)}="${a}*${b}">`))).toBe("text");
    const [c, d] = renderNumbers(OTHER);
    expect(shown(page(`<p>${escaped}</p>`, `<html ${renderedAttribute(OTHER)}="${c * d}">`))).toBe("text");
    expect(shown(page(`<p ${renderedAttribute(MARK)}="${product}">${escaped}</p>`))).toBe("text");
  });
  it("text: the page shows it escaped, in a field of a form, or in a script as data", () => {
    expect(shown(page(`<p>${escaped}</p>`))).toBe("text");
    expect(shown(page(`<input value="${text.replace(/"/g, "&quot;")}">`))).toBe("text");
    expect(shown(page(`<textarea>${escaped}</textarea>`))).toBe("text");
    expect(shown(page(`<p>x</p><script>window.state = ${JSON.stringify({ title: text })};</script>`))).toBe("text");
    expect(shown(page(`<script type="application/json">{"title":"${MARK} <img src=x ${RENDER_ATTRIBUTE}="${MARK}" onerror="x">"}</script>`))).toBe("text");
  });
  it("cleaned: the element is there and its script is not", () => {
    expect(shown(page(`<p>${MARK} <img src="data:," alt="" ${RENDER_ATTRIBUTE}="${MARK}"></p>`))).toBe("cleaned");
  });
  it("blocked: the element is there with its script, and the script did not run", () => {
    expect(shown(page(`<p>${text}</p>`))).toBe("blocked");
  });
  it("absent and none: nothing to judge by", () => {
    expect(shown(page("<p>Nothing here.</p>"))).toBe("absent");
    expect(shown(page(`<p>${renderText(OTHER)}</p>`))).toBe("absent");
    expect(shown(null)).toBe("none");
    expect(shown("")).toBe("none");
    expect(shown("net::ERR_PROXY_CONNECTION_FAILED")).toBe("none");
  });
});

describe("the ledger, for a record with the mark", () => {
  const create = (origin: string, recipe: WriteRecipe, over: Partial<WriteAsk> = {}): WriteAsk => ({ recipe: recipe.id, op: "create", marker: MARK, as: "alice", method: "POST", url: origin + recipe.create.path, headers: { "content-type": "application/json" }, body: recipeBody(recipe.create, recipe.markerField, renderText(MARK)), render: true, ...over });

  it("lets through the mark that it makes itself, for a recipe with a page, and nothing else", async () => {
    const { writer, origin, app } = await setup([notes]);
    const refused: [Partial<WriteAsk>, string][] = [
      [{ body: recipeBody(notes.create, "title", `${MARK} <script>alert(1)</script>`) }, "not the ones that were confirmed"],
      [{ body: recipeBody(notes.create, "title", renderText(MARK).replace("data:,", "http://other.example/x")) }, "not the ones that were confirmed"],
      [{ body: recipeBody(notes.create, "title", renderText(OTHER)) }, "not the ones that were confirmed"],
      [{ body: recipeBody(notes.create, "title", MARK) }, "not the ones that were confirmed"],
      [{ render: undefined }, "not the ones that were confirmed"],
      [{ render: "yes" as unknown as boolean }, "its marker, or the mark for a browser"],
      [{ as: null }, "signed-in identity"],
    ];
    for (const [over, why] of refused) await expect(writer.write(create(origin, notes, over)), JSON.stringify(over)).rejects.toThrow(why);
    expect(app.planted.changes).toEqual([]);

    const made = await writer.write(create(origin, notes));
    expect(made.canary).toMatch(/^\d+$/);
    // It is a record of the scan like every other: an update keeps the marker, and the owner's delete removes it.
    await expect(writer.write({ recipe: notes.id, op: "delete", marker: MARK, as: "alice", method: "DELETE", url: `${origin}/api/notes/${made.canary}`, headers: {}, render: true })).rejects.toThrow("only a create");
    expect(await writer.remove(MARK)).toMatchObject({ gone: true });
    expect([...app.records.values()].filter((one) => one.made)).toEqual([]);
    expect(app.planted).toMatchObject({ strangerChanges: 0, strangerReads: 0 });
  });
  it("refuses the mark for a recipe that names no page", async () => {
    const { writer, origin, app } = await setup([plain]);
    await expect(writer.write(create(origin, plain))).rejects.toThrow("names no page");
    expect(app.planted.changes).toEqual([]);
  });
  it("is written down before it is sent: when that fails, nothing is sent", async () => {
    const { writer, origin, app } = await setup([notes]);
    const refuse = { plan: async () => Promise.reject(new Error("the database is away")), settle: async () => {} };
    await expect(createCanary(refuse, writer, { recipe: notes, origin, identity: { id: "alice", label: "alice" }, render: true })).rejects.toThrow("database");
    expect(app.planted.changes).toEqual([]);
    const planned: string[] = [];
    const store = { plan: async (one: { marker: string }) => void planned.push(`plan ${app.planted.changes.length}`, one.marker), settle: async (_marker: string, change: { state: string }) => void planned.push(change.state) };
    const made = await createCanary(store, writer, { recipe: notes, origin, identity: { id: "alice", label: "alice" }, render: true });
    expect(planned).toEqual(["plan 0", made.marker, "created"]);
    expect([...app.records.values()].find((one) => one.made)?.title).toBe(renderText(made.marker));
    await writer.remove(made.marker);
  });
  it("saves the create in the ledger of changes before it leaves, and says what the owner read back", async () => {
    const { writer, origin, ledger } = await setup([notes]);
    const made = await writer.write(create(origin, notes));
    const saved = [...ledger.saved.values()].filter((one) => one.kind === "write" && one.marker === MARK);
    expect(saved.map((one) => `${one.op} ${one.method} ${new URL(one.url).pathname}`)).toEqual(["create POST /api/notes"]);
    expect(ledger.checks.get(saved[0]?.id ?? "")).toMatchObject({ effect: "seen" });
    await writer.remove(MARK);
    expect([...ledger.saved.values()].filter((one) => one.marker === MARK).map((one) => one.op)).toEqual(["create", "delete"]);
    expect(made.canary).toBeDefined();
  });
});

/**
 * A stand-in for the browser: it fetches the page as the same identity, and "runs" the mark only where a
 * browser would, when the element is in the answer as it was sent and no policy forbids scripts. A page
 * whose own script puts the text in is not played here. That needs the real browser.
 */
function standIn(doors: Map<string | null, EgressServer>) {
  const loaded: string[] = [];
  const browse = async (as: string, url: string) => {
    loaded.push(`${as} ${new URL(url).pathname}`);
    const got = await (doors.get(as) as EgressServer).ask(url);
    const marker = /qaphela-[0-9a-f]{24}/.exec(got.body)?.[0] ?? "";
    const [a, b] = renderNumbers(marker || MARK);
    const runs = marker !== "" && got.body.includes(renderText(marker)) && !/script-src 'none'/.test(String(got.headers["content-security-policy"] ?? ""));
    return { dom: `<html${runs ? ` ${renderedAttribute(marker)}="${a * b}"` : ""}><head></head><body>${got.body}</body></html>`, browser: "Chromium 0" };
  };
  return { browse, loaded };
}

describe("the test of a page, with a stand-in for the browser", () => {
  const SERVER_SIDE = VIEW_RECIPES.filter((one) => one.id !== "drafts-shown");
  async function run(recipe: WriteRecipe, fixed: boolean) {
    const made = await setup([recipe], { fixed });
    const { browse, loaded } = standIn(made.doors);
    const markers: string[] = [];
    const result = await testWrites({ ...made.input, browse, create: async (one, owner, render) => { const record = await made.input.create(one, owner, render); if (record.id) markers.push(record.marker); return record; } });
    // What the test of the page made is gone when it returns. The record of the other tests waits for the cleanup of the step.
    const left = [...made.app.records.values()].filter((one) => one.made);
    for (const marker of markers) await made.writer.remove(marker).catch(() => {});
    return { ...made, result, loaded, left, row: result.rows.find((row) => row.action === "render") };
  }

  it("vulnerable: a finding where the script ran, and only there", async () => {
    const seen: string[] = [];
    for (const recipe of SERVER_SIDE) {
      const { result, row, left, loaded, app, log, ids } = await run(recipe, false);
      seen.push(`${recipe.name}: ${row?.outcome}`);
      expect(row).toMatchObject({ request: `GET ${viewPath(recipe)}`, owner: "alice", as: "alice" });
      expect(loaded).toHaveLength(1);
      expect(left.filter((one) => one.title.includes("<img"))).toEqual([]);
      expect(app.planted).toMatchObject({ strangerChanges: 0, strangerReads: 0 });
      for (const entry of log.filter((one) => one.kind === "write" && one.decision === "allow")) expect(entry.op === "create" || ids.has(entry.record ?? ""), JSON.stringify(entry)).toBe(true);
      expect(log.filter((entry) => entry.method !== "GET" && entry.kind !== "write" && entry.kind !== "login")).toEqual([]);
      const drafts = result.findings.filter((one) => one.draft.ruleId === "writes:render");
      expect(result.findings).toEqual(drafts);
      expect(drafts).toHaveLength(row?.outcome === "broken" ? 1 : 0);
      for (const secret of app.planted.secrets) expect(JSON.stringify(result).includes(secret)).toBe(false);
    }
    expect(seen.sort()).toEqual(PLANTED_VIEWS.vulnerable.filter((one) => !one.startsWith("drafts")));
  }, 60_000);

  it("the finding says what was sent, what the server answered and what the browser showed", async () => {
    const { result, row } = await run(notes, false);
    const [found] = result.findings;
    const marker = /qaphela-[0-9a-f]{24}/.exec(JSON.stringify(found))?.[0] ?? "";
    const [a, b] = renderNumbers(marker);
    expect(found?.as).toBe("alice");
    expect(found?.draft).toMatchObject({ tool: "writes", ruleId: "writes:render", category: "xss", cwe: "CWE-79", severity: "high", confidence: "high", verification: "verified", location: { kind: "url", method: "GET", param: "title" } });
    expect(found?.draft.location.value).toMatch(/\/show\/notes\/\d+$/);
    const { evidence } = found?.draft ?? {};
    if (evidence?.kind !== "http") throw new Error("no evidence");
    expect(evidence.request).toMatch(/^POST \/api\/notes HTTP\/1\.1\n/);
    expect(evidence.request).toContain(JSON.stringify({ title: renderText(marker) }));
    expect(evidence.request).toMatch(/Then, as alice:\nGET \/show\/notes\/\d+ HTTP\/1\.1/);
    expect(evidence.response).toContain("HTTP 200\ncontent-type: text/html; charset=utf-8\n\n" + renderText(marker));
    expect(evidence.response).toContain(`Then the same address in Chromium 0, in a container, through the proxy, as alice:\n<html data-${marker}="${a * b}">`);
    expect(evidence.response).not.toContain("Harbour notes");
    expect(evidence.highlight).toBe(marker);
    expect(row?.detail).toBe("The page built the text into itself as HTML, and the script in it ran in Chromium 0. It set a mark and did nothing else.");
  });

  it("fixed: every page shows the text as text, and nothing is reported", async () => {
    for (const recipe of SERVER_SIDE) {
      const { result, row, left } = await run(recipe, true);
      expect(result.findings, recipe.id).toEqual([]);
      expect(row, recipe.id).toMatchObject({ outcome: "held", detail: "The page shows the text as text. No element came of it, and nothing ran." });
      expect(left.filter((one) => one.title.includes("<img"))).toEqual([]);
    }
  }, 60_000);

  it("says nothing where it could not look, and still removes its record", async () => {
    const all = await setup([notes]);
    const made: boolean[] = [];
    const input = { ...all.input, create: async (one: WriteRecipe, owner: { id: string; label: string }, render?: boolean) => { made.push(render === true); return all.input.create(one, owner, render); } };
    const cases: [Partial<typeof input>, string, RegExp][] = [
      [{ browse: async () => ({ dom: null, browser: "Chromium 0" }) }, "unclear", /showed no page/],
      [{ browse: async () => ({ dom: "<html><body>Another page</body></html>", browser: "Chromium 0" }) }, "unclear", /did not show the text of the record/],
      [{ browse: async () => Promise.reject(new Error("should not be asked")), alive: async () => false }, "unclear", /no longer signed in/],
      [{ browse: async () => Promise.reject(new Error("should not be asked")), ask: async (as: string | null, url: string) => (url.includes("/show/") ? { status: 500, body: "", contentType: "" } : all.input.ask(as, url)) }, "unclear", /answered 500/],
    ];
    for (const [over, outcome, detail] of cases) {
      const result = await testWrites({ ...input, ...over, subjects: input.subjects.filter((one) => one.id === "alice") });
      const row = result.rows.find((one) => one.action === "render");
      expect(row?.outcome, String(detail)).toBe(outcome);
      expect(row?.detail).toMatch(detail);
      expect(result.findings).toEqual([]);
      expect([...all.app.records.values()].filter((one) => one.made && one.title.includes("<img"))).toEqual([]);
    }
    expect(made.filter(Boolean)).toHaveLength(cases.length);
  });

  it("without a browser, and for a recipe without a page, makes no such record", async () => {
    const all = await setup([notes, plain]);
    const rendered: string[] = [];
    const input = { ...all.input, create: async (one: WriteRecipe, owner: { id: string; label: string }, render?: boolean) => { if (render) rendered.push(one.id); return all.input.create(one, owner, render); } };
    const none = await testWrites({ ...input, recipes: [notes] });
    expect(none.rows.find((row) => row.action === "render")).toMatchObject({ outcome: "untested", detail: "There is no browser here to load the page in." });
    const { browse, loaded } = standIn(all.doors);
    const other = await testWrites({ ...input, recipes: [plain], browse });
    expect(other.rows.some((row) => row.action === "render")).toBe(false);
    expect([rendered, loaded]).toEqual([[], []]);
  });

  it("at the limit of changes it is marked Not tested, and nothing is left", async () => {
    const all = await setup([notes], { maxWrites: 2 });
    const { browse, loaded } = standIn(all.doors);
    const markers: string[] = [];
    const result = await testWrites({ ...all.input, browse, create: async (one, owner, render) => { const record = await all.input.create(one, owner, render); if (record.id) markers.push(record.marker); return record; } });
    expect(result.rows.find((row) => row.action === "render")).toMatchObject({ outcome: "untested", detail: "The limit of requests in one scan was reached." });
    expect(loaded).toEqual([]);
    for (const marker of markers) await all.writer.remove(marker).catch(() => {});
    expect([...all.app.records.values()].filter((one) => one.made)).toEqual([]);
  });
});

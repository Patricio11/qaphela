import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { createSqlApp } from "../fixtures/sql-app.mjs";
import { leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 4B, correlation through the route inventory, through the real interface, with the worker and Docker.
 *
 * The running target is the small shop with two queries that are built from the address (sql-app.mjs).
 * The source folder is written here, in the form of a Next.js app, and nothing of it is run:
 *   app/products/route.js   builds its query from the request    the source rules report it
 *   app/item/route.js       hands the value over as a value      nothing to report
 *   lib/report.js           builds a query too, and serves no route
 * So one pair exists: the code of /products and what ZAP finds at /products. The finding at /item has no
 * code behind it, and the finding in lib/report.js has no address in front of it.
 */

const PROJECT = "E2E Phase 4B correlate";
const TARGET = "Shop";
const PORT = 4482;
const app = createSqlApp();
const SOURCE: Record<string, string> = {
  "app/products/route.js": `import { db } from "../../lib/db";

export async function GET(request) {
  const category = request.nextUrl.searchParams.get("category");
  const rows = await db.query("SELECT name FROM products WHERE category = '" + category + "'");
  return Response.json(rows);
}
`,
  "app/item/route.js": `import { db } from "../../lib/db";

export async function GET(request) {
  const rows = await db.query("SELECT name FROM products WHERE id = ?", [request.nextUrl.searchParams.get("id")]);
  return Response.json(rows);
}
`,
  "lib/report.js": `import { db } from "./db";

export async function report(req) {
  return db.query("SELECT name FROM products ORDER BY " + req.query.sort);
}
`,
  "package.json": `{ "name": "shop", "dependencies": { "next": "15.0.0" } }\n`,
};
let repo = "";

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  repo = mkdtempSync(path.join(tmpdir(), "qaphela-correlate-"));
  for (const [file, text] of Object.entries(SOURCE)) {
    mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
    writeFileSync(path.join(repo, file), text);
  }
  await new Promise<void>((resolve) => app.server.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(async () => {
  app.server.closeAllConnections();
  app.server.close();
  rmSync(repo, { recursive: true, force: true });
  await removeProject(PROJECT);
});

interface Row extends Record<string, unknown> {
  id: string;
  title: string;
  cwe: string | null;
  place: string;
  tools: string[];
}

test("the code of a route stands behind what the scanner found at that route, and nothing else is joined", async ({ page, context }) => {
  test.setTimeout(60 * 60_000);
  await removeProject(PROJECT);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(context, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: `http://localhost:${PORT}`, profile: "Deep", confirmDeep: true });
  const scanId = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 50 * 60_000 });
  expect(leftovers()).toBe("");

  const all = await query<Row>(
    `select f.id, f.title, f.cwe, regexp_replace(f.location->>'value', '^https?://[^/]+', '') as place, array_agg(distinct o.tool order by o.tool) as tools
       from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 group by f.id`,
    [scanId],
  );
  const fromSource = all.filter((row) => row.tools.includes("opengrep"));
  expect(fromSource.map((row) => row.place).sort()).toEqual(["app/products/route.js", "lib/report.js"]);
  const code = fromSource.find((row) => row.place === "app/products/route.js") as Row;
  const alone = fromSource.find((row) => row.place === "lib/report.js") as Row;
  const atProducts = all.filter((row) => row.cwe === "CWE-89" && row.place.startsWith("/products") && !row.tools.includes("opengrep"));
  expect(atProducts.length, JSON.stringify(all.map((row) => [row.title, row.place, row.cwe, row.tools]))).toBeGreaterThan(0);

  // The links: from the code of /products to what was found at /products, and no other.
  const links = await query<{ behind: string; front: string; about: string }>("select l.finding_id as behind, l.related_finding_id as front, l.about from finding_links l join projects p on p.id = l.project_id where p.name = $1 and l.kind = 'correlates'", [PROJECT]);
  expect(links.length).toBeGreaterThan(0);
  for (const link of links) {
    expect(link.behind).toBe(code.id);
    expect(link.about).toBe("the code of the route /products, which is in app/products/route.js");
    expect(all.find((row) => row.id === link.front)?.place).toMatch(/^\/products/);
  }
  const front = links[0]?.front ?? "";

  // The list shows the pair once: the finding of the running target, with the source rules named beside it.
  await page.goto("/findings");
  await expect(page.getByText(alone.title).first()).toBeVisible();
  await expect(page.getByText(code.title)).toHaveCount(0);

  // The finding in front has the code as its second evidence, and says why it is sure.
  await page.goto(`/findings/${front}`);
  await expect(page.getByText("High. The source rules found the code of this mistake in the file that serves this address")).toBeVisible();
  await expect(page.getByText(/It was read in the source, and this finding was seen on the running target: each says what the other could not\./)).toBeVisible();
  await expect(page.getByText("db.query(").first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-4/p4b-correlated.png", fullPage: true });

  // The finding behind says where it went, and the one in lib/report.js stands by itself.
  await page.goto(`/findings/${code.id}`);
  await expect(page.getByText(/The running target showed this mistake at an address that this file serves/)).toBeVisible();
  await page.goto(`/findings/${alone.id}`);
  await expect(page.getByText(/The running target showed this mistake/)).toHaveCount(0);
  await expect(page.getByText(/The source rules found the code of this mistake/)).toHaveCount(0);
});

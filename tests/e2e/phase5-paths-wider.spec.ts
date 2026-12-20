import { expect, type Page, test } from "@playwright/test";
import { createHeaderApp, HEADER_USERS } from "../fixtures/header-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, attack paths through a script and a session, through the real interface, with the worker
 * and Docker running.
 *
 * The harbour of the session checks (tests/fixtures/header-app.mjs), with a search page that puts
 * what is asked into the page. Three findings of three different checks: ZAP's active scan finds
 * the script, the session check finds that the session cookie can be read by scripts and that
 * signing out does not end the session. They stand in one path. Its first link is proven, because
 * the browser of the verification stage ran the script and it read that very cookie.
 */

const PROJECT = "E2E Phase 5 paths wider";
const PORT = 4469;
const app = createHeaderApp(PORT, { search: true });

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => new Promise<void>((resolve) => app.listen(PORT, "127.0.0.1", resolve)));
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  app.closeAllConnections();
  app.close();
});

async function addIdentity(page: Page, fields: Record<string, string>) {
  await page.getByRole("button", { name: "Add identity" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "How it signs in" }).click();
  await page.getByRole("option", { name: "Sign-in form" }).click();
  for (const [label, value] of Object.entries(fields)) await dialog.getByLabel(label, { exact: true }).fill(value);
  await dialog.getByRole("checkbox", { name: /dedicated test account/ }).check();
  await dialog.getByRole("button", { name: "Add identity" }).click();
  await expect(dialog).toBeHidden();
}

const linksOf = () =>
  query<{ link: string; state: string; about: string }>(
    `select (select string_agg(distinct o.rule_id, '+' order by o.rule_id) from observations o where o.finding_id = l.finding_id and o.tool <> 'verifier') || ' > ' ||
            (select string_agg(distinct o.rule_id, '+' order by o.rule_id) from observations o where o.finding_id = l.related_finding_id and o.tool <> 'verifier') as link,
            l.state, l.about
       from finding_links l join findings f on f.id = l.finding_id join projects p on p.id = f.project_id
      where p.name = $1 and l.kind = 'leads_to' order by 1`,
    [PROJECT],
  );

test("a script in a page, the session cookie it can read, and a session that does not end: one path, its first link proven in a browser", async ({ page, context }) => {
  test.setTimeout(90 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Harbour", baseUrl: `http://localhost:${PORT}`, profile: "Deep", confirmDeep: true });
  await page.goto("/targets");
  await page.getByRole("link", { name: "Harbour", exact: true }).click();
  await addIdentity(page, { Label: "carol", "Role (optional)": "user", "Sign-in address": "/login", "Username or email": "carol", Password: HEADER_USERS.carol, "Signed-in check": "/account", "Text on that page (optional)": "Signed in as carol", "Sign-out address (optional)": "/leave" });

  const scanId = await startScan(page, "Harbour");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 80 * 60_000 });
  expect(leftovers()).toBe("");

  // The verification stage ran the script and then looked which cookies it reads. Only the name is kept.
  const [verified] = await query<{ text: string; facts: { gives?: unknown[]; shown?: { kind: string; value: string; of?: string }[] } }>(
    "select o.evidence->>'text' as text, o.facts from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'verifier' and o.rule_id = 'verifier:browser' and f.location->>'value' like '%/search%' and f.verification = 'verified' limit 1",
    [scanId],
  );
  expect(verified?.text).toContain("Loaded once more: the script could read the cookie sid. No value was kept.");
  expect(verified?.facts.shown).toEqual([{ kind: "session", value: `http://localhost:${PORT} sid`, of: "sid" }]);

  const links = await linksOf();
  const first = links.find((one) => one.link.startsWith("zap:40012") && one.link.includes("session:cookie-httponly"));
  const second = links.find((one) => one.link.includes("cookie-httponly") && one.link.endsWith("> session:logout"));
  expect(first, JSON.stringify(links)).toBeDefined();
  expect(first?.state).toBe("proven");
  expect(first?.about).toBe(`A browser ran the script of the first finding in a page of http://localhost:${PORT}, and that script read the cookie sid, in one scan. Only the name of the cookie was kept.`);
  expect(second?.state).toBe("supported");
  expect(second?.about).toContain("No check takes a session from one browser to another");
  // Nothing leads from the script to the sign-out by itself.
  expect(links.some((one) => one.link.startsWith("zap:40012") && one.link.endsWith("> session:logout"))).toBe(false);

  // No value of a session is in anything the scan stored.
  for (const secret of app.planted.secrets) {
    const [held] = await query<{ n: string }>("select (select count(*) from observations where scan_id = $1 and observations::text like $2) + (select count(*) from scan_step_logs where scan_id = $1 and line like $2) as n", [scanId, `%${secret}%`]);
    expect(Number(held?.n), secret.slice(0, 6)).toBe(0);
  }
  // A Deep scan may send POST (Rule 7). Nothing was sent that changes or removes a record.
  expect(app.planted.writes.filter((line) => !line.startsWith("POST "))).toEqual([]);

  await page.goto("/findings/paths");
  await expect(page.getByRole("heading", { name: /3 steps on Harbour$/ })).toHaveCount(1);
  await expect(page.getByText("that script read the cookie sid, in one scan").first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-paths-wider.png", fullPage: true });
});

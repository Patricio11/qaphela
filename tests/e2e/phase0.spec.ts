import { expect, test } from "@playwright/test";

const ROUTES = ["/", "/projects", "/targets", "/scans", "/findings", "/reports", "/integrations", "/settings"];
const WIDTHS = [1280, 820, 360];

test.describe("the shell", () => {
  for (const width of WIDTHS) {
    test(`no route scrolls sideways at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 800 });
      for (const route of ROUTES) {
        await page.goto(route);
        await expect(page.locator("h1")).toBeVisible();
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        expect(overflow, `${route} at ${width}px`).toBeLessThanOrEqual(0);
      }
    });
  }

  test("the dashboard renders from the database in both themes, with no flash on reload", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
    await expect(page.getByText(/^Open findings( in .+)?$/)).toBeVisible();
    for (const word of ["Critical", "High", "Medium", "Low", "Info"]) await expect(page.getByText(word, { exact: true })).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await page.screenshot({ path: "screenshots/phase-0/dashboard-light.png", fullPage: true });

    await page.getByRole("button", { name: "Switch to dark theme" }).first().click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    // The stored theme is applied by the inline script before the first paint of the next load.
    await page.reload({ waitUntil: "commit" });
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.screenshot({ path: "screenshots/phase-0/dashboard-dark.png", fullPage: true });
  });

  test("a phone gets the bottom tab bar and the More sheet", async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 740 });
    await page.goto("/");
    await page.getByRole("button", { name: "More" }).click();
    await page.getByRole("link", { name: "Integrations" }).click();
    await expect(page.getByRole("heading", { name: "Integrations", level: 1 })).toBeVisible();
    await page.screenshot({ path: "screenshots/phase-0/integrations-360.png", fullPage: true });
  });
});

test.describe("Docker and the self-test", () => {
  test("the health panel lists every pinned image as present", async ({ page }) => {
    await page.goto("/integrations");
    await expect(page.getByText(/Docker engine .* reachable/)).toBeVisible();
    for (const image of ["hello-world:linux", "projectdiscovery/httpx:v1.7.1", "qaphela/egress-proxy:0.22.0", "projectdiscovery/katana:v1.9.0", "zaproxy/zap-stable:2.17.1", "qaphela/nuclei:3.11.1-t10.5.4-r2", "qaphela/oob:0.1.0"]) {
      await expect(page.getByRole("row", { name: new RegExp(image) })).toContainText("Present");
    }
  });

  // Needs the worker (`npm run worker`) and Docker. This is the Phase 0 "done when", through the real interface.
  test("the self-test runs in the worker, streams its log, and passes", async ({ page }) => {
    test.setTimeout(180_000);
    await page.goto("/integrations");
    await page.getByRole("button", { name: "Run self-test" }).click();
    // An earlier run may already say "Passed.": wait for this run to take its place first.
    await expect(page.getByText("Passed.")).toBeHidden({ timeout: 15_000 });
    await expect(page.getByRole("button", { name: "Running" })).toBeDisabled();
    await expect(page.getByText("Passed.")).toBeVisible({ timeout: 150_000 });
    await expect(page.getByText("Container ran as a non-root user with no network; output captured.")).toBeVisible();
    await expect(page.getByText("No response: the scan network has no route out.")).toBeVisible();
    await expect(page.getByText(/Off scope \(example\.com\) refused by the proxy\./)).toBeVisible();

    await page.getByRole("button", { name: /Show the log for: Start the egress proxy/ }).click();
    await expect(page.getByText(/"decision":"deny"/).first()).toBeVisible();
    await page.screenshot({ path: "screenshots/phase-0/selftest-passed.png", fullPage: true });
  });
});

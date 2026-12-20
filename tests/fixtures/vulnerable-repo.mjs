import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { PLANTED_ADVISORIES, PLANTED_CHECKS, writePlantedRepo } from "./planted-repo.mjs";
import { PLANTED_SAST, writeSastRepo } from "./sast-repo.mjs";

/**
 * The known-answer target of Phase 4: one source folder with everything planted that a scan of the
 * source must find, and the source of the small shop that runs beside it (sql-app.mjs).
 *
 * It is written out when a test needs it, and is no folder of this repository, for three reasons. A
 * lockfile with vulnerable packages that lies here as a lockfile is reported by every tool that reads
 * this repository. A history cannot be checked in inside another history. And the key is made up
 * anew each time, so that no key lies here at all.
 *
 * Planted, each with its answer:
 *   packages    the lockfiles of planted-repo.mjs                      PLANTED_ADVISORIES, PLANTED_CHECKS
 *   own rules   the files of sast-repo.mjs, each with its safe twin    PLANTED_SAST
 *   the shop    app/products/route.js builds its query from the request, as the running shop does
 *               app/item/route.js hands the value over as a value, though the running shop does not
 *               lib/report.js builds a query too, and serves no route
 *               app/jobs/run/route.js is linked from nowhere, and its name says that it does something
 *   history     the first commit wrote a key into config/payment.php, the second took it out
 */

const SHOP = {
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
  "app/jobs/run/route.js": `export async function GET() {
  return Response.json({ started: true });
}
`,
  "lib/report.js": `import { db } from "./db";

export async function report(req) {
  return db.query("SELECT name FROM products ORDER BY " + req.query.sort);
}
`,
  "lib/db.js": `export const db = { query: async () => [] };
`,
};

/** Everything the source rules must report, and nothing else: the planted files and the two of the shop. */
export const VULNERABLE_SAST = [...PLANTED_SAST, { rule: "js-sql-from-request", file: "app/products/route.js", line: 5 }, { rule: "js-sql-from-request", file: "lib/report.js", line: 4 }];
export const VULNERABLE_ADVISORIES = PLANTED_ADVISORIES;
export const VULNERABLE_CHECKS = PLANTED_CHECKS;
/** The routes that the source names, and the one pair of the source and the running shop. */
export const VULNERABLE_ROUTES = ["/item", "/jobs/run", "/products"];
export const VULNERABLE_PAIR = { route: "/products", file: "app/products/route.js", cwe: "CWE-89" };
/** Where the key was, and the line. */
export const VULNERABLE_KEY_FILE = { file: "config/payment.php", line: 3 };

/**
 * Write the folder out under `root`, with its history. Returns the key that was made up, in the form of
 * a payment provider's secret key, and the commit that wrote it.
 * @param {string} root
 */
export function writeVulnerableRepo(root) {
  const git = (...args) => execFileSync("git", ["-c", "user.name=Test", "-c", "user.email=test@example.test", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", ...args], { cwd: root, encoding: "utf8" }).trim();
  const write = (name, text) => {
    mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    writeFileSync(path.join(root, name), text);
  };
  const key = `sk_live_${randomBytes(30).toString("hex").slice(0, 30)}`;
  writePlantedRepo(root);
  writeSastRepo(root);
  for (const [name, text] of Object.entries(SHOP)) write(name, text);
  git("init", "-q", ".");
  write(VULNERABLE_KEY_FILE.file, `<?php\nreturn [\n    'secret' => '${key}',\n];\n`);
  git("add", "-A");
  git("commit", "-q", "-m", "first");
  const firstCommit = git("rev-parse", "HEAD");
  write(VULNERABLE_KEY_FILE.file, "<?php\nreturn [\n    'secret' => getenv('PAYMENT_SECRET'),\n];\n");
  git("add", "-A");
  git("commit", "-q", "-m", "second");
  return { root, key, firstCommit };
}

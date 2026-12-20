import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

/**
 * A source folder with known answers for Qaphela's own source rules (scanner-images/opengrep/rules).
 * It is written out when a test needs it. Nothing of it is ever run: the rules read it as text.
 *
 * Every mistake is planted once, in a file of its own, and beside it stands the same code written
 * the safe way. A rule must report the first and must say nothing of the second: the safe files are
 * what measures false positives.
 */

const JS = {
  "src/routes/search.js": `const db = require("../db");
module.exports = async function search(req, res) {
  const term = req.query.q;
  const rows = await db.query("select id, name from products where name = '" + term + "'");
  res.json(rows);
};
`,
  "src/routes/search-safe.js": `const db = require("../db");
module.exports = async function search(req, res) {
  const rows = await db.query("select id, name from products where name = ?", [req.query.q]);
  res.json(rows);
};
`,
  "src/routes/ping.js": `const { exec } = require("node:child_process");
module.exports = function ping(req, res) {
  exec("ping -c 1 " + req.query.host, (error, out) => res.json({ out }));
};
`,
  "src/routes/ping-safe.js": `const { execFile } = require("node:child_process");
const HOSTS = ["db", "cache"];
module.exports = function ping(req, res) {
  if (!HOSTS.includes(req.query.host)) return res.status(400).end();
  execFile("ping", ["-c", "1", req.query.host], (error, out) => res.json({ out }));
};
`,
  "src/routes/calc.js": `module.exports = function calc(req, res) {
  const sum = eval(req.body.sum);
  res.json({ sum });
};
`,
  "src/routes/calc-safe.js": `module.exports = function calc(req, res) {
  const sum = Number(req.body.a) + Number(req.body.b);
  res.json({ sum });
};
`,
  "src/routes/download.js": `const fs = require("node:fs");
module.exports = function download(req, res) {
  fs.createReadStream("/srv/files/" + req.query.name).pipe(res);
};
`,
  "src/routes/download-safe.js": `const fs = require("node:fs");
const path = require("node:path");
module.exports = function download(req, res) {
  fs.createReadStream("/srv/files/" + path.basename(req.query.name)).pipe(res);
};
`,
  "src/routes/preview.ts": `export async function preview(req: { query: { url: string } }, res: { json: (body: unknown) => void }) {
  const answer = await fetch(req.query.url);
  res.json({ status: answer.status });
}
`,
  "src/routes/preview-safe.ts": `const FEED = "https://feeds.example.org/latest.json";
export async function preview(req: { query: { page: string } }, res: { json: (body: unknown) => void }) {
  const answer = await fetch(FEED);
  res.json({ status: answer.status, page: Number(req.query.page) });
}
`,
  "src/routes/go.js": `module.exports = function go(req, res) {
  res.redirect(req.query.next);
};
`,
  "src/routes/go-safe.js": `module.exports = function go(req, res) {
  res.redirect(req.query.next === "orders" ? "/orders" : "/");
};
`,
  "src/routes/hello.js": `module.exports = function hello(req, res) {
  res.send("<h1>Hello " + req.query.name + "</h1>");
};
`,
  "src/routes/hello-safe.js": `module.exports = function hello(req, res) {
  res.send("<h1>Hello " + encodeURIComponent(req.query.name) + "</h1>");
};
`,
};

const PHP = {
  "public/find.php": `<?php
$name = $_GET['name'];
$result = mysqli_query($link, "SELECT id, name FROM users WHERE name = '" . $name . "'");
`,
  "public/find-safe.php": `<?php
$statement = $pdo->prepare("SELECT id, name FROM users WHERE name = ?");
$statement->execute([$_GET['name']]);
`,
  "public/ping.php": `<?php
system("ping -c 1 " . $_GET['host']);
`,
  "public/ping-safe.php": `<?php
system("ping -c 1 " . escapeshellarg($_GET['host']));
`,
  "public/page.php": `<?php
include $_GET['page'] . ".php";
`,
  "public/page-safe.php": `<?php
$pages = ['home' => 'home.php', 'about' => 'about.php'];
include $pages[$_GET['page']] ?? 'home.php';
`,
  "public/cart.php": `<?php
$cart = unserialize($_COOKIE['cart']);
`,
  "public/cart-safe.php": `<?php
$cart = json_decode($_COOKIE['cart'], true);
`,
  "public/read.php": `<?php
echo htmlspecialchars(file_get_contents("/srv/docs/" . $_GET['doc']));
`,
  "public/read-safe.php": `<?php
echo htmlspecialchars(file_get_contents("/srv/docs/" . basename($_GET['doc'])));
`,
  "public/hello.php": `<?php
echo "<h1>Hello " . $_GET['name'] . "</h1>";
`,
  "public/hello-safe.php": `<?php
echo "<h1>Hello " . htmlspecialchars($_GET['name']) . "</h1>";
`,
  "public/go.php": `<?php
header("Location: " . $_GET['next']);
`,
  "public/go-safe.php": `<?php
header("Location: /orders");
`,
};

/** What must be found: the rule, the file and the line of the mistake. Nothing else may be reported. */
export const PLANTED_SAST = [
  { rule: "js-sql-from-request", file: "src/routes/search.js", line: 4 },
  { rule: "js-command-from-request", file: "src/routes/ping.js", line: 3 },
  { rule: "js-code-from-request", file: "src/routes/calc.js", line: 2 },
  { rule: "js-file-from-request", file: "src/routes/download.js", line: 3 },
  { rule: "js-fetch-from-request", file: "src/routes/preview.ts", line: 2 },
  { rule: "js-redirect-from-request", file: "src/routes/go.js", line: 2 },
  { rule: "js-html-from-request", file: "src/routes/hello.js", line: 2 },
  { rule: "php-sql-from-request", file: "public/find.php", line: 3 },
  { rule: "php-command-from-request", file: "public/ping.php", line: 2 },
  { rule: "php-code-from-request", file: "public/page.php", line: 2 },
  { rule: "php-unserialize-from-request", file: "public/cart.php", line: 2 },
  { rule: "php-file-from-request", file: "public/read.php", line: 2 },
  { rule: "php-html-from-request", file: "public/hello.php", line: 2 },
  { rule: "php-redirect-from-request", file: "public/go.php", line: 2 },
];

/** Other people's code. A report that names it read too much. */
const NOT_OURS = { "node_modules/left/index.js": JS["src/routes/calc.js"], "vendor/acme/tool/run.php": PHP["public/ping.php"] };

export function writeSastRepo(root) {
  for (const [file, text] of Object.entries({ ...JS, ...PHP, ...NOT_OURS })) {
    const at = path.join(root, file);
    mkdirSync(path.dirname(at), { recursive: true });
    writeFileSync(at, text);
  }
  return root;
}

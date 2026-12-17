/**
 * Writes lib/runners/nuclei-left-out.ts: the nuclei templates of our own image that have a request the
 * guard would refuse. Run it after a change of the nuclei image or of the guard's words:
 *
 *   npm run nuclei:left-out
 *
 * The templates are read out of the image as text. Nothing in them is run.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { IMAGES } from "../lib/docker/images";
import { heldRequests } from "../lib/runners/nuclei-templates";
import { NUCLEI_NEVER_TAGS, NUCLEI_TEMPLATE_LISTS } from "../lib/runners/nuclei";

const file = (name: string) => fileURLToPath(new URL(`../${name}`, import.meta.url));
const MARK = "\u0001";

/** One container, without a network: every template of the list, each after a line with its path. */
function read(list: string): Map<string, string> {
  const result = spawnSync("docker", ["run", "--rm", "--network", "none", "--entrypoint", "awk", IMAGES.nuclei.ref, `BEGIN { while ((getline path < "${list}") > 0) { print "\\001" path; while ((getline line < path) > 0) print line; close(path) } }`], { encoding: "utf8", maxBuffer: 512 * 1024 * 1024 });
  if (result.status !== 0) throw new Error(`The templates could not be read: ${result.stderr}`);
  return new Map(result.stdout.split(MARK).slice(1).map((part) => [part.slice(0, part.indexOf("\n")), part.slice(part.indexOf("\n") + 1)]));
}

const standard = new Set(read(NUCLEI_TEMPLATE_LISTS.standard).keys());
const readOnly = new Set(read("/opt/nuclei-templates/read-only.txt").keys());
const templates = read(NUCLEI_TEMPLATE_LISTS.deep);
if (templates.size < 5000) throw new Error(`Only ${templates.size} templates were read.`);

const rows: string[] = [];
const raw: string[] = [];
const rawPosts: string[] = [];
for (const [path, text] of [...templates].sort(([a], [b]) => (a < b ? -1 : 1))) {
  const tags = (/^\s+tags:\s*(.*)$/m.exec(text)?.[1] ?? "").split(",").map((tag) => tag.trim());
  if (NUCLEI_NEVER_TAGS.some((tag) => tags.includes(tag))) continue;
  const held = heldRequests(text);
  const id = /^id:\s*(\S+)/m.exec(text)?.[1];
  if (held.length === 0 && /^\s+unsafe:\s*true\s*$/m.test(text)) {
    if (!readOnly.has(path)) rawPosts.push(`  ${JSON.stringify(id)},`);
    else raw.push(`  { path: ${JSON.stringify(path)}, standard: ${standard.has(path) && !tags.includes("intrusive")} },`);
  }
  if (held.length > 0 && id) rows.push(`  { id: ${JSON.stringify(id)}, standard: ${standard.has(path) && !tags.includes("intrusive")}, held: ${JSON.stringify(held[0]!.slice(0, 160))} },`);
}

const guard = createHash("sha256").update(readFileSync(file("scanner-images/egress-proxy/guard.ts"), "utf8").replace(/\r/g, "")).digest("hex");
const target = file("lib/runners/nuclei-left-out.ts");
const text = `/** Written by scripts/nuclei-left-out.ts. Do not edit: run \`npm run nuclei:left-out\`. Why these are not run: lib/runners/nuclei.ts. */
export const LEFT_OUT_FOR = { image: ${JSON.stringify(IMAGES.nuclei.ref)}, guard: ${JSON.stringify(guard)} };

/** \`held\`: the first request of it that the guard refuses. */
export const NUCLEI_LEFT_OUT: { id: string; standard: boolean; held: string }[] = [
${rows.join("\n")}
];

/** Templates whose requests nuclei writes byte by byte, with a sender of its own, and that only read. */
export const NUCLEI_RAW: { path: string; standard: boolean }[] = [
${raw.join("\n")}
];

/** The same, but with a POST. */
export const NUCLEI_RAW_POSTS: string[] = [
${rawPosts.join("\n")}
];
`;
// With --check nothing is written: it tells whether the file is still right.
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8").replace(/\r/g, "") !== text) throw new Error("lib/runners/nuclei-left-out.ts is out of date. Run npm run nuclei:left-out.");
} else writeFileSync(target, text);
console.log(`${rows.length} of ${templates.size} templates are left out.`);

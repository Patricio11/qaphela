/**
 * The reviews of nuclei's templates (ROADMAP, 3F, step 2). Templates are read as text. Nothing in them is run.
 *
 *   npm run nuclei:review -- propose                 sort the templates again, after a change of the image or the rules
 *   npm run nuclei:review -- show <group>            everything the templates of a group send, to read before approving
 *   npm run nuclei:review -- show <template id>      one template, as it is in the image
 *   npm run nuclei:review -- approve <group> --count <n> --by "<name>" --reason "<why>" [--except id,id]
 *   npm run nuclei:review -- decide <template id> <class> --by "<name>" --reason "<why>" [--leaves "<what, where>"] [--uat]
 *   npm run nuclei:review -- withdraw <review id>    take a decision back
 *   npm run nuclei:review -- check                   do the proposals and the decisions still fit the image?
 *
 * A template in quarantine can be shown and decided like any other, but never as read-only, because it was seen
 * to write. Decided as additive or as state-modifying it runs only in the controlled change step: on a target whose
 * containment was checked, after a yes for that one scan. For one that is state-modifying, `--leaves` says what it
 * changes or deletes. The person who approves a scan reads it, and has to put that back by hand.
 *
 * A person approves. `--count` is the number that `show` ends with, so that nobody approves a group without
 * having seen it, or one that has grown since.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { load } from "js-yaml";
import { systemClock } from "../lib/clock";
import { IMAGES } from "../lib/docker/images";
import { NUCLEI_NEVER_TAGS, NUCLEI_TEMPLATE_LISTS } from "../lib/runners/nuclei";
import { NUCLEI_LEFT_OUT } from "../lib/runners/nuclei-left-out";
import { TEMPLATE_CLASSES, type TemplateClass } from "../lib/runners/nuclei-policy";
import { GROUP_NAMES, GROUPS, type GroupName, propose } from "../lib/runners/nuclei-proposals";
import { NUCLEI_QUARANTINED } from "../lib/runners/nuclei-quarantine";
import type { Review, ReviewedTemplate } from "../lib/runners/nuclei-reviewed";
import { hashTemplates, readTemplates } from "./nuclei-image";

const file = (name: string) => fileURLToPath(new URL(`../lib/runners/${name}`, import.meta.url));
const textOf = (name: string) => readFileSync(file(name), "utf8").replace(/\r/g, "");
const REVIEWED = "nuclei-reviewed.json";
const PROPOSED = "nuclei-proposed.json";
const CATALOGUE = "nuclei-catalogue.ts";

const [command, ...rest] = process.argv.slice(2);
const given: string[] = [];
const flags = new Map<string, string>();
for (let i = 0; i < rest.length; i++) {
  const one = rest[i]!;
  if (!one.startsWith("--")) given.push(one);
  else if (one === "--uat") flags.set("uat", "yes");
  else flags.set(one.slice(2), rest[++i] ?? "");
}

function fail(why: string): never {
  console.error(why);
  process.exit(1);
}

interface Found extends ReviewedTemplate {
  /** In quarantine: it writes, though it sends only GET. It gets no proposal. */
  held?: (typeof NUCLEI_QUARANTINED)[number];
  group: GroupName | null;
  why: string;
  requests: string[];
  text: string;
}

/** Every template that Deep could run, as it is in the image now. */
function look(): Map<string, Found> {
  const standard = new Set(readTemplates(NUCLEI_TEMPLATE_LISTS.standard).keys());
  const readOnly = new Set(readTemplates("/opt/nuclei-templates/read-only.txt").keys());
  const hashes = hashTemplates(NUCLEI_TEMPLATE_LISTS.deep);
  const quarantine = new Map(NUCLEI_QUARANTINED.map((one) => [one.path, one]));
  const cut = new Set(NUCLEI_LEFT_OUT.map((one) => one.id));
  const found = new Map<string, Found>();
  for (const [path, text] of [...readTemplates(NUCLEI_TEMPLATE_LISTS.deep)].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const template = load(text) as { id: string; info: { tags?: string } };
    const tags = String(template.info.tags ?? "").split(",").map((tag) => tag.trim());
    if (NUCLEI_NEVER_TAGS.some((tag) => tags.includes(tag)) || cut.has(template.id)) continue;
    const held = quarantine.get(path);
    const proposal: ReturnType<typeof propose> = held ? { group: null, why: "it is in quarantine" } : propose(template);
    found.set(path, {
      id: template.id,
      path,
      sha256: hashes.get(path) ?? fail(`${path} has no hash.`),
      standard: standard.has(path) && !tags.includes("intrusive"),
      posts: !readOnly.has(path),
      text,
      ...(held ? { held } : {}),
      ...(proposal.group ? { group: proposal.group, why: "", requests: proposal.requests } : { group: null, why: proposal.why, requests: [] }),
    });
  }
  if (found.size < 5000) fail(`Only ${found.size} templates were read.`);
  return found;
}

const short = ({ id, path, sha256, standard, posts }: ReviewedTemplate): ReviewedTemplate => ({ id, path, sha256, standard, posts });
/** One template on each line, so that a change can be read. */
const lines = (items: unknown[], indent: string) => (items.length === 0 ? "[]" : `[\n${items.map((one) => `${indent}  ${JSON.stringify(one)}`).join(",\n")}\n${indent}]`);

function proposedText(found: Map<string, Found>): string {
  const all = proposable(found);
  const groups = GROUP_NAMES.map((name) => `    ${JSON.stringify(name)}: ${lines(all.filter((one) => one.group === name).map(short), "    ")}`).join(",\n");
  const alone = all.filter((one) => !one.group).map(({ id, path, standard, why }) => ({ id, path, standard, why }));
  return `{\n  "about": "Written by npm run nuclei:review -- propose. Proposals of the rules, and no decision. No scan reads this.",\n  "image": ${JSON.stringify(IMAGES.nuclei.ref)},\n  "groups": {\n${groups}\n  },\n  "readOneByOne": ${lines(alone, "  ")}\n}\n`;
}

/** Those in quarantine are no part of a profile. */
const proposable = (found: Map<string, Found>) => [...found.values()].filter((one) => !one.held);

const catalogueText = (found: Map<string, Found>) =>
  `/** Written by \`npm run nuclei:review -- propose\`. How many templates each profile could run if all were reviewed as only reading. */\nexport const CATALOGUE = { image: ${JSON.stringify(IMAGES.nuclei.ref)}, standard: ${proposable(found).filter((one) => one.standard).length}, deep: ${proposable(found).length} };\n`;

const reviews = (): Review[] => (JSON.parse(textOf(REVIEWED)) as { reviews: Review[] }).reviews;

function save(list: Review[]): void {
  const texts = list.map(({ templates, ...about }) => `    {\n${Object.entries(about).map(([key, value]) => `      ${JSON.stringify(key)}: ${JSON.stringify(value)},\n`).join("")}      "templates": ${lines(templates, "      ")}\n    }`);
  writeFileSync(file(REVIEWED), `{\n  "reviews": ${texts.length === 0 ? "[]" : `[\n${texts.join(",\n")}\n  ]`}\n}\n`);
}

function add(about: Pick<Review, "class" | "leavesBehind" | "uat" | "templates">, name: string): void {
  const reviewer = flags.get("by")?.trim() || fail('Say who reviewed it: --by "<name>".');
  const reason = flags.get("reason")?.trim() || fail('Say why: --reason "<why>".');
  if (reason.length < 15) fail("Give a reason that somebody else can follow.");
  const list = reviews();
  const decided = new Set(list.flatMap((review) => review.templates.map((one) => one.path)));
  const twice = about.templates.filter((one) => decided.has(one.path));
  if (twice.length > 0) fail(`Already decided: ${twice.slice(0, 5).map((one) => one.id).join(", ")}${twice.length > 5 ? ` and ${twice.length - 5} more` : ""}. Leave them out with --except, or withdraw that review first.`);
  const date = systemClock.now().toISOString().slice(0, 10);
  const base = `${date}-${name}`;
  let id = base;
  for (let n = 2; list.some((review) => review.id === id); n++) id = `${base}-${n}`;
  const { templates, ...what } = about;
  save([...list, { id, ...what, reason, reviewer, date, templates }]);
  console.log(`${id}: ${templates.length} template(s), ${about.class}, reviewed by ${reviewer}.`);
}

const groupNamed = (name: string | undefined) => GROUP_NAMES.find((one) => one === name);

if (command === "propose") {
  const found = look();
  writeFileSync(file(PROPOSED), proposedText(found));
  writeFileSync(file(CATALOGUE), catalogueText(found));
  for (const name of GROUP_NAMES) console.log(`${name}: ${[...found.values()].filter((one) => one.group === name).length}`);
  console.log(`To be read one by one: ${proposable(found).filter((one) => !one.group).length}`);
} else if (command === "show") {
  const group = groupNamed(given[0]);
  const all = [...look().values()];
  if (group) {
    const members = all.filter((one) => one.group === group);
    console.log(`${group}: ${GROUPS[group]}\n`);
    for (const one of members) console.log(`${one.id}\n${one.requests.map((request) => `    ${request}\n`).join("")}`);
    console.log(`${members.length} templates, ${members.filter((one) => one.standard).length} of them on Standard.`);
  } else {
    const matches = all.filter((one) => one.id === given[0]);
    if (matches.length === 0) fail(`There is no group and no template "${given[0] ?? ""}" that could run. Groups: ${GROUP_NAMES.join(", ")}.`);
    for (const one of matches) console.log(`${one.path}\n${one.sha256}\n${one.group ? `Proposed: ${one.group}` : `No proposal: ${one.why}`}${one.held ? `\nWhat it does: ${one.held.observed}\nWhat to settle: ${one.held.reason}` : ""}\n\n${one.text}`);
  }
} else if (command === "approve") {
  const group = groupNamed(given[0]) ?? fail(`Groups: ${GROUP_NAMES.join(", ")}. A single template is decided with "decide".`);
  const members = [...look().values()].filter((one) => one.group === group);
  if (Number(flags.get("count")) !== members.length) fail("Read the group first (show), and give the number it ends with: --count <n>.");
  const except = new Set((flags.get("except") ?? "").split(",").map((id) => id.trim()).filter(Boolean));
  const unknown = [...except].filter((id) => !members.some((one) => one.id === id));
  if (unknown.length > 0) fail(`Not in this group: ${unknown.join(", ")}.`);
  add({ class: "read-only", leavesBehind: null, uat: false, templates: members.filter((one) => !except.has(one.id)).map(short) }, group);
} else if (command === "decide") {
  const [id, as] = given;
  const matches = [...look().values()].filter((one) => one.id === id);
  if (matches.length !== 1) fail(matches.length === 0 ? `There is no template "${id ?? ""}" that could run.` : `More than one template is called "${id}".`);
  if (!TEMPLATE_CLASSES.includes(as as TemplateClass)) fail(`Classes: ${TEMPLATE_CLASSES.join(", ")}.`);
  const leaves = flags.get("leaves")?.trim() || null;
  if (as === "read-only" && matches[0]?.held) fail(`It is in quarantine, because it writes: ${matches[0].held.observed}`);
  if (as === "read-only" && leaves) fail("A template that leaves something behind is not read-only.");
  if (as === "additive" && !leaves) fail('Say what it leaves on the target, and where: --leaves "<what, where>".');
  if (as === "state-modifying" && !leaves) fail('Say what it changes or deletes on the target, and where: --leaves "<what, where>".');
  if (flags.has("uat") && as !== "additive") fail("Only an additive template can be fit for a test system.");
  add({ class: as as TemplateClass, leavesBehind: leaves, uat: flags.has("uat"), templates: matches.map(short) }, id!);
} else if (command === "withdraw") {
  const list = reviews();
  if (!list.some((review) => review.id === given[0])) fail(`Reviews: ${list.map((review) => review.id).join(", ") || "none"}.`);
  save(list.filter((review) => review.id !== given[0]));
  console.log(`${given[0]} is withdrawn. Its templates no longer run.`);
} else if (command === "check") {
  const found = look();
  const problems: string[] = [];
  if (textOf(PROPOSED) !== proposedText(found) || textOf(CATALOGUE) !== catalogueText(found)) problems.push("The proposals are out of date. Run npm run nuclei:review -- propose.");
  const seen = new Set<string>();
  for (const review of reviews()) {
    for (const one of review.templates) {
      const now = found.get(one.path);
      if (seen.has(one.path)) problems.push(`${one.id} is decided twice.`);
      seen.add(one.path);
      if (!now) problems.push(`${review.id}: ${one.id} is not among the templates that could run any more.`);
      else if (now.held && review.class === "read-only") problems.push(`${review.id}: ${one.id} is in quarantine and cannot be read-only.`);
      else if (now.sha256 !== one.sha256) problems.push(`${review.id}: ${one.id} has changed since it was reviewed.`);
      else if (JSON.stringify(short(now)) !== JSON.stringify(short(one))) problems.push(`${review.id}: what is written down about ${one.id} is not so.`);
    }
  }
  if (problems.length > 0) fail(problems.slice(0, 20).join("\n") + (problems.length > 20 ? `\nand ${problems.length - 20} more` : ""));
  console.log(`${seen.size} of ${found.size} templates are decided. All of them fit the image.`);
} else {
  fail("Say what to do: propose, show, approve, decide, withdraw or check. See the top of scripts/nuclei-review.ts.");
}

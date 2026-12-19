/**
 * Writes lib/runners/nuclei-families.ts: which templates of the Standard profile are about which product
 * of the table in lib/runners/nuclei-technology.ts. Run it after a change of the nuclei image or of the table:
 *
 *   npm run nuclei:families
 *
 * The templates are read out of the image as text. Nothing in them is run.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { IMAGES } from "../lib/docker/images";
import { NUCLEI_TEMPLATE_LISTS } from "../lib/runners/nuclei";
import { FAMILIES, familyOfTags } from "../lib/runners/nuclei-technology";
import { readTemplates } from "./nuclei-image";

const templates = readTemplates(NUCLEI_TEMPLATE_LISTS.standard);
if (templates.size < 1000) throw new Error(`Only ${templates.size} templates were read.`);

const lists = new Map<string, string[]>(FAMILIES.map((family) => [family.name, []]));
for (const [path, text] of [...templates].sort(([a], [b]) => (a < b ? -1 : 1))) {
  const tags = (/^\s+tags:\s*(.*)$/m.exec(text)?.[1] ?? "").split(",").map((tag) => tag.trim());
  const family = familyOfTags(tags);
  if (family) lists.get(family.name)!.push(path);
}

const target = fileURLToPath(new URL("../lib/runners/nuclei-families.ts", import.meta.url));
const text = `/** Written by scripts/nuclei-families.ts. Do not edit: run \`npm run nuclei:families\`. What it is for: lib/runners/nuclei-technology.ts. */
export const FAMILIES_FOR = { image: ${JSON.stringify(IMAGES.nuclei.ref)} };

/** The templates of the Standard profile that are about one product, by the name of its family. */
export const NUCLEI_FAMILIES: Record<string, string[]> = {
${[...lists].map(([name, paths]) => `  ${name}: [\n${paths.map((path) => `    ${JSON.stringify(path)},`).join("\n")}\n  ],`).join("\n")}
};
`;
// With --check nothing is written: it tells whether the file is still right.
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8").replace(/\r/g, "") !== text) throw new Error("lib/runners/nuclei-families.ts is out of date. Run npm run nuclei:families.");
} else writeFileSync(target, text);
console.log([...lists].map(([name, paths]) => `${name}: ${paths.length}`).join(", "));

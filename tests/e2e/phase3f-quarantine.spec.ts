import { spawnSync } from "node:child_process";
import { expect, test } from "@playwright/test";
import { IMAGES } from "../../lib/docker/images";
import { nucleiCommand } from "../../lib/runners/nuclei";
import { NUCLEI_QUARANTINED } from "../../lib/runners/nuclei-quarantine";
import { everyTemplate } from "../nuclei-all";

/**
 * What nuclei itself selects out of everything, reviewed or not, with the real image. This is the second line: a scan
 * is given only the reviewed files (phase3f-reviewed.spec.ts). Nothing is run and nothing is
 * sent: `-tl` lists the templates and ends, no address is given, and the container has no network.
 */

const ROOT = "/opt/nuclei-templates/";

function inImage(entrypoint: string[], args: string[]): string {
  const result = spawnSync("docker", ["run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--user", "65534:65534", "-e", "HOME=/tmp", ...entrypoint, IMAGES.nuclei.ref, ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout: 3 * 60_000 });
  if (result.status !== 0) throw new Error(`docker: ${result.stderr.slice(-1000)}`);
  return result.stdout;
}

/** The command of a scan, made into a list: without the address, and without the flags in `drop` and their values. `before`: as it was without the quarantine. */
function selected(intrusive: boolean, raw: boolean, drop: string[] = [], before = false): Set<string> {
  const args = nucleiCommand({ urls: [], proxyUrl: "http://egress:8080", intrusive, raw, list: everyTemplate(intrusive, raw) });
  for (const flag of ["-proxy", ...drop]) args.splice(args.indexOf(flag), 2);
  if (before) {
    const at = args.indexOf("-exclude-id") + 1;
    args[at] = (args[at] ?? "").split(",").filter((id) => !NUCLEI_QUARANTINED.some((one) => one.id === id)).join(",");
  }
  const listed = inImage([], [...args.filter((arg) => arg !== "-silent" && arg !== "-jsonl"), "-tl"]);
  return new Set(listed.split(/\r?\n/).filter((line) => line.endsWith(".yaml")).map((line) => line.replace(ROOT, "").trim()));
}
const short = NUCLEI_QUARANTINED.map((one) => ({ ...one, file: one.path.replace(ROOT, "") }));

test("the templates in quarantine are in the image, unchanged", () => {
  const sums = inImage(["--entrypoint", "sha256sum"], NUCLEI_QUARANTINED.map((one) => one.path));
  expect(sums.trim().split("\n")).toEqual(NUCLEI_QUARANTINED.map((one) => `${one.sha256}  ${one.path}`));
  const ids = inImage(["--entrypoint", "grep"], ["-h", "^id:", ...NUCLEI_QUARANTINED.map((one) => one.path)]);
  expect(ids.trim().split("\n")).toEqual(NUCLEI_QUARANTINED.map((one) => `id: ${one.id}`));
});

for (const [profile, intrusive, least] of [["Standard", false, 1900], ["Deep", true, 10_000]] as const) {
  test(`${profile} selects none of them, and everything else as before`, () => {
    test.setTimeout(10 * 60_000);
    const now = selected(intrusive, false);
    expect(now.size).toBeGreaterThan(least);
    const raw = selected(intrusive, true);
    expect(raw.size).toBeGreaterThan(10);
    for (const one of short) expect(now.has(one.file) || raw.has(one.file), one.id).toBe(false);

    // Either of the two flags is enough by itself.
    const byFile = selected(intrusive, false, ["-exclude-id"]);
    for (const one of short) expect(byFile.has(one.file), one.id).toBe(false);
    const byId = selected(intrusive, false, ["-exclude-templates"]);
    expect([...byId].sort()).toEqual([...now].sort());

    // Without the quarantine they are there, and they are the whole difference.
    const before = selected(intrusive, false, ["-exclude-templates"], true);
    expect([...before].filter((file) => !now.has(file)).sort()).toEqual(short.filter((one) => intrusive || one.standard).map((one) => one.file).sort());
    expect([...now].filter((file) => !before.has(file))).toEqual([]);
    console.log(`${profile}: ${before.size} templates selected before, ${now.size} now, and ${raw.size} in the raw run.`);
  });
}

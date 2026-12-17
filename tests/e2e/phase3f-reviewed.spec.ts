import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { IMAGES } from "../../lib/docker/images";
import { CHANGED_EXIT, CHECKED_ENTRYPOINT, nucleiCommand, REVIEWED_DIR } from "../../lib/runners/nuclei";
import { type ReviewedTemplate, sumsOf } from "../../lib/runners/nuclei-reviewed";

/**
 * The container runs the reviewed files and no others, with the real image and the way a scan starts it. Nothing is
 * sent: `-tl` lists the templates and ends, no address is given, and the container has no network.
 *
 * The lists are made from the proposals, only to have some. Nothing here approves one.
 */

const proposed = JSON.parse(readFileSync("lib/runners/nuclei-proposed.json", "utf8")) as { groups: Record<string, ReviewedTemplate[]> };
const some = Object.values(proposed.groups).flatMap((group) => group.slice(0, 5));

function start(templates: ReviewedTemplate[], sums = sumsOf(templates)) {
  const folder = mkdtempSync(join(tmpdir(), "qaphela-e2e-"));
  try {
    writeFileSync(join(folder, "sums"), sums);
    writeFileSync(join(folder, "list.txt"), templates.map((one) => `${one.path}\n`).join(""));
    const args = nucleiCommand({ urls: [], proxyUrl: "http://egress:8080", intrusive: true, list: `${REVIEWED_DIR}/list.txt` }).filter((arg) => arg !== "-silent" && arg !== "-jsonl");
    args.splice(args.indexOf("-proxy"), 2);
    const [shell, ...shellArgs] = CHECKED_ENTRYPOINT;
    const result = spawnSync("docker", ["run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--user", "65534:65534", "-e", "HOME=/tmp", "-v", `${folder}:${REVIEWED_DIR}:ro`, "--entrypoint", shell!, IMAGES.nuclei.ref, ...shellArgs, ...args, "-tl"], { encoding: "utf8", timeout: 3 * 60_000 });
    return { status: result.status, files: result.stdout.split(/\r?\n/).filter((line) => line.endsWith(".yaml")).map((line) => `/opt/nuclei-templates/${line.replace("/opt/nuclei-templates/", "").trim()}`).sort() };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

test("nuclei loads exactly the templates of the list", () => {
  test.setTimeout(4 * 60_000);
  const { status, files } = start(some);
  expect(status).toBe(0);
  expect(files).toEqual(some.map((one) => one.path).sort());
});

test("nothing is loaded when one file is not the one that was reviewed, is not there, or the list is empty", () => {
  test.setTimeout(4 * 60_000);
  const changed = some.map((one, i) => (i === 3 ? { ...one, sha256: "0".repeat(64) } : one));
  expect(start(some, sumsOf(changed))).toEqual({ status: CHANGED_EXIT, files: [] });
  const gone = [...some, { ...some[0]!, path: "/opt/nuclei-templates/http/not-there.yaml" }];
  expect(start(gone)).toEqual({ status: CHANGED_EXIT, files: [] });
  expect(start([]).files).toEqual([]);
});

test("the proposals and the decisions fit the image", () => {
  test.setTimeout(4 * 60_000);
  const check = spawnSync(process.execPath, ["--import", "tsx", "scripts/nuclei-review.ts", "check"], { encoding: "utf8" });
  expect(check.stderr).toBe("");
  expect(check.status).toBe(0);
});

/** Against a server of our own that writes down what arrives, on a network without a way out. */
test("what the proposed templates send is only reading", async () => {
  test.setTimeout(15 * 60_000);
  const net = "qaphela-e2e-reviewed";
  const node = `node@${/^FROM node@(\S+)/m.exec(readFileSync("scanner-images/egress-proxy/Dockerfile", "utf8"))?.[1]}`;
  const recorder = `require("http").createServer((q, r) => { let n = 0; q.on("data", (d) => (n += d.length)); q.on("end", () => { console.log(JSON.stringify({ method: q.method, url: q.url, body: n })); r.writeHead(q.url === "/" ? 200 : 404, { "content-type": "text/html" }); r.end("ok"); }); }).listen(80)`;
  const docker = (...args: string[]) => spawnSync("docker", args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
  const remove = () => {
    docker("rm", "-f", `${net}-target`);
    docker("network", "rm", net);
  };
  remove();
  const folder = mkdtempSync(join(tmpdir(), "qaphela-e2e-"));
  try {
    const all = Object.values(proposed.groups).flat();
    writeFileSync(join(folder, "sums"), sumsOf(all));
    writeFileSync(join(folder, "list.txt"), all.map((one) => `${one.path}\n`).join(""));
    expect(docker("network", "create", "--internal", net).status).toBe(0);
    expect(docker("run", "-d", "--name", `${net}-target`, "--network", net, "--network-alias", "target", node, "node", "-e", recorder).status).toBe(0);
    // Without our proxy on purpose: nothing but the choice of templates keeps a change away here.
    const args = nucleiCommand({ urls: ["http://target:80/"], proxyUrl: "", intrusive: true, list: `${REVIEWED_DIR}/list.txt`, rateLimit: 500 });
    args.splice(args.indexOf("-proxy"), 2);
    const [shell, ...shellArgs] = CHECKED_ENTRYPOINT;
    const result = docker("run", "--rm", "--network", net, "--read-only", "--tmpfs", "/tmp", "--user", "65534:65534", "-e", "HOME=/tmp", "-v", `${folder}:${REVIEWED_DIR}:ro`, "--entrypoint", shell!, IMAGES.nuclei.ref, ...shellArgs, ...args);
    expect(result.status).toBe(0);
    const arrived = docker("logs", `${net}-target`).stdout.split("\n").filter((line) => line.startsWith("{")).map((line) => JSON.parse(line) as { method: string; url: string; body: number });
    console.log(`${all.length} templates, ${arrived.length} requests arrived.`);
    expect(arrived.length).toBeGreaterThan(2000);
    expect(arrived.filter((one) => !["GET", "HEAD", "OPTIONS"].includes(one.method) || one.body > 0)).toEqual([]);
  } finally {
    remove();
    rmSync(folder, { recursive: true, force: true });
  }
});

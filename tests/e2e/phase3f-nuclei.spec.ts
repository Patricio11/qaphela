import { spawn, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { expect, test } from "@playwright/test";
import { IMAGES } from "../../lib/docker/images";
import { nucleiCommand } from "../../lib/runners/nuclei";
import { INTRUSIVE_METHODS, READ_METHODS } from "../../lib/scan/egress";
import type { ChangeEvent, HeldChange } from "../../scanner-images/egress-proxy/hold";
import { type ProxyLogEntry, WRITE_REFUSED } from "../../scanner-images/egress-proxy/proxy";
import { everyTemplate } from "../nuclei-all";

/**
 * Every template that either profile could hold, reviewed or not, with the real images, against a server
 * that writes down what arrives. The network has no way out. It needs no worker and no database.
 *
 * nuclei says nothing in a scan when it drops a template, or cannot send it. These tests do.
 *
 * On Deep it is run twice. A proxy that nobody keeps a ledger for sends no POST at all (ROADMAP, 3F, step 3). With
 * a ledger every probe has to arrive, and each POST only after its entry was saved.
 */

const NODE = `node@${/^FROM node@(\S+)/m.exec(readFileSync("scanner-images/egress-proxy/Dockerfile", "utf8"))?.[1]}`;
const RECORDER = `require("http").createServer((q, r) => { let b = ""; q.on("data", (d) => (b += d)); q.on("end", () => { console.log(JSON.stringify({ method: q.method, url: q.url, host: q.headers.host, body: b.slice(0, 400) })); r.writeHead(q.url === "/" ? 200 : 404, { "content-type": "text/html" }); r.end("ok"); }); }).listen(80)`;

function docker(...args: string[]): string {
  const result = spawnSync("docker", args, { encoding: "utf8", maxBuffer: 512 * 1024 * 1024 });
  if (result.status !== 0) throw new Error(`docker ${args.slice(0, 3).join(" ")}: ${result.stderr.slice(-1000)}`);
  return result.stdout;
}
const lines = <T>(text: string) => text.split("\n").filter((line) => line.startsWith("{")).map((line) => JSON.parse(line) as T);

/**
 * The worker's side of the ledger, in memory: it takes down what the proxy holds, and only then lets it go. The
 * proxy is told on its stdin, as `startEgressProxy` does it.
 */
function proxyWithLedger(args: string[]) {
  const child = spawn("docker", ["run", "-i", ...args], { stdio: ["pipe", "pipe", "ignore"] });
  const saved = new Map<string, HeldChange>();
  const notSent = new Set<string>();
  const tell = (command: object) => void (child.stdin.writable && child.stdin.write(`${JSON.stringify(command)}\n`));
  child.stdin.on("error", () => {});
  const alive = setInterval(() => tell({ cmd: "alive" }), 5_000);
  child.on("close", () => clearInterval(alive));
  createInterface({ input: child.stdout }).on("line", (line) => {
    if (!line.startsWith("{")) return;
    const event = JSON.parse(line) as ChangeEvent | { event: "other" };
    if (event.event === "change") {
      saved.set(event.change.id, event.change);
      tell({ cmd: "change", id: event.change.id, ok: true });
    } else if (event.event === "change-end" && event.end.outcome === "not_sent") notSent.add(event.id);
  });
  return { saved, notSent };
}

async function run(intrusive: boolean, withLedger: boolean) {
  const net = `qaphela-e2e-nuclei-${intrusive ? "deep" : "standard"}`;
  const remove = () => {
    for (const name of ["scanner", "proxy", "target"]) spawnSync("docker", ["rm", "-f", `${net}-${name}`]);
    spawnSync("docker", ["network", "rm", net]);
  };
  remove();
  docker("network", "create", "--internal", net);
  try {
    docker("run", "-d", "--name", `${net}-target`, "--network", net, "--network-alias", "target", NODE, "node", "-e", RECORDER);
    const config = { allow: [{ host: "target", port: 80 }], pathPrefixes: ["/"], maxRps: 400, methods: intrusive ? INTRUSIVE_METHODS : READ_METHODS };
    const proxy = ["--name", `${net}-proxy`, "--network", net, "--network-alias", "egress", "-e", `QAPHELA_PROXY_CONFIG=${JSON.stringify(config)}`, IMAGES.egressProxy.ref];
    const ledger = withLedger ? proxyWithLedger(proxy) : null;
    if (!ledger) docker("run", "-d", ...proxy);
    await expect.poll(() => spawnSync("docker", ["logs", `${net}-proxy`], { encoding: "utf8" }).stdout, { timeout: 30_000 }).toContain('"event":"listening"');
    // The same command, but not silent. The address has no port, as that of most sites.
    const command = (raw: boolean) => nucleiCommand({ urls: ["http://target/"], proxyUrl: "http://egress:8080", intrusive, raw, list: everyTemplate(intrusive, raw), rateLimit: 400 }).filter((arg) => arg !== "-silent");
    const scan = (raw: boolean) => new Promise<string>((resolve) => {
      const child = spawn("docker", ["run", "--rm", "--name", `${net}-scanner`, "--network", net, "--read-only", "--tmpfs", "/tmp", "--user", "65534:65534", "-e", "HOME=/tmp", IMAGES.nuclei.ref, ...command(raw), "-verbose"]);
      let text = "";
      for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => (text += chunk));
      child.on("close", () => resolve(text));
    });
    const raw = await scan(true);
    const rawAsked = lines<ProxyLogEntry>(docker("logs", `${net}-proxy`));
    const said = await scan(false);
    return { raw, rawAsked, said, ledger, asked: lines<ProxyLogEntry>(docker("logs", `${net}-proxy`)), arrived: lines<{ method: string; url: string; host: string; body: string }>(docker("logs", `${net}-target`)) };
  } finally {
    remove();
  }
}

test("the list of templates that are left out fits the image", () => {
  test.setTimeout(3 * 60_000);
  const check = spawnSync(process.execPath, ["--import", "tsx", "scripts/nuclei-left-out.ts", "--check"], { encoding: "utf8" });
  expect(check.stderr).toBe("");
  expect(check.status).toBe(0);
});

test("Deep: without a ledger of changes no POST leaves the proxy", async () => {
  test.setTimeout(15 * 60_000);
  const { asked, arrived } = await run(true, false);
  const posts = asked.filter((entry) => entry.method === "POST");
  // Asked for by the thousand, so this is a refusal and not a scan that sent none.
  expect(posts.length).toBeGreaterThan(1000);
  expect(posts.filter((entry) => entry.decision !== "deny")).toEqual([]);
  expect(posts.filter((entry) => entry.reason?.startsWith(WRITE_REFUSED)).length).toBeGreaterThan(1000);
  expect(arrived.filter((one) => !READ_METHODS.includes(one.method))).toEqual([]);
  // What only reads needs no entry, and goes on.
  expect(arrived.length).toBeGreaterThan(1000);
});

for (const [profile, intrusive, templates] of [["Standard", false, 1900], ["Deep", true, 10_000]] as const) {
  test(`${profile}: every template loads, and no probe is cut in half by the guard`, async () => {
    test.setTimeout(15 * 60_000);
    const { raw, rawAsked, said, asked, arrived, ledger } = await run(intrusive, intrusive);
    expect(Number(/Templates loaded for current scan: (\d+)/.exec(said)?.[1])).toBeGreaterThan(templates);
    expect(said).not.toContain("Could not parse template");
    expect(raw).not.toContain("Could not parse template");
    expect(raw).not.toContain("got empty input");
    expect(raw).not.toContain("ReadStatusLine: EOF");

    const urls = arrived.map((one) => one.url);
    expect(new Set(arrived.map((one) => one.method))).toEqual(new Set(intrusive ? ["GET", "HEAD", "OPTIONS", "POST"] : ["GET", "HEAD", "OPTIONS"].filter((method) => arrived.some((one) => one.method === method))));
    // What the guard still refuses are single requests for the front page, with a parameter such as "delete" among many.
    const refused = asked.filter((entry) => entry.decision === "deny" && entry.reason?.startsWith("not opened:")).map((entry) => entry.path ?? "");
    expect(refused.filter((path) => !(path.startsWith("/?") && path.includes("xss-")))).toEqual([]);
    // Let through by its exact address.
    expect(urls.some((url) => url.startsWith("/?month=") && url.includes("unsubscribe_token="))).toBe(true);
    expect(urls.some((url) => url.startsWith("/wp-content/plugins/disable-comments/"))).toBe(intrusive);
    // Needs a helper file, the port in writing, and the proxy's answer to CONNECT: one request for each plugin of Grafana.
    expect(rawAsked.filter((entry) => /^\/public\/plugins\/|etc\/passwd/.test(entry.path ?? "")).length).toBeGreaterThan(300);
    // The other templates make file names out of the host. It has no port in them.
    expect(urls.filter((url) => url.includes("target:80"))).toEqual([]);
    expect(urls.some((url) => url.startsWith("/api/v4/users/"))).toBe(true);
    // These made something on the target and could not take it away again.
    const sent = arrived.map((one) => one.url + one.body).join("\n");
    for (const left of ["cron_jobs", "CpsFlowDefinition/checkScriptCompile", "GARequestAction=activate"]) expect(sent).not.toContain(left);
    // Every POST that arrived is in the ledger, one for one, and none was held back for want of an entry.
    if (ledger) {
      const gone = [...ledger.saved.values()].filter((one) => !ledger.notSent.has(one.id)).map((one) => one.method);
      const posts = arrived.filter((one) => !READ_METHODS.includes(one.method)).map((one) => one.method);
      expect(posts.length).toBeGreaterThan(1000);
      expect(posts.length).toBeLessThanOrEqual(gone.length);
      expect([...ledger.saved.values()].filter((one) => READ_METHODS.includes(one.method))).toEqual([]);
      expect(asked.filter((entry) => entry.reason?.startsWith(WRITE_REFUSED))).toEqual([]);
    }
    // As a browser writes it.
    expect(arrived.some((one) => one.host === "target")).toBe(true);
    expect(arrived.filter((one) => one.host === "target:80")).toEqual([]);
  });
}

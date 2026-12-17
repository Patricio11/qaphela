import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { changeLedger } from "@/lib/writes/changes";
import { changePortProblem, createChangePort, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { testLedger } from "./write-setup";

/** The port for one approved template (Phase 3F, step 5): whatever comes through it is a change, and is written down first. */

const A = { id: "makes-a", sha256: "a".repeat(64) };
const B = { id: "makes-b", sha256: "b".repeat(64) };
const closing: (() => unknown)[] = [];
afterEach(async () => {
  for (const close of closing.splice(0)) await close();
});

async function ports(options: { refuse?: string; answer?: (req: http.IncomingMessage, res: http.ServerResponse) => void; config?: Partial<ProxyConfig>; gate?: null } = {}) {
  const arrived: string[] = [];
  const app = http.createServer((req, res) => {
    arrived.push(`${req.method} ${req.url}`);
    if (options.answer) options.answer(req, res);
    else res.writeHead(200, { "content-type": "text/plain" }).end("ok");
  });
  await new Promise<void>((resolve) => app.listen(0, "127.0.0.1", resolve));
  closing.push(() => {
    app.closeAllConnections();
    app.close();
  });
  const { port } = app.address() as AddressInfo;
  const ledger = testLedger(() => options.refuse ?? null);
  const log: ProxyLogEntry[] = [];
  const config: ProxyConfig = { allow: [{ host: "shop", port }], hostMap: { shop: "127.0.0.1" }, pinned: ["shop"], methods: ["GET", "HEAD", "OPTIONS", "POST"], templates: [{ ...A, posts: false }, { ...B, posts: true }], ...options.config };
  const door = createChangePort(config, (entry) => void log.push(entry), options.gate === null ? {} : { gate: ledger.gate }, "127.0.0.1");
  closing.push(() => door.close());
  return { arrived, ledger, log, door, config, base: `http://shop:${port}` };
}
const send = (port: number, url: string, method = "GET", headers: Record<string, string> = {}) =>
  new Promise<number>((resolve, reject) => {
    const request = http.request({ host: "127.0.0.1", port, method, path: url, headers: { host: new URL(url).host, ...headers }, agent: false }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode ?? 0));
    });
    request.on("error", reject);
    request.end();
  });

describe("the change port", () => {
  it("writes down every request under its template before it is sent, a GET as well", async () => {
    const { door, ledger, arrived, log, base } = await ports();
    const port = await door.open(A);
    expect(await send(port, `${base}/make?name=x`)).toBe(200);
    expect(await send(port, `${base}/x.txt`, "HEAD")).toBe(200);
    expect(arrived).toEqual(["GET /make?name=x", "HEAD /x.txt"]);
    const saved = [...ledger.saved.values()];
    expect(saved.map(({ kind, op, method, url, template }) => ({ kind, op, method, url, template }))).toEqual([
      { kind: "template", op: "probe", method: "GET", url: `${base}/make?name=x`, template: A },
      { kind: "template", op: "probe", method: "HEAD", url: `${base}/x.txt`, template: A },
    ]);
    expect([...ledger.ends.values()]).toEqual([{ outcome: "answered", status: 200 }, { outcome: "answered", status: 200 }]);
    expect(log.map((one) => [one.template, one.change])).toEqual(saved.map((one) => [A.id, one.id]));
  });
  it("sends nothing that could not be written down, and nothing without a ledger", async () => {
    for (const options of [{ refuse: "the scan was cancelled" }, { gate: null }]) {
      const { door, arrived, base } = await ports(options);
      expect(await send(await door.open(A), `${base}/make`)).toBe(403);
      expect(arrived).toEqual([]);
    }
  });
  it("is opened only for a template that was approved, by its hash, and only to a container that was checked", async () => {
    const { door, config } = await ports();
    await expect(door.open({ ...A, sha256: B.sha256 })).rejects.toThrow("not approved");
    await expect(door.open({ ...A, id: "other" })).rejects.toThrow("not approved");
    expect(changePortProblem(config, A)).toBeNull();
    for (const over of [{ templates: undefined }, { templates: [] }, { pinned: undefined }, { pinned: ["other"] }, { allow: [...config.allow, { host: "example.com", port: 80 }] }, { allow: [] }]) expect(changePortProblem({ ...config, ...over }, A), JSON.stringify(over)).not.toBeNull();
    // This computer is no container.
    expect(changePortProblem({ ...config, allow: [{ host: "localhost", port: 80 }], hostMap: {} }, A)).toContain("not a container");
  });
  it("sends POST only for a template that has one, and never another method", async () => {
    const { door, arrived, base } = await ports();
    expect(await send(await door.open(A), `${base}/a`, "POST")).toBe(403);
    const port = await door.open(B);
    expect(await send(port, `${base}/b`, "POST")).toBe(200);
    for (const method of ["PUT", "DELETE", "PATCH"]) expect(await send(port, `${base}/b`, method), method).toBe(403);
    expect(await send(port, `${base}/b`, "GET", { "x-http-method-override": "DELETE" })).toBe(403);
    expect(arrived).toEqual(["POST /b"]);
  });
  it("stays inside the scope", async () => {
    const { door, arrived, base } = await ports({ config: { pathPrefixes: ["/shop"] } });
    const port = await door.open(A);
    expect([await send(port, `${base}/admin`), await send(port, "http://example.com/")]).toEqual([403, 403]);
    expect(arrived).toEqual([]);
  });
  it("is gone when the next one opens, and when it is closed", async () => {
    const { door, ledger, base } = await ports();
    const first = await door.open(A);
    const second = await door.open(B);
    await expect(send(first, `${base}/late`)).rejects.toThrow();
    expect(await send(second, `${base}/b`)).toBe(200);
    expect([...ledger.saved.values()].map((one) => one.template?.id)).toEqual([B.id]);
    await door.close();
    await expect(send(second, `${base}/late`)).rejects.toThrow();
  });
  it("asks once: a lost answer is lost, also on a connection that was used before", async () => {
    let count = 0;
    const { door, ledger, arrived, base } = await ports({ answer: (req, res) => (count++ === 0 ? void res.writeHead(200, { "content-type": "text/plain" }).end("ok") : void req.socket.destroy()) });
    const port = await door.open(A);
    expect(await send(port, `${base}/first`)).toBe(200);
    expect(await send(port, `${base}/make`)).toBe(502);
    expect(arrived).toEqual(["GET /first", "GET /make"]);
    expect([...ledger.ends.values()].at(-1)).toMatchObject({ outcome: "lost" });
  });
  it("calls what is under way lost when it is closed", async () => {
    const { door, ledger, arrived, base } = await ports({ answer: () => {} });
    const asked = send(await door.open(A), `${base}/slow`).catch(() => 0);
    await expect.poll(() => arrived.length).toBe(1);
    await door.close();
    expect(await asked).toBe(0);
    await expect.poll(() => [...ledger.ends.values()]).toMatchObject([{ outcome: "lost" }]);
  });
  it("takes a tunnel with it when it is closed", async () => {
    const { door, base } = await ports();
    const socket = net.connect(await door.open(A), "127.0.0.1");
    const closed = new Promise<void>((resolve) => socket.on("close", () => resolve()));
    socket.on("error", () => {});
    socket.write(`CONNECT ${new URL(base).host} HTTP/1.1\r\nhost: ${new URL(base).host}\r\n\r\n`);
    await new Promise((resolve) => socket.once("data", resolve));
    await door.close();
    await closed;
  });
});

it("a template that lost an answer sends nothing more, and another one still may", async () => {
  // A database that takes everything, and is slow to store an end. The answer must not wait for it.
  const inserted: string[] = [];
  const tx = {
    select: () => ({ from: () => ({ where: () => ({ limit: async () => [] as unknown[] }) }) }),
    insert: () => ({ values: async (row: { id?: string }) => void (row.id && inserted.push(row.id)) }),
    update: () => ({ set: () => ({ where: () => ({ returning: () => new Promise((resolve) => setTimeout(() => resolve([]), 200)) }) }) }),
  };
  const of = (one: typeof A) => ({ ...one, path: `/${one.id}.yaml`, standard: true, posts: false, class: "state-modifying" as const, reason: "", reviewer: "", date: "", leaves: "A file." });
  const ledger = changeLedger({ transaction: (run: (with_: typeof tx) => unknown) => run(tx) } as never, { now: () => new Date(0) }, { projectId: "p", targetId: "t", scanId: "s", targetName: "Shop", baseUrl: "http://shop/", withoutScan: true, templates: [of(A), of(B)] });
  const save = (id: string, template: typeof A) => ledger.save({ id, kind: "template", op: "probe", method: "GET", url: "http://shop/", template });
  expect(await save("1", A)).toBeNull();
  ledger.ended("1", { outcome: "answered", status: 200 });
  expect(await save("2", A)).toBeNull();
  ledger.ended("2", { outcome: "lost", reason: "the time ran out" });
  expect(await save("3", A)).toBe("an answer to this template was lost, so it sends nothing more");
  expect(await save("4", B)).toBeNull();
  expect(inserted).toEqual(["1", "2", "4"]);
  await ledger.settled();
});

it("the ledger takes no entry of a template that was not approved for the scan", async () => {
  // Without a database: it must say no before it asks one.
  const ledger = changeLedger(null as never, { now: () => new Date(0) }, { projectId: "p", targetId: "t", scanId: "s", targetName: "Shop", baseUrl: "http://shop/", templates: [{ ...A, path: "/a.yaml", standard: true, posts: false, class: "additive", reason: "", reviewer: "", date: "", leaves: "" }] });
  const entry = { id: "1", kind: "template" as const, op: "probe" as const, method: "GET", url: "http://shop/" };
  for (const template of [undefined, B, { ...A, sha256: B.sha256 }]) expect(await ledger.save({ ...entry, ...(template ? { template } : {}) })).toBe("that template was not approved for this scan");
});

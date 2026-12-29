import type Docker from "dockerode";
import { describe, expect, it } from "vitest";
import { captureProblem, startCapture } from "@/lib/docker/run";
import { abuseLines, foundLines } from "@/lib/engine/impact";
import { type Heard, normaliseTraffic } from "@/lib/engine/normalisers/traffic";
import { planRetest } from "@/lib/engine/retest";
import { SENDS_NOTHING } from "@/lib/scan/budget";
import { imagesFor, planFor } from "@/lib/scan/plan";
import { readsTraffic } from "@/lib/writes/permission";
import { BETWEEN, type Fact, factsOf, FIELDS, isSecret, nameOf, pathOf, teller } from "@/scanner-images/capture/facts";

const APP = "10.9.0.2";
const own = new Set([APP]);
/** A line as TShark prints it: the fields in order, with a tab between. */
const line = (fields: Partial<Record<(typeof FIELDS)[number], string>>) => FIELDS.map((name) => fields[name] ?? "").join("\t");
const sent = (port: number, fields: Parameters<typeof line>[0] = {}) => factsOf(line({ "ip.src": APP, "ip.dst": "10.9.0.3", "tcp.dstport": String(port), "tcp.flags.syn": "False", "tcp.flags.ack": "True", ...fields }), own);
const hex = (...words: string[]) => words.map((word) => Buffer.from(word).toString("hex")).join(BETWEEN);

describe("what may leave the container that reads the packets", () => {
  it("tells a connection that the target opens, and none that it answers or has with itself", () => {
    const syn = { "tcp.flags.syn": "True", "tcp.flags.ack": "False" };
    expect(sent(6379, syn)).toEqual([{ event: "connect", to: "10.9.0.3", port: 6379 }]);
    expect(sent(6379, { "tcp.flags.syn": "True" })).toEqual([]);
    expect(sent(80, { ...syn, "ip.src": "10.9.0.9", "ip.dst": APP })).toEqual([]);
    expect(sent(80, { ...syn, "ip.dst": APP })).toEqual([]);
    expect(factsOf("not a line of fields", own)).toEqual([]);
  });

  it("says that Redis got a password, and never the password", () => {
    const facts = sent(6379, { "resp.array.length": "2", "resp.bulk_string.value": hex("AUTH", "made-up-password") });
    expect(facts).toEqual([{ event: "database", to: "10.9.0.3", port: 6379, engine: "Redis", password: "clear" }]);
    expect(sent(6379, { "resp.array.length": `5`, "resp.bulk_string.value": hex("HELLO", "3", "AUTH", "app", "x") })).toMatchObject([{ password: "clear" }]);
    // A key that is called AUTH is no sign-in, also not as the second command of one packet.
    expect(sent(6379, { "resp.array.length": `2${BETWEEN}3`, "resp.bulk_string.value": hex("GET", "auth", "SET", "auth", "1") })).toMatchObject([{ password: "none" }]);
  });

  it("tells a readable password of PostgreSQL from a digest, and leaves a client alone that asks for TLS", () => {
    const pg = (type: string, password = "") => sent(5432, { "pgsql.type": type, "pgsql.password": password });
    expect(pg("Password message", "made-up-password")).toMatchObject([{ engine: "PostgreSQL", password: "clear" }]);
    expect(JSON.stringify(pg("Password message", "made-up-password"))).not.toContain("made-up");
    expect(pg("Password message", `md5${"0".repeat(32)}`)).toMatchObject([{ password: "digest" }]);
    expect(pg("SASLInitialResponse message")).toMatchObject([{ password: "digest" }]);
    expect(pg("Simple query")).toMatchObject([{ password: "none" }]);
    expect(pg("SSL request")).toEqual([]);
  });

  it("tells the sign-in of MySQL by how the password was sent", () => {
    expect(sent(3306, { "mysql.user": "shop", "mysql.auth_plugin": "caching_sha2_password" })).toMatchObject([{ engine: "MySQL or MariaDB", password: "digest" }]);
    expect(sent(3306, { "mysql.user": "shop", "mysql.auth_plugin": "mysql_clear_password" })).toMatchObject([{ password: "clear" }]);
    expect(sent(3306, { "mysql.query": "select 1" })).toMatchObject([{ password: "none" }]);
  });

  it("names what signs in over plain HTTP, and no value, query or body", () => {
    const facts = sent(8080, {
      "http.request.method": "POST",
      "http.request.uri": "/v1/report/4111111111111111?key=made-up-1&month=12",
      "http.request.line": ["Host: api\\r\\n", "Authorization: Basic made-up-2\\r\\n", "Accept: */*\\r\\n"].join(BETWEEN),
      "urlencoded-form.key": ["password", "month"].join(BETWEEN),
    });
    expect(facts).toEqual([{ event: "secret", to: "10.9.0.3", port: 8080, protocol: "HTTP", sent: ["header Authorization", "query key", "field password"], request: "POST /v1/report/****" }]);
    expect(sent(8080, { "http.request.method": "GET", "http.request.uri": "/health", "http.request.line": "Host: api" })).toEqual([]);
  });

  it("knows the sign-in of mail, file and directory services", () => {
    expect(sent(21, { "ftp.request.command": "PASS" })).toMatchObject([{ protocol: "FTP", sent: ["PASS"] }]);
    expect(sent(21, { "ftp.request.command": "USER" })).toEqual([]);
    expect(sent(25, { "smtp.auth.password": "made-up" })).toEqual([{ event: "secret", to: "10.9.0.3", port: 25, protocol: "SMTP", sent: ["AUTH"] }]);
    expect(sent(389, { "ldap.simple": "made-up" })).toMatchObject([{ protocol: "LDAP" }]);
  });

  it("reads a lookup from the answer of the name server", () => {
    const answer = { "ip.src": "127.0.0.11", "ip.dst": "127.0.0.1", "udp.srcport": "53", "dns.flags.response": "True", "dns.qry.name": "API.Example.com" };
    expect(factsOf(line({ ...answer, "dns.a": `10.9.0.3${BETWEEN}10.9.0.4` }), own)).toEqual([{ event: "name", name: "api.example.com", answers: ["10.9.0.3", "10.9.0.4"] }]);
    expect(factsOf(line({ ...answer, "dns.flags.response": "False" }), own)).toEqual([]);
  });

  it("covers what may be private in a name and in a path", () => {
    expect(nameOf("4f2a9c81d0e7b6a5.exfil.example")).toBe("****.exfil.example");
    expect(nameOf("metrics.example.com.")).toBe("metrics.example.com");
    expect(pathOf("http://api/users/jane@example.com/orders?token=x")).toBe("/users/****/orders");
    expect(["password", "db_pass", "X-Api-Key", "Authorization", "access_token", "client_secret"].every(isSecret)).toBe(true);
    expect(["passenger", "max_tokens", "author", "compass", "Accept", "month"].some(isSecret)).toBe(false);
  });

  it("tells a thing again only after a while, and says when it leaves something out", () => {
    const told = teller(1);
    const one: Fact = { event: "connect", to: "10.9.0.3", port: 1 };
    expect([told.tell(one, 0), told.tell(one, 1000), told.tell(one, 6000)]).toEqual([true, false, true]);
    expect(told.full).toBe(false);
    expect(told.tell({ ...one, port: 2 }, 0)).toBe(false);
    expect(told.full).toBe(true);
  });
});

const read = { title: "Crawl the target", madeUp: false };
const attack = { title: "Scan with OWASP ZAP", madeUp: true };
const heard = (fact: Fact, ...steps: Heard["steps"]): Heard => ({ fact, steps: steps.length > 0 ? steps : [read] });
const context = { target: "shop", names: { shop: APP, cache: "10.9.0.3", abcdef012345: "10.9.0.3" } };
const drafts = (...facts: Heard[]) => normaliseTraffic({ facts }, context).drafts;

describe("what the target sent, as findings", () => {
  const database = (password: "clear" | "digest" | "none", to = "10.9.0.3"): Fact => ({ event: "database", to, port: 6379, engine: "Redis", password });

  it("makes one finding of a database, by the worst that was seen, and names the step", () => {
    const found = drafts(heard(database("none")), heard(database("clear"), read, attack));
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ ruleId: "traffic:plain-database", category: "tls", severity: "low", cwe: "CWE-319", location: { kind: "host", value: "cache", port: 6379 } });
    expect(found[0]?.evidence).toEqual({ kind: "text", text: expect.stringContaining("During: Crawl the target; Scan with OWASP ZAP.") });
    expect(drafts(heard(database("digest")))[0]).toMatchObject({ severity: "info" });
  });

  it("keeps the finding the same when the container gets another address", () => {
    const again = normaliseTraffic({ facts: [heard(database("clear", "10.9.0.7"))] }, { target: "shop", names: { shop: APP, cache: "10.9.0.7" } }).drafts;
    expect(again[0]?.fingerprint).toBe(drafts(heard(database("clear")))[0]?.fingerprint);
  });

  it("reports a name outside the networks, and no name of a container on them", () => {
    const name = (one: string, ...answers: string[]): Fact => ({ event: "name", name: one, answers });
    const all = normaliseTraffic({ facts: [heard(name("cache", "10.9.0.3")), heard(name("cache.shop-net", "10.9.0.3")), heard(name("metrics.example")), heard(name("queue")), heard(name("3.0.9.10.in-addr.arpa"))] }, context);
    expect(all.drafts.map((one) => [one.ruleId, one.location.value, one.severity])).toEqual([["traffic:outside-name", "metrics.example", "info"]]);
    expect(all.unanswered).toEqual(["queue"]);
  });

  it("says that a scanner may have named it when it was asked for during its requests only", () => {
    const name: Fact = { event: "name", name: "metrics.example", answers: [] };
    expect(drafts(heard(name, attack))[0]).toMatchObject({ severity: "low", confidence: "low" });
    expect(drafts(heard(name, attack, read))[0]).toMatchObject({ severity: "info", confidence: "high" });
  });

  it("and the safe twin: a connection over TLS to a name of its own network is no finding", () => {
    expect(drafts(heard({ event: "name", name: "cache", answers: ["10.9.0.3"] }), heard({ event: "connect", to: "10.9.0.3", port: 5432 }))).toEqual([]);
  });

  it("claims of no visitor that they saw it", () => {
    const seen = [{ tool: "traffic", ruleId: "traffic:plain-database", identity: null }];
    expect([...foundLines(seen, { verification: "unverified" }), ...abuseLines({ category: "tls" }, seen, 0)].join(" ")).not.toContain("visitor who is not signed in");
    expect(foundLines(seen, { verification: "unverified" })[0]).toContain("It only listened.");
  });
});

describe("when it is read", () => {
  const target = { baseUrl: "http://shop/", containerName: "shop-1", disposableConfirmedAt: new Date(0) };
  it("only of a container that is reached by its name and marked as disposable", () => {
    expect(readsTraffic(target)).toBe(true);
    expect(readsTraffic({ ...target, disposableConfirmedAt: null })).toBe(false);
    expect(readsTraffic({ ...target, containerName: null })).toBe(false);
    expect(readsTraffic({ ...target, baseUrl: "http://localhost:3000/" })).toBe(false);
  });

  it("is the last step of a scan, also when the budget is used up, and is in no retest", () => {
    expect(planFor("standard", { traffic: true }).at(-1)?.tool).toBe("traffic");
    expect(planFor("standard").map((step) => step.tool)).not.toContain("traffic");
    expect(SENDS_NOTHING.has("traffic")).toBe(true);
    expect(imagesFor("standard", { traffic: true }).map((image) => image.key)).toContain("capture");
    expect(imagesFor("standard").map((image) => image.key)).not.toContain("capture");
    expect(planFor("standard", { traffic: true, retest: { findingId: "f", steps: ["headers"] } }).map((step) => step.tool)).not.toContain("traffic");
    expect(planRetest([{ findingId: "f", step: "traffic", identity: null }], ["traffic"])).toMatchObject({ ok: false, why: expect.stringContaining("A scan of the target looks for it.") });
  });

  const docker = (networks: Record<string, { Internal?: boolean; Driver?: string }>, running = true) => {
    const created: Docker.ContainerCreateOptions[] = [];
    const fake = {
      getContainer: () => ({ inspect: () => Promise.resolve({ State: { Running: running }, NetworkSettings: { Networks: Object.fromEntries(Object.keys(networks).map((name) => [name, {}])) } }) }),
      getNetwork: (name: string) => ({ inspect: () => Promise.resolve(networks[name]) }),
      createContainer: (options: Docker.ContainerCreateOptions) => (created.push(options), Promise.reject(new Error("stop here"))),
    };
    return { created, docker: fake as unknown as Docker };
  };
  const inner = { Internal: true, Driver: "bridge" };

  it("starts nothing where one network of the target has a way out", async () => {
    const { created, docker: engine } = docker({ shop: inner, web: { Internal: false, Driver: "bridge" } });
    expect(await captureProblem("app", engine)).toContain("web of the target has a way out");
    await expect(startCapture({ scanId: "s", image: "i", targetContainerId: "app" }, engine)).rejects.toThrow("Not started");
    expect(created).toEqual([]);
    expect(await captureProblem("app", docker({}).docker)).toContain("on no network");
    expect(await captureProblem("app", docker({ shop: inner }, false).docker)).toContain("not running");
  });

  it("gets the one capability it needs, in the sandbox of every other container", async () => {
    const { created, docker: engine } = docker({ shop: inner });
    await expect(startCapture({ scanId: "s", image: "i", targetContainerId: "app" }, engine)).rejects.toThrow("stop here");
    expect(created[0]?.HostConfig).toMatchObject({ NetworkMode: "container:app", CapDrop: ["ALL"], CapAdd: ["NET_RAW"], ReadonlyRootfs: true, SecurityOpt: ["no-new-privileges"], LogConfig: { Type: "none" } });
  });
});

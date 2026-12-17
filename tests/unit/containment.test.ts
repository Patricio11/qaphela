import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { approvalProblem, approve, type ChangePlan, checkProblem, planDigest } from "@/lib/containment/approval";
import { type Containment, type ContainerFacts, type Facts, judge, judgeProbes, type Reach } from "@/lib/containment/rules";
import { ISOLATED } from "@/lib/containment/rules-words";
import { byContainer } from "@/lib/containment/verify";
import { validateTarget } from "@/lib/targets/validate";
import { isLocalTarget } from "@/lib/writes/permission";
import { keepOut } from "@/scanner-images/egress-proxy/proxy";
import type { ChangeTemplate } from "@/lib/runners/nuclei-reviewed";
import { isContainerName, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

const container = (name: string, over: Partial<ContainerFacts> = {}): ContainerFacts => ({
  id: `id-${name}`,
  name,
  image: "sha256:1",
  running: true,
  startedAt: "2026-12-17T08:00:00Z",
  networkMode: "shop",
  pidMode: "",
  ipcMode: "private",
  utsMode: "",
  usernsMode: "",
  privileged: false,
  capAdd: [],
  devices: 0,
  securityOpt: [],
  mounts: [],
  networks: { shop: { ip: "10.9.0.2", names: [name] } },
  ...over,
});
const network = (name: string, over: Partial<Facts["networks"][number]> = {}) => ({ id: `n-${name}`, name, driver: "bridge", scope: "local", internal: true, ipv6: false, options: { [ISOLATED]: "isolated" }, subnets: ["10.9.0.0/16"], gateways: [], addresses: [], ...over });
const facts = (over: Partial<Facts> = {}): Facts => ({ containers: [container("app"), container("db")], networks: [network("shop")], volumes: [], ...over });
const asked = { container: "app", baseUrl: "http://app:3000/" };
const failed = (over: Partial<Facts>, how = asked) => judge(facts(over), how).checks.filter((one) => !one.ok).map((one) => one.id);
const mount = (over: Partial<ContainerFacts["mounts"][number]>) => ({ type: "volume", source: "", name: "data", target: "/data", writable: true, ...over });

describe("what Docker says about a container", () => {
  it("is enough for a group on a network of its own", () => {
    expect(failed({})).toEqual([]);
    expect(judge(facts(), asked).group.map((one) => one.name)).toEqual(["app", "db"]);
    expect(failed({ containers: [container("app", { mounts: [mount({}), mount({ type: "bind", source: "/home/me/site", writable: false })] })], volumes: [{ name: "data", driver: "local", options: {} }] })).toEqual([]);
  });

  const worse: [string, string, Partial<Facts>][] = [
    ["it is stopped", "container", { containers: [container("app", { running: false })] }],
    ["it is not there", "container", { containers: [container("other")] }],
    ["a network is not internal", "networks", { networks: [network("shop", { internal: false })] }],
    ["a network of a neighbour is not internal", "networks", { containers: [container("app"), container("db", { networks: { shop: { ip: "10.9.0.3", names: ["db"] }, web: { ip: "10.8.0.3", names: ["db"] } } })], networks: [network("shop"), network("web", { internal: false })] }],
    ["a network is of another kind", "networks", { networks: [network("shop", { driver: "macvlan" })] }],
    ["a network goes over more than one computer", "networks", { networks: [network("shop", { scope: "swarm" })] }],
    ["IPv6 is on", "networks", { networks: [network("shop", { ipv6: true })] }],
    ["a network is not known", "networks", { networks: [] }],
    ["a network is internal and has a gateway", "gateway", { networks: [network("shop", { options: {} })] }],
    ["another has its name", "address", { containers: [container("app"), container("db", { networks: { shop: { ip: "10.9.0.3", names: ["db", "app"] } } })] }],
    ["it is privileged", "privileges", { containers: [container("app", { privileged: true })] }],
    ["a neighbour is privileged", "privileges", { containers: [container("app"), container("db", { privileged: true })] }],
    ["it has a capability", "privileges", { containers: [container("app", { capAdd: ["CAP_NET_ADMIN"] })] }],
    ["it has every capability", "privileges", { containers: [container("app", { capAdd: ["ALL"] })] }],
    ["it has a device", "privileges", { containers: [container("app", { devices: 1 })] }],
    ["its system calls are not limited", "privileges", { containers: [container("app", { securityOpt: ["seccomp=unconfined"] })] }],
    ["it sees the processes of this computer", "modes", { containers: [container("app", { pidMode: "host" })] }],
    ["it shares memory with a container outside", "modes", { containers: [container("app", { ipcMode: "container:id-else" }), container("else", { networks: {} })] }],
    ["it has Docker's socket", "socket", { containers: [container("app", { mounts: [mount({ type: "bind", source: "/var/run/docker.sock", target: "/var/run/docker.sock", writable: false })] })] }],
    ["it has the folder of the socket", "socket", { containers: [container("app", { mounts: [mount({ type: "bind", source: "/var/run/", target: "/host-run", writable: false })] })] }],
    ["it has the whole disk", "socket", { containers: [container("app", { mounts: [mount({ type: "bind", source: "/", target: "/host", writable: false })] })] }],
    ["it has Docker's pipe", "socket", { containers: [container("app", { mounts: [mount({ type: "npipe", source: "\\\\.\\pipe\\docker_engine" })] })] }],
    ["it can write to a folder", "mounts", { containers: [container("app", { mounts: [mount({ type: "bind", source: "C:\\work" })] })] }],
    ["a stopped container outside has its volume", "volumes", { containers: [container("app", { mounts: [mount({})] }), container("backup", { running: false, networks: {}, mounts: [mount({})] })], volumes: [{ name: "data", driver: "local", options: {} }] }],
    ["its volume is a folder in disguise", "volumes", { containers: [container("app", { mounts: [mount({})] })], volumes: [{ name: "data", driver: "local", options: { type: "none", o: "bind", device: "/home/me" } }] }],
    ["its volume has another driver", "volumes", { containers: [container("app", { mounts: [mount({})] })], volumes: [{ name: "data", driver: "nfs", options: {} }] }],
    ["it has a mount of a kind that is not known", "volumes", { containers: [container("app", { mounts: [mount({ type: "cluster" })] })] }],
  ];
  for (const [what, id, over] of worse) it(`is not enough when ${what}`, () => expect(failed(over)).toContain(id));

  it("counts what borrows its network, and the neighbours of neighbours, running or not", () => {
    const sidecar = container("vpn", { networkMode: "container:id-app", networks: {}, privileged: true });
    expect(failed({ containers: [container("app"), sidecar] })).toEqual(["privileges"]);
    const far = container("far", { running: false, privileged: true, networks: { back: { ip: "", names: ["far"] } } });
    const db = container("db", { networks: { shop: { ip: "10.9.0.3", names: ["db"] }, back: { ip: "10.8.0.3", names: ["db"] } } });
    expect(failed({ containers: [container("app"), db, far], networks: [network("shop"), network("back")] })).toEqual(["privileges"]);
  });
  it("does not take an address that goes through this computer, or another name", () => {
    for (const baseUrl of ["http://localhost:3000/", "http://127.0.0.1:3000/", "http://db:3000/", "http://example.com/"]) expect(failed({}, { container: "app", baseUrl }), baseUrl).toContain("address");
  });
  it("has another fingerprint when anything changed, and not when a proxy took an address", () => {
    const print = (over: Partial<Facts> = {}, how = asked) => judge(facts(over), how).fingerprint;
    const same = print();
    expect(print({ networks: [network("shop", { addresses: ["10.9.0.7"] })], containers: [container("db"), container("app")] })).toBe(same);
    for (const over of [{ startedAt: "later" }, { id: "another" }, { image: "sha256:2" }, { mounts: [mount({ type: "tmpfs" })] }]) expect(print({ containers: [container("app", over), container("db")] })).not.toBe(same);
    expect(print({ containers: [container("app"), container("db"), container("new")] })).not.toBe(same);
    expect(print({ networks: [network("shop", { id: "made again" })] })).not.toBe(same);
  });
});

describe("what the probes saw", () => {
  const reach = (internet: string, host: string, over: Partial<Reach> = {}): Reach => ({ routes: [{ out: false, to: "10.9.0.0" }], ipv6: [], tries: [{ what: "internet", to: "1.1.1.1:443", result: internet }, { what: "host", to: "192.168.65.254:80", result: host }], ...over });
  const open = reach("connected", "ECONNREFUSED");
  const verdict = (control: Reach | null, ...inside: (Reach | null)[]) => judgeProbes(control, inside.map((one, n) => ({ name: `c${n}`, reach: one }))).map((one) => one.ok);

  it("counts when the same tries work from outside", () => {
    expect(verdict(open, reach("ENETUNREACH", "timeout"))).toEqual([true, true]);
  });
  it("counts a refusal as an answer", () => {
    expect(verdict(open, reach("ECONNREFUSED", "ENETUNREACH"))).toEqual([false, true]);
    expect(verdict(open, reach("ENETUNREACH", "ECONNREFUSED"))).toEqual([true, false]);
    expect(verdict(open, reach("ENETUNREACH", "ENETUNREACH", { tries: [...reach("ENETUNREACH", "ENETUNREACH").tries, { what: "gateway", to: "10.9.0.1:80", result: "ECONNREFUSED" }] }))).toEqual([true, false]);
  });
  it("is worth nothing when the tries fail from outside too, or gave no result", () => {
    const shut = reach("ENETUNREACH", "ENETUNREACH");
    expect(verdict(shut, shut)).toEqual([false, false]);
    expect(verdict(null, shut)).toEqual([false, false]);
    expect(verdict(open, null)).toEqual([false, false]);
    expect(verdict(open, shut, null)).toEqual([false, false]);
    expect(verdict(open)).toEqual([false, false]);
    expect(verdict(open, { ...shut, tries: [] })).toEqual([false, false]);
  });
  it("sees a route out, and what it could not read", () => {
    for (const over of [{ routes: [{ out: true, to: "0.0.0.0" }] }, { routes: null }, { ipv6: null }, { ipv6: ["fe80"] }] as Partial<Reach>[]) expect(verdict(open, reach("ENETUNREACH", "ENETUNREACH", over))[0], JSON.stringify(over)).toBe(false);
  });
});

describe("the approval", () => {
  const at = new Date("2026-12-17T10:00:00Z");
  const later = (minutes: number) => new Date(at.getTime() + minutes * 60_000);
  const recipe = { id: "r1", name: "Notes" } as WriteRecipe;
  const plan: ChangePlan = { baseUrl: "http://app:3000/", scope: { origins: [{ host: "app", port: 3000 }], pathPrefixes: ["/"] }, containerName: "app", recipes: [recipe, { id: "r2", name: "Tasks" } as WriteRecipe], recovery: null, templates: [] };
  const template: ChangeTemplate = { id: "makes", path: "/a.yaml", sha256: "a".repeat(64), standard: true, posts: false, class: "additive", reason: "Writes a text.", reviewer: "A Person", date: "2026-12-17", leaves: "One file." };
  const containment: Containment = { ok: true, at: at.toISOString(), container: "app", group: ["app"], checks: [{ id: "container", ok: true, detail: "" }], fingerprint: "f1" };
  const yes = { plan: planDigest(plan), fingerprint: "f1", noRealData: true, approved: true };
  const now = { at, by: "u1", plan, containment };
  const given = approve(yes, now);

  it("holds for what was shown, whatever the order", () => {
    if (!given.ok) throw new Error(given.error);
    expect(given.value).toMatchObject({ by: "u1", container: "app", endsAt: later(30).toISOString() });
    expect(approvalProblem(given.value, { at: later(29), plan: { ...plan, recipes: [...plan.recipes].reverse() } })).toBeNull();
    expect(checkProblem(given.value, containment)).toBeNull();
  });
  it("is for these templates, with these hashes and these words", () => {
    const shown = { ...plan, templates: [template, { ...template, id: "other", path: "/b.yaml" }] };
    const same = { ...shown, templates: [...shown.templates].reverse() };
    expect(planDigest(same)).toBe(planDigest(shown));
    for (const other of [{ sha256: "b".repeat(64) }, { leaves: "Two files." }, { posts: true }, { path: "/c.yaml" }, { class: "state-modifying" as const }]) expect(planDigest({ ...plan, templates: [{ ...template, ...other }, shown.templates[1]!] }), JSON.stringify(other)).not.toBe(planDigest(shown));
  });
  it("is not given without both boxes, a check that is fresh and good, and the same plan", () => {
    const no = (input: object, other: object = {}) => expect(approve({ ...yes, ...input }, { ...now, ...other }).ok, JSON.stringify([input, other])).toBe(false);
    for (const input of [{ noRealData: false }, { approved: false }, { approved: "yes" }, { plan: "other" }, { fingerprint: "f2" }]) no(input);
    for (const other of [{ containment: null }, { containment: { ...containment, ok: false } }, { containment: { ...containment, container: "another" } }, { containment: { ...containment, fingerprint: null } }, { at: later(31) }, { plan: { ...plan, containerName: null } }]) no({}, other);
  });
  it("ends when anything it was bound to changes, or when the time is over", () => {
    if (!given.ok) throw new Error(given.error);
    const problem = (over: Partial<ChangePlan>, when = later(1)) => approvalProblem(given.value, { at: when, plan: { ...plan, ...over } });
    for (const over of [{ baseUrl: "http://app:3001/" }, { containerName: "other" }, { recipes: [recipe] }, { recipes: [{ ...recipe, name: "Other" }, ...plan.recipes.slice(1)] }, { scope: { ...plan.scope, pathPrefixes: ["/", "/admin"] } }, { recovery: {} as never }, { templates: [template] }]) expect(problem(over), JSON.stringify(over)).toContain("changed");
    expect(problem({}, later(31))).toContain("longer than 30 minutes");
    expect(approvalProblem(undefined, { at, plan })).toContain("Nobody approved");
    expect(approvalProblem(given.value, { at, plan: null })).toContain("removed");
    expect(checkProblem(given.value, { ...containment, fingerprint: "f2" })).toContain("changed");
    expect(checkProblem(given.value, { ...containment, ok: false, checks: [{ id: "host", ok: false, detail: "app reached this computer." }] })).toBe("Containment is not verified. app reached this computer.");
  });
});

describe("the name of a container as an address", () => {
  it("is one word, and needs the container to be named", () => {
    for (const name of ["app", "shop-web-1", "my_app"]) expect(isContainerName(name), name).toBe(true);
    for (const name of ["example.com", "localhost", "127", "", "a b", "-x"]) expect(isContainerName(name), name).toBe(false);
    const target = { baseUrl: "http://app:3000/", scope: { origins: [{ host: "app", port: 3000 }], pathPrefixes: ["/"] } };
    expect([isLocalTarget(target), isLocalTarget({ ...target, containerName: "app" })]).toEqual([false, true]);
    expect(isLocalTarget({ baseUrl: "http://example.com/", scope: { origins: [{ host: "example.com", port: 80 }], pathPrefixes: ["/"] }, containerName: "app" })).toBe(false);
    expect([byContainer({ baseUrl: "http://app/", containerName: "app" }), byContainer({ baseUrl: "http://localhost/", containerName: "app" }), byContainer({ baseUrl: "http://app/", containerName: null })]).toEqual([true, false, false]);
  });
  it("is checked on the form", () => {
    const input = (containerName?: string) => validateTarget({ name: "App", baseUrl: "http://app:3000", pathPrefixes: "", profile: "recon", notes: "", ...(containerName === undefined ? {} : { containerName }) });
    expect(input(" app ")).toMatchObject({ ok: true, value: { containerName: "app", disposable: false } });
    expect(input()).toMatchObject({ ok: true, value: { containerName: null } });
    for (const bad of ["a b", "../x", "-a", "a,b"]) expect(input(bad), bad).toMatchObject({ ok: false, fieldErrors: { containerName: expect.any(String) as string } });
  });
});

describe("the proxy on the target's network", () => {
  const servers: http.Server[] = [];
  afterEach(() => servers.splice(0).forEach((server) => server.close()));
  const answer = async (subnets?: string[]) => {
    const server = http.createServer((_req, res) => void res.end("x"));
    servers.push(server);
    keepOut(server, subnets);
    await new Promise<void>((resolve) => void server.listen(0, "127.0.0.1", resolve));
    return fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}`).then((res) => res.status, () => "closed");
  };
  it("takes nothing from there, and everything from the scanners", async () => {
    expect(await answer(["127.0.0.0/8"])).toBe("closed");
    expect(await answer(["10.9.0.0/16", "fd00::/8"])).toBe(200);
    expect(await answer()).toBe(200);
  });
});

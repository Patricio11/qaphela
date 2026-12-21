import { createHash } from "node:crypto";
import { type Check, type CheckId, ISOLATED } from "./rules-words";

export type { Check, CheckId };

/**
 * Is a target contained (ROADMAP, 3F)? Pure: what Docker says and what the probes saw go in, the answer with
 * its reasons comes out. It starts from no. What is missing, unknown or could not be tried is a no as well.
 *
 * "Disposable" is what a person says. This is what Qaphela checked. Neither stands in for the other.
 */

/** What is read of a container. Everything here can let it out of its group, or says which one it is. */
export interface ContainerFacts {
  id: string;
  name: string;
  image: string;
  running: boolean;
  startedAt: string;
  networkMode: string;
  pidMode: string;
  ipcMode: string;
  utsMode: string;
  usernsMode: string;
  privileged: boolean;
  capAdd: string[];
  devices: number;
  securityOpt: string[];
  mounts: { type: string; source: string; name: string; target: string; writable: boolean }[];
  /** By the name of the network. `names`: what the others on it can call this container. */
  networks: Record<string, { ip: string; names: string[] }>;
}

export interface NetworkFacts {
  id: string;
  name: string;
  driver: string;
  scope: string;
  internal: boolean;
  ipv6: boolean;
  options: Record<string, string>;
  subnets: string[];
  gateways: string[];
  /** Every address in use on it, also of containers that are left out of the judgement. */
  addresses: string[];
}

export interface VolumeFacts {
  name: string;
  driver: string;
  options: Record<string, string>;
}

export interface Facts {
  containers: ContainerFacts[];
  networks: NetworkFacts[];
  volumes: VolumeFacts[];
}

/** The outcome, as it is stored with the target. */
export interface Containment {
  ok: boolean;
  at: string;
  container: string;
  /** Everything that shares a network with it, itself included. */
  group: string[];
  /**
   * Every name that a container of the group answers to on a network of the group, a name that Docker Compose
   * gave it included, and which container that is. Absent on a check from before 2026-12-21.
   */
  names?: Record<string, string>;
  checks: Check[];
  /** Of everything that was judged. Another one means that something changed. Null when there was nothing to judge. */
  fingerprint: string | null;
}

const DEFAULT_CAPS = new Set("AUDIT_WRITE CHOWN DAC_OVERRIDE FOWNER FSETID KILL MKNOD NET_BIND_SERVICE NET_RAW SETFCAP SETGID SETPCAP SETUID SYS_CHROOT".split(" "));
const MOST_IN_GROUP = 20;

const list = (items: string[]) => [...new Set(items)].sort().join(", ");
const CONTAINER_MODE = "container:";
const peerOf = (container: ContainerFacts) => (container.networkMode.startsWith(CONTAINER_MODE) ? container.networkMode.slice(CONTAINER_MODE.length) : null);

/** Itself, everything on its networks, everything on theirs, and whatever borrows the network of one of them. Stopped ones count: they can start again. */
export function groupOf(facts: Facts, start: ContainerFacts): ContainerFacts[] {
  const group = new Map([[start.id, start]]);
  for (let size = 0; size !== group.size; ) {
    size = group.size;
    const members = [...group.values()];
    const names = new Set(members.flatMap((one) => Object.keys(one.networks)));
    for (const other of facts.containers) {
      const peer = peerOf(other);
      const shares = Object.keys(other.networks).some((name) => name !== "none" && names.has(name));
      const borrows = peer !== null && members.some((one) => one.id === peer || one.name === peer);
      const lends = members.some((one) => [other.id, other.name].includes(peerOf(one) ?? ""));
      if (shares || borrows || lends) group.set(other.id, other);
    }
  }
  return [...group.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
}

/** A folder that holds Docker's socket gives it away as well, also when it is read-only. */
function reachesDocker(source: string, target: string): boolean {
  const path = source.replaceAll("\\", "/").replace(/\/+$/, "").toLowerCase();
  return /docker(?:\.raw)?\.sock|docker_engine|containerd|podman\.sock/.test(`${path} ${target.toLowerCase()}`) || ["", "/var", "/run", "/var/run"].includes(path);
}

/** With the keys in order: neither the database nor Docker keeps theirs. */
export const canonical = (value: unknown): string =>
  JSON.stringify(value, (_key, one: unknown) => (one && typeof one === "object" && !Array.isArray(one) ? Object.fromEntries(Object.entries(one).sort(([a], [b]) => (a < b ? -1 : 1))) : one));

export interface Judged {
  checks: Check[];
  group: ContainerFacts[];
  networks: NetworkFacts[];
  fingerprint: string | null;
}

/** Everything that Docker can say. The probes come after it (`judgeProbes`). */
export function judge(facts: Facts, asked: { container: string; baseUrl: string }): Judged {
  const found = facts.containers.find((one) => one.name === asked.container);
  if (!found?.running) {
    const detail = found ? `${asked.container} is there and not running. Start it.` : `No container has the name ${asked.container}. "docker ps" lists the names.`;
    return { checks: [{ id: "container", ok: false, detail }], group: [], networks: [], fingerprint: null };
  }
  const group = groupOf(facts, found);
  const names = new Set(group.flatMap((one) => Object.keys(one.networks)));
  const networks = facts.networks.filter((one) => names.has(one.name)).sort((a, b) => (a.name < b.name ? -1 : 1));
  const ids = new Set(group.map((one) => one.id));
  const checks: Check[] = [];
  /** `bad`: what is wrong, one text for each. */
  const add = (id: CheckId, bad: string[], good: string, advice = "") => checks.push({ id, ok: bad.length === 0, detail: bad.length === 0 ? good : `${list(bad)}.${advice ? ` ${advice}` : ""}` });

  const neighbours = group.filter((one) => one !== found).map((one) => one.name);
  add(
    "container",
    group.length > MOST_IN_GROUP ? [`${found.name} shares its networks with ${neighbours.length} others, and at most ${MOST_IN_GROUP} containers are checked`] : [],
    `${found.name}, with ${neighbours.length === 0 ? "nothing else" : list(neighbours)} on its networks.`,
  );

  const host = new URL(asked.baseUrl).hostname.toLowerCase();
  const answers = (one: ContainerFacts) => Object.values(one.networks).some((net) => net.names.some((name) => name.toLowerCase() === host));
  const others = group.filter((one) => one !== found && answers(one));
  if (answers(found)) add("address", others.length > 0 ? [`${host} is also the name of ${list(others.map((one) => one.name))}`] : [], `${host} is ${found.name} on its own network. Qaphela goes there by the address that Docker gives.`, "Give each a name of its own.");
  else add("address", [`${host} is not a name of ${found.name} on its networks`], "", `Set the base URL of the target to http://${found.name} with the port that the application listens on inside the container. An address such as localhost goes through this computer, so it cannot be contained.`);

  const missing = [...names].filter((name) => !networks.some((one) => one.name === name));
  add(
    "networks",
    [
      ...networks.filter((one) => !one.internal).map((one) => `${one.name} is not internal`),
      ...networks.filter((one) => one.driver !== "bridge" || one.scope !== "local").map((one) => `${one.name} is of the kind ${one.driver} (${one.scope})`),
      ...networks.filter((one) => one.ipv6).map((one) => `${one.name} has IPv6 on, which is not checked`),
      ...missing.map((name) => `${name} is not known to Docker`),
      ...(names.size === 0 ? [`${found.name} is on no network`] : []),
    ],
    `${list(networks.map((one) => one.name))}: internal, so Docker gives no way out.`,
    'In the compose file, the network needs "internal: true".',
  );
  add(
    "gateway",
    networks.filter((one) => one.options[ISOLATED] !== "isolated").map((one) => `${one.name} has a gateway`),
    "On these networks, this computer has no address.",
    `An internal network still has an address of this computer on it. In the compose file, under the network, set driver_opts to ${ISOLATED}: isolated (Docker 28 or newer).`,
  );
  const outside = (mode: string) => mode === "host" || (mode.startsWith(CONTAINER_MODE) && !group.some((one) => [one.id, one.name].includes(mode.slice(CONTAINER_MODE.length))));
  add(
    "modes",
    group.flatMap((one) => (["networkMode", "pidMode", "ipcMode", "utsMode", "usernsMode"] as const).filter((mode) => outside(one[mode])).map((mode) => `${one.name} uses ${mode.replace("Mode", "")}: ${one[mode]}`)),
    "None does.",
  );
  add(
    "privileges",
    group.flatMap((one) => [
      ...(one.privileged ? [`${one.name} is privileged`] : []),
      ...one.capAdd.filter((cap) => !DEFAULT_CAPS.has(cap.toUpperCase().replace(/^CAP_/, ""))).map((cap) => `${one.name} has the capability ${cap}`),
      ...(one.devices > 0 ? [`${one.name} has a device of this computer`] : []),
      ...one.securityOpt.filter((option) => /unconfined|disable/i.test(option)).map((option) => `${one.name} has ${option}`),
    ]),
    "None is privileged, and none has a capability or a device beyond Docker's own defaults.",
  );
  const mounts = group.flatMap((one) => one.mounts.map((mount) => ({ ...mount, of: one.name })));
  add("socket", mounts.filter((one) => one.type === "npipe" || (one.type === "bind" && reachesDocker(one.source, one.target))).map((one) => `${one.of} has ${one.source}`), "None has Docker's socket, or a folder that holds it.");
  add("mounts", mounts.filter((one) => one.type === "bind" && one.writable).map((one) => `${one.of} can write to ${one.source}`), "None can.", "Mount the folder read-only (:ro), or copy it into the image.");

  const used = mounts.filter((one) => !["bind", "npipe", "tmpfs", "image"].includes(one.type));
  add(
    "volumes",
    used.flatMap((one) => {
      const volume = facts.volumes.find((other) => other.name === one.name);
      if (one.type !== "volume" || !volume) return [`${one.of} has a mount that is not known (${one.name || one.target})`];
      // The local driver can mount a folder or a network drive under the name of a volume.
      if (volume.driver !== "local" || Object.keys(volume.options).length > 0) return [`${one.name} is not an ordinary volume of this computer`];
      return facts.containers.filter((other) => !ids.has(other.id) && other.mounts.some((mount) => mount.type === "volume" && mount.name === one.name)).map((other) => `${other.name}, outside the group, has ${one.name} too`);
    }),
    used.length === 0 ? "There are no volumes." : `${list(used.map((one) => one.name))}: used by this group only. Whether one holds a copy of real data cannot be told.`,
  );

  const volumes = facts.volumes.filter((one) => used.some((mount) => mount.name === one.name)).sort((a, b) => (a.name < b.name ? -1 : 1));
  // The addresses in use are left out: the proxy of a scan takes one.
  const judged = { host, group, networks: networks.map((one) => ({ ...one, addresses: [] })), volumes };
  return { checks, group, networks, fingerprint: createHash("sha256").update(canonical(judged)).digest("hex") };
}

/** What one probe saw from where it stood (scanner-images/egress-proxy/reach.ts). */
export interface Reach {
  /** Null: they could not be read. `out`: the route leaves the networks it is on. */
  routes: { out: boolean; to: string }[] | null;
  ipv6: string[] | null;
  tries: { what: "internet" | "host" | "gateway"; to: string; result: string }[];
}

/** Only these say that nothing is there. Being refused is an answer, so something was reached. */
const NOTHING = new Set(["ENETUNREACH", "EHOSTUNREACH", "EADDRNOTAVAIL", "ENOTFOUND", "EAI_AGAIN", "timeout"]);
const reached = (one: { result: string }) => !NOTHING.has(one.result);

/**
 * `control`: the same tries from a place that can reach both. Where they fail there too, failing from inside
 * shows nothing. `reach` is null when the probe of that container gave no result.
 */
export function judgeProbes(control: Reach | null, inside: { name: string; reach: Reach | null }[]): Check[] {
  const silent = inside.filter((one) => !one.reach).map((one) => `The probe at ${one.name} gave no result`);
  const got = (what: Reach["tries"][number]["what"]) => inside.flatMap(({ name, reach }) => (reach?.tries ?? []).filter((one) => one.what === what && reached(one)).map((one) => `${name} reached ${one.to}`));
  const routes = inside.flatMap(({ name, reach }) =>
    !reach
      ? []
      : [
          ...(reach.routes === null ? [`The routes of ${name} could not be read`] : reach.routes.filter((one) => one.out).map((one) => `${name} has a route out (${one.to})`)),
          ...(reach.ipv6 === null ? [`The addresses of ${name} could not be read`] : reach.ipv6.length > 0 ? [`${name} has an IPv6 address, which is not checked`] : []),
        ],
  );
  const make = (id: "internet" | "host", bad: string[], good: string, blind: string): Check => {
    if (inside.length === 0) return { id, ok: false, detail: "Nothing was tried." };
    if (bad.length > 0) return { id, ok: false, detail: `${list(bad)}.` };
    // A container without a single try is no better than one without a probe.
    if (inside.some(({ reach }) => !reach?.tries.some((one) => one.what === id))) return { id, ok: false, detail: "Nothing was tried." };
    return control?.tries.some((one) => one.what === id && reached(one)) ? { id, ok: true, detail: good } : { id, ok: false, detail: blind };
  };
  const where = inside.length === 1 ? "Tried from inside the container" : `Tried from inside all ${inside.length} running containers`;
  return [
    make("internet", [...silent, ...got("internet"), ...routes], `${where}: no route, no connection and no answer for a name.`, "It could not be tried: this computer has no connection to the internet now, so a failure would show nothing. Check again when it has."),
    make("host", [...silent, ...got("host"), ...got("gateway")], `${where}: nothing answered.`, "It could not be tried: no address was found under which a container can reach this computer, so a failure would show nothing."),
  ];
}

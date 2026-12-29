import type Docker from "dockerode";
import { IMAGES } from "@/lib/docker/images";
import { runContainer } from "@/lib/docker/run";
import { isLocalHost } from "@/scanner-images/egress-proxy/recipes";
import { type Containment, type ContainerFacts, type Facts, judge, judgeProbes, type NetworkFacts, type Reach } from "./rules";

/** Asks Docker, and looks for itself (rules.ts judges). It reads, and starts containers of its own. It changes nothing of the target's. */

const missing = (error: unknown) => {
  if ((error as { statusCode?: number }).statusCode === 404) return null;
  throw error;
};

async function readFacts(docker: Docker, without: ReadonlySet<string>): Promise<Facts> {
  const [listed, networks, volumes] = await Promise.all([docker.listContainers({ all: true }), docker.listNetworks(), docker.listVolumes()]);
  const [containers, details] = await Promise.all([
    Promise.all(listed.map((one) => docker.getContainer(one.Id).inspect().catch(missing))),
    Promise.all(networks.map((one) => docker.getNetwork(one.Id).inspect().catch(missing))),
  ]);
  return {
    containers: containers.flatMap((one): ContainerFacts[] => {
      if (!one || without.has(one.Id)) return [];
      const host = one.HostConfig;
      const name = one.Name.replace(/^\//, "");
      const namesAt = (at: object) => {
        const { DNSNames, Aliases } = at as { DNSNames?: string[] | null; Aliases?: string[] | null };
        return [...new Set([name, ...(DNSNames ?? []), ...(Aliases ?? [])])].sort();
      };
      return [
        {
          id: one.Id,
          name,
          image: one.Image,
          running: one.State.Running,
          startedAt: one.State.StartedAt,
          networkMode: host.NetworkMode ?? "",
          pidMode: host.PidMode ?? "",
          ipcMode: host.IpcMode ?? "",
          utsMode: host.UTSMode ?? "",
          usernsMode: host.UsernsMode ?? "",
          privileged: host.Privileged === true,
          capAdd: (host.CapAdd as string[] | null) ?? [],
          devices: (host.Devices?.length ?? 0) + (host.DeviceRequests?.length ?? 0) + (host.DeviceCgroupRules?.length ?? 0),
          securityOpt: (host.SecurityOpt as string[] | null) ?? [],
          mounts: one.Mounts.map((mount) => ({ type: mount.Type ?? "", source: mount.Source ?? "", name: mount.Name ?? "", target: mount.Destination, writable: mount.RW })).sort((a, b) => (a.target < b.target ? -1 : 1)),
          networks: Object.fromEntries(Object.entries(one.NetworkSettings.Networks).map(([network, at]) => [network, { ip: at.IPAddress, names: namesAt(at) }])),
        },
      ];
    }),
    networks: details.flatMap((one): NetworkFacts[] => {
      if (!one) return [];
      const config = (one.IPAM?.Config ?? []) as { Subnet?: string; Gateway?: string }[];
      const at = Object.values((one.Containers ?? {}) as Record<string, { IPv4Address?: string }>);
      return [
        {
          id: one.Id,
          name: one.Name,
          driver: one.Driver,
          scope: one.Scope,
          internal: one.Internal === true,
          ipv6: one.EnableIPv6 === true,
          options: one.Options ?? {},
          subnets: config.flatMap((part) => (part.Subnet ? [part.Subnet] : [])),
          gateways: config.flatMap((part) => (part.Gateway ? [part.Gateway] : [])),
          addresses: at.map((each) => (each.IPv4Address ?? "").split("/")[0] ?? ""),
        },
      ];
    }),
    volumes: (volumes.Volumes ?? []).map((one) => ({ name: one.Name, driver: one.Driver, options: (one.Options as Record<string, string> | null) ?? {} })),
  };
}

/** Public name servers, and a name that is kept for examples. A connection is opened and closed, and nothing is sent. */
const INTERNET = ["1.1.1.1:443", "8.8.8.8:53", "9.9.9.9:443"];
const NAMES = ["example.com"];
/** They may all be closed: being refused shows just as well that somebody is there. */
const PORTS = [80, 443, 2375, 4310];

/** Where Docker puts itself when a network has a gateway and does not say so. */
const firstAddress = (subnet: string): string | null => {
  const four = /^(\d+\.\d+\.\d+)\.(\d+)\//.exec(subnet);
  return four ? `${four[1]}.${Number(four[2]) + 1}` : null;
};

type Seen = Reach & { hostAddress: string | null };
async function reach(docker: Docker, runId: string, network: string, ask: object, extraHosts?: string[]): Promise<Seen | null> {
  try {
    const result = await runContainer(
      {
        scanId: runId,
        image: IMAGES.egressProxy.ref,
        role: "reach",
        entrypoint: ["node", "--disable-warning=ExperimentalWarning", "/proxy/reach.ts"],
        env: { QAPHELA_REACH: JSON.stringify(ask) },
        network,
        extraHosts,
        memoryMb: 128,
        timeoutMs: 30_000,
      },
      docker,
    );
    const line = result.stdout.split("\n").find((one) => one.startsWith("{"));
    return line ? (JSON.parse(line) as Seen) : null;
  } catch (error) {
    console.error("[containment]", error instanceof Error ? error.message : error);
    return null;
  }
}

export interface Asked {
  container: string;
  baseUrl: string;
  /** Carried by the containers of the probes, so that a clean-up finds them. */
  runId: string;
  /** Containers that are Qaphela's own, by the id that Docker gave when it started them. The proxy stands on the target's network. */
  own?: string[];
  now: Date;
}

/** The whole check: what Docker says, the probes, and what Docker says after them. Never throws: what cannot be checked is not contained. */
export async function verifyContainment(docker: Docker, asked: Asked): Promise<Containment> {
  const without = new Set(asked.own ?? []);
  const answer = (found: Pick<Containment, "group" | "names" | "checks" | "fingerprint">): Containment => ({ ok: found.fingerprint !== null && found.checks.every((one) => one.ok), at: asked.now.toISOString(), container: asked.container, ...found });
  try {
    const before = judge(await readFacts(docker, without), asked);
    const group = before.group.map((one) => one.name);
    // A name that two containers of the group answer to says nothing about which one is meant, so it is no name of either.
    const taken = new Map<string, Set<string>>();
    for (const one of before.group) for (const at of Object.values(one.networks)) for (const name of at.names) taken.set(name.toLowerCase(), (taken.get(name.toLowerCase()) ?? new Set()).add(one.name));
    const names = Object.fromEntries([...taken].flatMap(([name, by]) => (by.size === 1 ? [[name, [...by][0] ?? ""]] : [])).sort(([a = ""], [b = ""]) => (a < b ? -1 : 1)));
    // Nothing is started inside the network of something that is not contained by what Docker says already.
    if (before.fingerprint === null || before.checks.some((one) => !one.ok)) return answer({ checks: before.checks, fingerprint: before.fingerprint, group, names });

    const bridge = await docker.getNetwork("bridge").inspect().catch(missing);
    const docker0 = ((bridge?.IPAM?.Config ?? []) as { Gateway?: string }[]).flatMap((one) => (one.Gateway ? [one.Gateway] : []));
    const control = await reach(docker, asked.runId, "bridge", { internet: INTERNET, names: NAMES, ports: PORTS, resolveHost: "host.docker.internal" }, ["host.docker.internal:host-gateway"]);
    const host = [...new Set([...docker0, ...(control?.hostAddress ? [control.hostAddress] : [])])];
    const inside = await Promise.all(
      before.group
        .filter((one) => one.running)
        .map(async (one) => {
          const on = before.networks.filter((net) => one.networks[net.name]);
          const gateway = [...new Set(on.flatMap((net) => [...net.gateways, ...net.subnets.flatMap((subnet) => firstAddress(subnet) ?? [])].filter((ip) => !net.addresses.includes(ip))))];
          return { name: one.name, reach: await reach(docker, asked.runId, `container:${one.id}`, { internet: INTERNET, names: NAMES, host, gateway, ports: PORTS }) };
        }),
    );
    const after = judge(await readFacts(docker, without), asked);
    const same = after.fingerprint === before.fingerprint;
    const last = { id: "same" as const, ok: same, detail: same ? "Docker said the same before and after." : "A container, a network or a volume changed in between. Check again." };
    return answer({ group, names, fingerprint: before.fingerprint, checks: [...before.checks, ...judgeProbes(control, inside), last] });
  } catch (error) {
    console.error("[containment]", error);
    return answer({ group: [], fingerprint: null, checks: [{ id: "container", ok: false, detail: "Docker could not be asked. Start Docker, then check again." }] });
  }
}

/** The way to a target that is a container: the proxy joins its networks, and goes to the address that Docker gives. */
export interface Route {
  networks: string[];
  /** The target's own host, and where it is. */
  host: string;
  ip: string;
  /** The id of the container of the target. */
  container: string;
  /** Every name on those networks, for the test mailbox. */
  names: Record<string, string>;
  /** Nothing from these may use the proxy. The target stands there. */
  subnets: string[];
}

export class RouteError extends Error {}

/** Is this target reached by the name of a container, and not through this computer? */
export const byContainer = (target: { baseUrl: string; containerName?: string | null }): boolean => Boolean(target.containerName) && !isLocalHost(new URL(target.baseUrl).hostname);

/** Null: the target is reached as any other. Throws when its container is not there: the name of a container is never looked up anywhere else. */
export async function routeTo(docker: Docker, target: { baseUrl: string; containerName?: string | null }): Promise<Route | null> {
  if (!byContainer(target)) return null;
  const facts = await readFacts(docker, new Set());
  const found = facts.containers.find((one) => one.name === target.containerName);
  if (!found?.running) throw new RouteError(`The container ${target.containerName} of this target is not running.`);
  const host = new URL(target.baseUrl).hostname.toLowerCase();
  const on = Object.entries(found.networks).filter(([, at]) => at.ip !== "");
  const own = on.find(([, at]) => at.names.some((name) => name.toLowerCase() === host));
  if (!own) throw new RouteError(`${host} is not a name of the container ${found.name} on any of its networks.`);
  const networks = on.map(([name]) => name);
  const names: Record<string, string> = {};
  for (const one of facts.containers) {
    for (const network of networks) {
      const at = one.networks[network];
      if (at?.ip) for (const name of at.names) names[name.toLowerCase()] ??= at.ip;
    }
  }
  return { networks, host, ip: own[1].ip, container: found.id, names: { ...names, [host]: own[1].ip }, subnets: facts.networks.filter((one) => networks.includes(one.name)).flatMap((one) => one.subnets) };
}

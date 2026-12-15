import type Docker from "dockerode";
import { getDocker } from "@/lib/docker/client";
import { IMAGES } from "@/lib/docker/images";
import { type LogSink, type ServiceHandle, startService } from "@/lib/docker/run";
import { egressAllowlist, type Scope } from "@/lib/scope";
import type { ProxyConfig, ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

export const EGRESS_ALIAS = "egress";
export const EGRESS_PORT = 8080;
/** What scanners on the scan network are given as their proxy. */
export const EGRESS_PROXY_URL = `http://${EGRESS_ALIAS}:${EGRESS_PORT}`;

const LOOPBACK = new Set(["localhost", "127.0.0.1", "::1"]);
const DOCKER_HOST = "host.docker.internal";

/**
 * Inside a container, `localhost` is the container itself. A target registered at
 * `localhost:3000` lives on the Docker host, so the proxy is told to send loopback names there.
 * The scanner still asks for `localhost`, so URLs in findings are the ones the user registered.
 */
export function proxyConfigFor(scope: Scope, intrusive = false): ProxyConfig {
  const allow = egressAllowlist(scope);
  const hostMap: Record<string, string> = {};
  for (const origin of allow) {
    if (LOOPBACK.has(origin.host)) hostMap[origin.host] = DOCKER_HOST;
  }
  return { allow, pathPrefixes: scope.pathPrefixes, hostMap, maxRps: MAX_RPS, methods: intrusive ? INTRUSIVE_METHODS : READ_METHODS };
}

/** What a scan may send unless its profile is intrusive: requests that only read (Rule 2). */
export const READ_METHODS = ["GET", "HEAD", "OPTIONS"];
/** An intrusive profile may also POST. No profile may send PUT, DELETE or PATCH (Rule 7). */
export const INTRUSIVE_METHODS = [...READ_METHODS, "POST"];

/**
 * The ceiling on requests per second for a whole scan, enforced by the proxy whatever a tool was
 * told. Each tool is also given its own, lower, rate limit. This is the backstop (Rule 2).
 */
export const MAX_RPS = 150;

export interface EgressProxy {
  proxyUrl: string;
  /** The proxy's address on the scan network, for the raw-TCP relay (testssl.sh is pointed at it). */
  ip: string | null;
  /** Ports on which the proxy relays raw TCP to the one registered origin with that port. */
  relayPorts: number[];
  /** Every request the proxy has allowed or refused so far, in order. */
  entries: ProxyLogEntry[];
  service: ServiceHandle;
}

function parseEntry(line: string): ProxyLogEntry | null {
  if (!line.startsWith("{")) return null;
  try {
    const parsed = JSON.parse(line) as { event?: string };
    return parsed.event === "request" ? (parsed as ProxyLogEntry) : null;
  } catch {
    return null;
  }
}

/**
 * Start the egress proxy for a scan: on the scan network under the name `egress`, and on Docker's
 * default bridge so it (and only it) can reach out. Resolves once the proxy is listening.
 */
export async function startEgressProxy(
  options: { scanId: string; network: string; scope: Scope; intrusive?: boolean; onLog?: LogSink },
  docker?: Docker,
): Promise<EgressProxy> {
  const entries: ProxyLogEntry[] = [];
  const service = await startService(
    {
      scanId: options.scanId,
      image: IMAGES.egressProxy.ref,
      role: "egress-proxy",
      network: options.network,
      aliases: [EGRESS_ALIAS],
      egressNetwork: "bridge",
      extraHosts: [`${DOCKER_HOST}:host-gateway`],
      env: {
        QAPHELA_PROXY_CONFIG: JSON.stringify(proxyConfigFor(options.scope, options.intrusive ?? false)),
        QAPHELA_PROXY_PORT: String(EGRESS_PORT),
      },
      memoryMb: 256,
      onLog: (stream, line) => {
        const entry = stream === "stdout" ? parseEntry(line) : null;
        if (entry) entries.push(entry);
        options.onLog?.(stream, line);
      },
    },
    docker,
  );
  let ip: string | null = null;
  let relayPorts: number[] = [];
  try {
    const line = await service.waitForLine((l) => l.includes('"event":"listening"'), 20_000);
    const listening = JSON.parse(line) as { relays?: number[] };
    relayPorts = Array.isArray(listening.relays) ? listening.relays : [];
    const info = await (docker ?? getDocker()).getContainer(service.id).inspect();
    ip = info.NetworkSettings.Networks[options.network]?.IPAddress || null;
  } catch (error) {
    await service.stop();
    throw error;
  }
  return { proxyUrl: EGRESS_PROXY_URL, ip, relayPorts, entries, service };
}

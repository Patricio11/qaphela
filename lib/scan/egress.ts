import { networkInterfaces } from "node:os";
import { randomUUID } from "node:crypto";
import type Docker from "dockerode";
import type { Route } from "@/lib/containment/verify";
import { getDocker } from "@/lib/docker/client";
import { IMAGES } from "@/lib/docker/images";
import { type LogSink, type ServiceHandle, startService } from "@/lib/docker/run";
import { placeChanges } from "@/lib/engine/source-changes";
import { egressAllowlist, type Scope } from "@/lib/scope";
import type { PortsFacts } from "@/scanner-images/egress-proxy/ports";
import type { ActiveRules, SourceChange } from "@/scanner-images/egress-proxy/guard";
import type { RoleFact } from "@/scanner-images/egress-proxy/roles";
import type { IdentityConfig } from "@/scanner-images/egress-proxy/identity";
import type { HeldChange } from "@/scanner-images/egress-proxy/hold";
import { type WriteAsk, type WriteConfig, WriteRefused, type WriteResult } from "@/scanner-images/egress-proxy/ledger";
import type { ApprovedTemplate, AskAnswer, ProbeAnswer, ProxyCommand, ProxyConfig, ProxyLogEntry, ProxyReply, RecordedExchange } from "@/scanner-images/egress-proxy/proxy";
import type { ChangeLedger } from "@/lib/writes/changes";
import { localNames } from "./local-names";
import type { PaymentFacts, PaymentFlowConfig } from "@/scanner-images/egress-proxy/payment-rules";
import { type LeftToken, type RecoveryConfig, type RecoveryFacts, waitedMinutes } from "@/scanner-images/egress-proxy/recovery-rules";
import type { PrivatePage, SecondStepFacts } from "@/scanner-images/egress-proxy/second-step";
import type { SessionFacts } from "@/scanner-images/egress-proxy/session-check";

export const EGRESS_ALIAS = "egress";
export const EGRESS_PORT = 8080;
/** What scanners on the scan network are given as their proxy. */
export const EGRESS_PROXY_URL = `http://${EGRESS_ALIAS}:${EGRESS_PORT}`;

const LOOPBACK = new Set(["localhost", "127.0.0.1", "::1"]);
const DOCKER_HOST = "host.docker.internal";

/**
 * Adapters of a network that exists only inside this computer, for WSL, containers and virtual machines. No
 * other computer is on it, and a container often cannot ask there at all. A Hyper-V switch that is joined to
 * a real network has another name and is not left out.
 */
const INSIDE = /^(vEthernet \((WSL|Default Switch|nat|DockerNAT)|docker\d|br-[0-9a-f]{12}$|veth[0-9a-f]{7}|virbr|VirtualBox Host-Only|VMware Network Adapter VMnet|vboxnet|vmnet)/i;

/**
 * The network addresses of this computer. The proxy uses them for a target on it only, to tell a
 * service that another machine could reach from one that listens on the loopback address alone. An
 * address that a computer gives itself when no network answers (169.254) is none that others use. IPv6
 * is not asked: a service that listens on such an address alone is not told apart.
 */
export function ownAddresses(found: ReturnType<typeof networkInterfaces> = networkInterfaces()): string[] {
  return Object.entries(found)
    .filter(([name]) => !INSIDE.test(name))
    .flatMap(([, list]) => list ?? [])
    .filter((one) => one.family === "IPv4" && !one.internal && !one.address.startsWith("169.254."))
    .map((one) => one.address);
}

/**
 * Inside a container, `localhost` is the container itself. A target registered at
 * `localhost:3000` lives on the Docker host, so the proxy is told to send loopback names there.
 * The scanner still asks for `localhost`, so URLs in findings are the ones the user registered.
 * `localNames`: other names this computer's hosts file gives to this computer (local-names.ts).
 */
export function proxyConfigFor(scope: Scope, intrusive = false, localNames: string[] = []): ProxyConfig {
  const allow = egressAllowlist(scope);
  const hostMap: Record<string, string> = {};
  for (const origin of allow) {
    if (LOOPBACK.has(origin.host) || localNames.includes(origin.host)) hostMap[origin.host] = DOCKER_HOST;
  }
  return { allow, pathPrefixes: scope.pathPrefixes, hostMap, maxRps: MAX_RPS, methods: intrusive ? INTRUSIVE_METHODS : READ_METHODS, ...(scope.overrideNames?.length ? { overrideNames: scope.overrideNames } : {}) };
}

function recoveryFor(recovery: RecoveryConfig & { earlier?: LeftToken }, origin: string, route: Route | null): NonNullable<ProxyConfig["recovery"]> {
  const beside = route?.names[new URL(recovery.mailbox).hostname.toLowerCase()];
  if (beside) return { ...recovery, origin, mailboxVia: beside };
  return { ...recovery, origin, ...(LOOPBACK.has(new URL(recovery.mailbox).hostname.replace(/^\[|\]$/g, "")) ? { mailboxVia: DOCKER_HOST } : {}) };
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
  /** Requests and answers recorded since this list was last emptied. Not redacted yet: never log them. */
  exchanges: RecordedExchange[];
  /** Names of the scope that mean this computer, beside localhost. */
  localNames: string[];
  /** Level 2: the listeners of the identities send what the profile sends, and not only reads. */
  activeSignedIn: boolean;
  /** Hosts that are reached without a real network in between: those names, and a container. Plain HTTP to them is no finding. */
  nearby: string[];
  /** Set when the target is a container that the proxy reaches on its own network. */
  route: Route | null;
  /** The certificate (not the key) of this scan's own authority, for a tool that checks certificates. */
  ca: string;
  /** Record what goes through from now on, or stop. */
  record(on: boolean): void;
  /** Sign an identity in. Resolves with the address of its own proxy port, or rejects with a sentence that says what to fix. */
  signIn(identity: IdentityConfig): Promise<string>;
  /** Is the identity still signed in? The proxy signs it in again if it can. */
  verify(identityId: string): Promise<boolean>;
  /** What the identity's token says about its role. The token stays in the proxy. */
  tokenRoles(identityId: string): Promise<RoleFact[]>;
  /** Send one GET, as an identity or as nobody, under every rule a tool's request is held to. The answer is never logged. */
  ask(as: string | null, url: string, headers?: Record<string, string>): Promise<AskAnswer>;
  /** As `ask`, with a header a server may believe too much, and with a cache key the proxy adds so no visitor can be given the answer. */
  probe(as: string | null, url: string, headers?: Record<string, string>, key?: string): Promise<ProbeAnswer>;
  /** Sign a signed-in identity in once more and test that session, its end included. No secret comes back. */
  checkSession(identityId: string): Promise<SessionFacts>;
  /** Test the second sign-in step of an identity with two-factor codes. It waits for new codes, so it takes a minute or more. */
  checkSecondStep(identityId: string, pages: PrivatePage[]): Promise<SecondStepFacts>;
  /** Test the recovery of the throwaway account. Rejects where that may not run. No token, message or password comes back. */
  checkRecovery(): Promise<RecoveryFacts>;
  /** Run the payment checks as the buyer. The two secrets of the stand-in (the token for its record and the secret its messages are signed with) go to the proxy on its standard input and nowhere else. Rejects where the checks may not run. */
  checkPayment(secrets: { webhookSecret: string; controlToken: string }): Promise<PaymentFacts>;
  /** Which of these ports of one registered host take a connection, and what the service there says. The proxy opens the connections itself, to that host and no other. */
  checkPorts(host: string, ports: number[]): Promise<PortsFacts>;
  /** Open the raw TCP relays, or close them. They are closed unless a step has opened them. */
  relay(on: boolean): Promise<void>;
  /** For one step, allow only these of the profile's methods. Null: all of the profile's again. */
  methods(only: string[] | null): Promise<void>;
  /** The address of the change port for one approved template, which closes the port of the one before. Null: close it. Resolves when all that was told about its changes is stored. */
  changePort(template: { id: string; sha256: string } | null): Promise<string | null>;
  /** Open or close the write step. Rejects on a target that is not marked disposable. */
  writes(on: boolean): Promise<void>;
  /** Send one change through the canary ledger. Rejects with the reason when it is refused. */
  write(ask: WriteAsk): Promise<WriteResult>;
  /** The owner deletes a record and looks whether it is gone. */
  removeCanary(marker: string): Promise<WriteResult>;
  /** After a crash: take a record on again, to delete it. Rejects when its marker is not read back. False: it is not there any more. */
  adoptCanary(canary: { recipe: string; marker: string; id: string; owner: string }): Promise<boolean>;
  service: ServiceHandle;
}

type ProxyLine = ProxyLogEntry | RecordedExchange | ProxyReply | { event: "listening"; port: number; relays?: number[]; ca: string };

function parseLine(line: string): ProxyLine | null {
  if (!line.startsWith("{")) return null;
  try {
    return JSON.parse(line) as ProxyLine;
  } catch {
    return null;
  }
}

/** Longer than a sign-in can take: the check, the page, the form, its redirects and the check again. */
const REPLY_TIMEOUT_MS = 120_000;
/** Some forty requests, and up to half a minute of waiting for the next two-factor code. */
const SESSION_TIMEOUT_MS = 300_000;
/** Four codes of at most a minute each, and the requests around them. */
const SECOND_STEP_TIMEOUT_MS = 600_000;
/** Some sixty requests, and every message may take twenty seconds to arrive. */
const RECOVERY_TIMEOUT_MS = 600_000;
/** A handful of requests, and up to ten seconds for the provider's message to be taken. */
const PAYMENT_TIMEOUT_MS = 120_000;
/** For each wrong code: two requests, and the entry in the ledger before the second. */
const WRONG_CODE_MS = 5_000;
/** Four times as often as the proxy needs to hear it (hold.ts). */
const ALIVE_MS = 5_000;

/**
 * Start the egress proxy for a scan: on the scan network under the name `egress`, and on Docker's
 * default bridge so it (and only it) can reach out. With a `route` it stands on the networks of the
 * target's container instead, and has no way out itself. Resolves once the proxy is listening.
 */
export async function startEgressProxy(
  options: { scanId: string; network: string; scope: Scope; intrusive?: boolean; /** Level 2: the identities may send what the profile sends. */ activeSignedIn?: boolean; /** Level 3: a person approved changes on a declared test system outside Docker, so the payment checks reach the stand-in by its address. */ outside?: boolean; /** Level 2: what a person added to or took from the addresses that stay shut. */ activeRules?: ActiveRules; /** The per-target deep switch: the scan may fire destructive requests at the owner's own system. The real-world floor still holds. */ activeDeep?: boolean; /** Only for a target marked disposable (lib/targets/disposable.ts). */ writes?: WriteConfig & { origin: string }; /** The same. `earlier`: the token that the last scan left for this one. */ recovery?: RecoveryConfig & { earlier?: LeftToken }; /** The target's origin, for `recovery` and `payment`. */ origin?: string; /** The settings of the payment checks. Only on a target that is a container, with the stand-in on its network. Never a secret. */ payment?: PaymentFlowConfig; /** Routes that the source says change something on a GET. */ sourceChanges?: SourceChange[]; /** Level 2: routes that the source says send something on when a form is sent. */ sourceSends?: SourceChange[]; /** The nuclei templates that a person approved for this scan. Only on a contained target. */ templates?: ApprovedTemplate[]; /** Where every change is saved before it is sent. Without one the proxy sends none. */ changes?: ChangeLedger; /** The way to a target that is a container (lib/containment/verify.ts). */ route?: Route | null; /** The most requests the scan may send to its target (budget.ts). Absent: no limit, as for a run that only tidies up. */ budget?: number; onLog?: LogSink },
  docker?: Docker,
): Promise<EgressProxy> {
  const placed = placeChanges(options.sourceChanges ?? []);
  const sends = options.activeSignedIn && options.intrusive ? (options.sourceSends ?? []) : [];
  // With a second list both go by the command, so that the proxy never holds one without the other.
  const sourceChanges = sends.length > 0 ? [] : placed.inSettings;
  const later = sends.length > 0 ? (placed.later ?? placed.inSettings) : placed.later;
  const { route = null } = options;
  // The name of a container is never looked up in a hosts file.
  const own = route ? [] : await localNames(options.scope.origins.map((origin) => origin.host));
  const base = proxyConfigFor(options.scope, options.intrusive ?? false, own);
  // Where Docker says the stand-in is. Without a route to a container, or without the stand-in on it, the proxy is told nothing of the payment checks.
  const standIn = options.payment && route ? route.names[new URL(options.payment.provider).hostname.toLowerCase()] : undefined;
  // Level 3, a declared test system outside Docker: the stand-in is on this computer or at a private address, as it was entered.
  const standInHost = options.payment ? new URL(options.payment.provider).hostname.toLowerCase().replace(/^\[|\]$/g, "") : "";
  const outsideVia = options.outside && options.payment && !route ? (LOOPBACK.has(standInHost) ? DOCKER_HOST : standInHost) : undefined;
  const payment =
    options.payment && options.origin && standIn !== undefined && standIn !== route?.ip
      ? { ...options.payment, origin: options.origin, providerVia: standIn }
      : options.payment && options.origin && outsideVia
        ? { ...options.payment, origin: options.origin, providerVia: outsideVia, outside: true as const }
        : null;
  if (options.budget !== undefined) base.budget = options.budget;
  if (options.activeSignedIn && options.intrusive) Object.assign(base, { activeSignedIn: true, ...(options.activeRules ? { activeRules: options.activeRules } : {}), ...(options.activeDeep ? { activeDeep: true } : {}) });
  if (route) Object.assign(base, { hostMap: { [route.host]: route.ip }, pinned: [route.host], refuseFrom: route.subnets });
  const entries: ProxyLogEntry[] = [];
  const exchanges: RecordedExchange[] = [];
  const waiting = new Map<string, (reply: ProxyReply) => void>();
  const labels = new Map<string, string>();
  const { changes } = options;
  const answerChange = async (change: HeldChange) => {
    const reason = changes ? await changes.save(change) : "this run keeps no ledger of changes";
    try {
      command({ cmd: "change", id: change.id, ok: reason === null, ...(reason === null ? {} : { reason }) });
    } catch {
      // The proxy has stopped, so it was not sent. The ledger calls it unresolved when the scan ends, because nobody can say so for certain.
    }
  };
  const service = await startService(
    {
      scanId: options.scanId,
      image: IMAGES.egressProxy.ref,
      role: "egress-proxy",
      network: options.network,
      aliases: [EGRESS_ALIAS],
      egressNetworks: route ? route.networks : ["bridge"],
      extraHosts: route ? undefined : [`${DOCKER_HOST}:host-gateway`],
      env: {
        QAPHELA_PROXY_CONFIG: JSON.stringify({ ...base, ...(sourceChanges.length > 0 ? { sourceChanges } : {}), ...(later ? { sourceChangesLater: true } : {}), ...(options.templates?.length ? { templates: options.templates.map(({ id, sha256, posts }) => ({ id, sha256, posts })) } : {}), ...(options.writes ? { writes: options.writes } : {}), ...(options.recovery && options.origin ? { recovery: recoveryFor(options.recovery, options.origin, route) } : {}), ...(payment ? { payment } : {}) } satisfies ProxyConfig),
        QAPHELA_PROXY_PORT: String(EGRESS_PORT),
      },
      memoryMb: 256,
      // Credentials go in on stdin and response bodies come out on stdout. Docker keeps a copy of neither.
      stdin: true,
      unlogged: true,
      onLog: (stream, line) => {
        const parsed = stream === "stdout" ? parseLine(line) : null;
        switch (parsed?.event) {
          case "exchange":
            // Holds a whole response body. It goes to the recorded exchanges, redacted, and never to the step log.
            exchanges.push(parsed);
            return;
          case "change":
            void answerChange(parsed.change);
            return;
          case "change-end":
            changes?.ended(parsed.id, parsed.end);
            return;
          case "change-checked":
            changes?.checked(parsed.id, parsed.check);
            return;
          case "recovery-facts":
          case "payment-facts":
          case "change-port":
          case "written":
            // What was told about its changes is stored first, so that whoever goes on from here finds it.
            void (changes?.settled() ?? Promise.resolve()).then(() => waiting.get(`${parsed.event}:${parsed.id}`)?.(parsed));
            return;
          case "answer":
          case "session-facts":
          case "second-step":
          case "relay":
          case "ports":
          case "methods":
          case "source-changes":
          case "identity":
          case "verified":
          case "token-roles":
            waiting.get(`${parsed.event}:${parsed.id}`)?.(parsed);
            return;
          case "session":
            options.onLog?.("stdout", `${labels.get(parsed.id) ?? "An identity"}: ${parsed.detail}`);
            return;
          case "listening":
            options.onLog?.("stdout", JSON.stringify({ event: parsed.event, port: parsed.port, relays: parsed.relays }));
            return;
          case "request":
            entries.push(parsed);
        }
        options.onLog?.(stream, line);
      },
    },
    docker,
  );
  const command = (value: ProxyCommand) => service.send(JSON.stringify(value));
  let ip: string | null = null;
  let relayPorts: number[] = [];
  let ca = "";
  try {
    const line = await service.waitForLine((l) => l.includes('"event":"listening"'), 20_000);
    const listening = JSON.parse(line) as { relays?: number[]; ca: string };
    ca = listening.ca;
    relayPorts = Array.isArray(listening.relays) ? listening.relays : [];
    const info = await (docker ?? getDocker()).getContainer(service.id).inspect();
    ip = info.NetworkSettings.Networks[options.network]?.IPAddress || null;
  } catch (error) {
    await service.stop();
    throw error;
  }

  const alive = setInterval(() => {
    try {
      command({ cmd: "alive" });
    } catch {
      clearInterval(alive);
    }
  }, ALIVE_MS);
  alive.unref();
  const ask = (key: string, value: ProxyCommand, timeoutMs = REPLY_TIMEOUT_MS) =>
    new Promise<ProxyReply>((resolve, reject) => {
      const timer = setTimeout(() => {
        waiting.delete(key);
        reject(new Error("The egress proxy did not answer in time."));
      }, timeoutMs);
      waiting.set(key, (reply) => {
        clearTimeout(timer);
        waiting.delete(key);
        resolve(reply);
      });
      try {
        command(value);
      } catch (error) {
        clearTimeout(timer);
        waiting.delete(key);
        reject(error as Error);
      }
    });

  // A list that was too long for the settings. Until the proxy has said that it holds every line of it, it opens nothing.
  if (later) {
    try {
      const reply = await ask("source-changes:source-changes", { cmd: "source-changes", changes: later, ...(sends.length > 0 ? { sends } : {}) }, 60_000);
      if (reply.event !== "source-changes" || reply.count !== later.length || reply.sends !== sends.length) throw new Error("The egress proxy did not take the routes of the source that change something, so the scan was not started.");
    } catch (error) {
      clearInterval(alive);
      await service.stop();
      throw error;
    }
  }

  const written = async (id: string, value: ProxyCommand) => {
    const reply = await ask(`written:${id}`, value);
    if (reply.event !== "written") throw new Error("No answer.");
    if (!reply.ok) throw reply.refused ? new WriteRefused(reply.reason) : new Error(reply.reason);
    return reply.result;
  };
  const sent = async (id: string, value: ProxyCommand): Promise<WriteResult> => {
    const result = await written(id, value);
    if (result === null || typeof result === "boolean") throw new Error("No answer.");
    return result;
  };

  return {
    proxyUrl: EGRESS_PROXY_URL,
    ip,
    relayPorts,
    entries,
    exchanges,
    localNames: own,
    activeSignedIn: base.activeSignedIn === true,
    nearby: route ? [route.host] : own,
    route,
    ca,
    service,
    record: (on) => command({ cmd: "record", on }),
    async signIn(identity) {
      labels.set(identity.id, identity.label);
      const reply = await ask(`identity:${identity.id}`, { cmd: "identity", config: identity });
      if (reply.event !== "identity" || !reply.ok) throw new Error(reply.event === "identity" && !reply.ok ? reply.reason : "The sign-in failed.");
      return `http://${EGRESS_ALIAS}:${reply.port}`;
    },
    async verify(identityId) {
      const reply = await ask(`verified:${identityId}`, { cmd: "verify", id: identityId });
      return reply.event === "verified" && reply.ok;
    },
    async tokenRoles(identityId) {
      const reply = await ask(`token-roles:${identityId}`, { cmd: "token-roles", id: identityId });
      return reply.event === "token-roles" ? reply.facts : [];
    },
    async ask(as, url, headers) {
      const id = randomUUID();
      const reply = await ask(`answer:${id}`, { cmd: "ask", id, as, url, ...(headers ? { headers } : {}) });
      if (reply.event !== "answer" || !reply.ok) throw new Error(reply.event === "answer" && !reply.ok ? reply.reason : "No answer.");
      return { status: reply.status, headers: reply.headers, body: reply.body, truncated: reply.truncated };
    },
    async probe(as, url, headers, key) {
      const id = randomUUID();
      const reply = await ask(`answer:${id}`, { cmd: "probe", id, as, url, ...(headers ? { headers } : {}), ...(key ? { key } : {}) });
      if (reply.event !== "answer" || !reply.ok) throw new Error(reply.event === "answer" && !reply.ok ? reply.reason : "No answer.");
      return { status: reply.status, headers: reply.headers, body: reply.body, truncated: reply.truncated, key: reply.key ?? "" };
    },
    async checkSession(identityId) {
      const reply = await ask(`session-facts:${identityId}`, { cmd: "session-check", id: identityId }, SESSION_TIMEOUT_MS);
      if (reply.event !== "session-facts" || !reply.ok) throw new Error(reply.event === "session-facts" && !reply.ok ? reply.reason : "No answer.");
      return reply.facts;
    },
    async checkSecondStep(identityId, pages) {
      const reply = await ask(`second-step:${identityId}`, { cmd: "second-step", id: identityId, pages }, SECOND_STEP_TIMEOUT_MS);
      if (reply.event !== "second-step" || !reply.ok) throw new Error(reply.event === "second-step" && !reply.ok ? reply.reason : "No answer.");
      return reply.facts;
    },
    async checkRecovery() {
      const reply = await ask("recovery-facts:recovery", { cmd: "recovery-check" }, RECOVERY_TIMEOUT_MS + waitedMinutes(options.recovery ?? {}) * 60_000 + (options.recovery?.wrongCodes ?? 0) * WRONG_CODE_MS);
      if (reply.event !== "recovery-facts" || !reply.ok) throw new Error(reply.event === "recovery-facts" && !reply.ok ? reply.reason : "No answer.");
      return reply.facts;
    },
    async checkPayment(secrets) {
      const reply = await ask("payment-facts:payment", { cmd: "payment-check", controlToken: secrets.controlToken, webhookSecret: secrets.webhookSecret }, PAYMENT_TIMEOUT_MS);
      if (reply.event !== "payment-facts" || !reply.ok) throw new Error(reply.event === "payment-facts" && !reply.ok ? reply.reason : "No answer.");
      return reply.facts;
    },
    async checkPorts(host, ports) {
      const id = randomUUID();
      // A closed port answers at once. One that a firewall drops takes the whole wait, a few at a time.
      const reply = await ask(`ports:${id}`, { cmd: "ports", id, host, ports, also: ownAddresses() }, 60_000 + ports.length * 400);
      if (reply.event !== "ports" || !reply.ok) throw new Error(reply.event === "ports" && !reply.ok ? reply.reason : "No answer.");
      return reply.facts;
    },
    async relay(on) {
      await ask("relay:relay", { cmd: "relay", on });
    },
    async methods(only) {
      await ask("methods:methods", { cmd: "methods", only });
    },
    async changePort(template) {
      const reply = await ask("change-port:change-port", { cmd: "change-port", template: template && { id: template.id, sha256: template.sha256 } });
      if (reply.event !== "change-port" || !reply.ok) throw new Error(reply.event === "change-port" && !reply.ok ? reply.reason : "No answer.");
      return reply.port === null ? null : `http://${EGRESS_ALIAS}:${reply.port}`;
    },
    async writes(on) {
      await written("writes", { cmd: "writes", on });
    },
    write(change) {
      const id = randomUUID();
      return sent(id, { cmd: "write", id, ask: change });
    },
    removeCanary(marker) {
      const id = randomUUID();
      return sent(id, { cmd: "canary-remove", id, marker });
    },
    async adoptCanary(canary) {
      const id = randomUUID();
      return (await written(id, { cmd: "canary-adopt", id, canary })) === true;
    },
  };
}

/**
 * The Qaphela egress proxy. This is where Rule 1 (scope is explicit) is enforced.
 *
 * Every scan runs on an internal Docker network with no route out. This proxy is the only exit.
 * It forwards a request only when the host and port are on the allowlist it was started with,
 * and it writes one JSON line to stdout for every request it allowed or refused.
 *
 * It also looks inside TLS (certs.ts): without that, the method, the path and the Host header of an
 * https request could not be checked. And it holds the signed-in identities of a scan (identity.ts),
 * each on its own port, so no scanner is ever given a credential.
 *
 * No dependencies, so the container can run it directly with Node (type stripping) and the unit
 * tests can import the same files. Keep it free of imports from the rest of the codebase and of any
 * TypeScript syntax that needs compiling (enums, namespaces).
 *
 * It never follows a redirect itself: the scanner receives the 3xx and must ask again through
 * the proxy, where the new host is checked like any other.
 */
import { createHmac, randomBytes } from "node:crypto";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import readline from "node:readline";
import { type Duplex, duplexPair, Transform } from "node:stream";
import tls from "node:tls";
import { createScanAuthority, type ScanAuthority } from "./certs.ts";
import { actionLinks, CHANGES_REASON, CookieJar, cookieValue, type IdentityConfig, IdentitySession, type ReceivedResponse, type SentRequest, tokenOnPage, visitorGuardReason } from "./identity.ts";
import { activeMay, activeRefusal, type ActiveRules, openableChange, PREFERENCE_REASON, sendReason, setsPreference, type SourceChange, sourceReason, SUSPECT_REASON, visitorLabel } from "./guard.ts";
import { type ChangeEnd, type ChangeEvent, ChangeGate, changeId, describeBody, type HeldChange, namesOnly } from "./hold.ts";
import { checkPorts, portList, type PortsFacts, privateAddresses } from "./ports.ts";
import { type RoleFact, tokenRoles } from "./roles.ts";
import { CanaryWriter, type WriteAsk, type WriteConfig, WriteLedger, type WriteNote, WriteRefused, type WriteResult } from "./ledger.ts";
import { type CallbackSend, checkPayment, type StandInRecord } from "./payment-check.ts";
import { type PaymentFacts, type PaymentFlowConfig, paymentProblem, secretProblem } from "./payment-rules.ts";
import { checkRecovery, type Mail } from "./recovery-check.ts";
import { type LeftToken, type RecoveryConfig, type RecoveryFacts, recoveryProblem } from "./recovery-rules.ts";
import { type FormToken, isLocalHost, isUpload, withPart } from "./recipes.ts";
import { BODY_LIMIT, bodyRefusal, headerRefusal, queryRefusal, type RouteRefusal, type RouteRules } from "./routing.ts";
import { checkSecondStep, type PrivatePage, type SecondStepFacts } from "./second-step.ts";
import { checkSession, type SessionFacts } from "./session-check.ts";

export interface AllowedOrigin {
  host: string;
  port: number;
}

/** One nuclei template that may change the target, as it was approved. `posts`: does it send POST? */
export interface ApprovedTemplate {
  id: string;
  sha256: string;
  posts: boolean;
}

export interface ProxyConfig {
  /** A person allowed attack requests as the signed-in identities of this target. Without it a signed-in listener only reads. */
  activeSignedIn?: boolean;
  /** The starts of paths that a person added to, or took from, what a signed-in attack request never goes to. */
  activeRules?: ActiveRules;
  /**
   * The per-target deep switch (ROADMAP 6C): the owner accepts the scan firing destructive requests at
   * their own system to test it (delete a record, change a role, a permission, a password). The real-world
   * floor still holds: nothing that moves money, reaches a person or changes another system is ever sent.
   */
  activeDeep?: boolean;
  /** Exact host and port pairs that may be reached. Nothing else is forwarded. */
  allow: AllowedOrigin[];
  /** For plain HTTP the path is visible, so path prefixes are enforced too. Default: everything. */
  pathPrefixes?: string[];
  /**
   * Where an allowed host really lives, as seen from this container. Used to send `localhost` to
   * the Docker host. The scanner still asks for, and the Host header still says, `localhost`.
   */
  hostMap?: Record<string, string>;
  /** Hosts of `hostMap` that are containers, at the address the worker had from Docker. They are as local as localhost. */
  pinned?: string[];
  /** The nuclei templates that a person approved for this one scan. Only for these can a change port be opened. */
  templates?: ApprovedTemplate[];
  /** Networks the target stands on, as "10.1.0.0/16". Nothing from there may use the proxy. */
  refuseFrom?: string[];
  /**
   * A ceiling on forwarded requests (and tunnels opened) per second, whatever the tool asked for.
   * A request over the ceiling waits its turn; it is never dropped. Default: no ceiling.
   */
  maxRps?: number;
  /**
   * How many requests the scan may send to its target, all its steps and identities together. The
   * one over it is refused, and so is every one after it. Sign-ins are not counted, and neither is
   * what reads back or removes a test record: a scan can always tidy up. Default: no limit.
   */
  budget?: number;
  /**
   * A tunnel or relay that carries nothing for this long is closed (default 10 s), and a forwarded
   * request the target does not answer in three times this long gets a 504 from the proxy. Without
   * it, a tool that sends a request the target never answers holds its connection, and stalls the
   * scan, until the target's own timeout.
   */
  idleMs?: number;
  /** A connection to the target that is not open after this long (default 5 s) is dropped and tried once more. */
  connectMs?: number;
  /**
   * The request methods that may be forwarded, upper case. Anything else is refused. This is how a
   * profile that promises to only read is held to it, whatever a tool, or the target's own
   * JavaScript running in the crawler's browser, tries to send. Default: every method.
   */
  methods?: string[];
  /** Headers and fields that decide a method, a path or a site in this application, as a person entered them. Held to the rules like the known ones (routing.ts). */
  overrideNames?: string[];
  /** Routes that the application's own source says change something when they are only opened. Opened by nobody, signed in or not. */
  sourceChanges?: SourceChange[];
  /** The list is too long for the settings and comes by the command `source-changes`. Until it has come, nothing is opened. */
  sourceChangesLater?: boolean;
  /** Level 2: routes whose source sends a message or asks another system when something is sent to them. Told with the same command. */
  sourceSends?: SourceChange[];
  /**
   * Only for a target marked disposable: what the write step may do (ledger.ts). Absent: nothing here
   * ever changes a record. `origin` is the one site it writes to.
   */
  writes?: WriteConfig & { origin: string };
  /**
   * Only for a target marked disposable: the recovery of one throwaway account (recovery-check.ts).
   * `origin` is the target. `mailboxVia`: where the mailbox's host really lives, as `hostMap` does for the target.
   */
  recovery?: RecoveryConfig & { origin: string; mailboxVia?: string; /** The token that an earlier scan left unused in the mailbox. */ earlier?: LeftToken };
  /**
   * Only for a contained target: the payment checks (payment-check.ts). `providerVia`: where Docker says the
   * stand-in provider is, on a network of the target. No secret is here: the token for the stand-in's record
   * comes with the command, on standard input.
   */
  payment?: PaymentFlowConfig & { origin: string; providerVia: string; /** Level 3: a declared test system outside Docker. The stand-in is then on this computer or a private address, and nothing of a container is asked. */ outside?: true };
}

export interface ProxyLogEntry {
  event: "request";
  at: string;
  /** `port`: one connection of the port check to a registered host, on a port that is not the application's own. `login`: sent by the proxy itself to sign an identity in, or to check that it still is. `write`: a change to one of the scan's own records, or a read of one by POST, let through by the ledger. `recovery`: sent by the recovery check, for the throwaway account. `mailbox`: a read of the local test mailbox, which is not the target. `payment`: sent by the payment checks to the target, as the buyer. `provider`: a call of the payment checks to the stand-in provider, which is not the target. */
  kind: "http" | "connect" | "relay" | "port" | "login" | "write" | "recovery" | "mailbox" | "payment" | "provider";
  method: string;
  host: string;
  port: number;
  path?: string;
  decision: "allow" | "deny";
  reason?: string;
  status?: number;
  /** True when the request went to the target over TLS. */
  secure?: boolean;
  /** Why the target's certificate would not be trusted by a browser. The request is still sent: a scan tests the target, it does not trust it. */
  certError?: string;
  /** The label of the signed-in identity the request was made as. Absent: nobody. */
  identity?: string;
  /** For a `write`: what it does, and the id of the record it names. A create names none, and a control read "none". */
  op?: WriteNote["op"];
  record?: string;
  /** The entry in the ledger of changes that was saved before this was sent. */
  change?: string;
  /** The nuclei template it belongs to. Only on the change port. */
  template?: string;
}

/** One request and its answer, as recorded for replay. Never carries the session: the identity is named instead. */
export interface RecordedExchange {
  event: "exchange";
  at: string;
  identity: string | null;
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  status: number;
  responseHeaders: Record<string, string | string[]>;
  /** Text only, cut to a fixed length. Null when the body was not text. */
  body: string | null;
  bodyBytes: number;
  truncated: boolean;
}

export type Decision = { allow: true; upstreamHost: string } | { allow: false; reason: string };

/**
 * On every response the proxy writes itself, so a runner can tell the proxy's answer from the
 * target's: "denied" on a refusal, "unreachable" when the target did not answer.
 */
export const DENIED_HEADER = "x-qaphela-egress";
/**
 * A reason as the answer to the tool shows it. What the source says is in brackets after it, and names
 * files and calls of the source: a crawler reads such a name in an answer as a link and asks the target
 * for it. So the answer keeps the reason and leaves out what stands in the brackets. The log of the proxy
 * holds the whole, and so does a header that our own steps read (`REASON_HEADER`).
 */
export function shownReason(reason: string): string {
  const at = reason.indexOf("its source ");
  const open = at < 0 ? -1 : reason.indexOf(" (", at);
  return open < 0 ? reason : `${reason.slice(0, open)}; the log of the scan says where`;
}

/** Beside `DENIED_HEADER` on a refusal: why, whole, for our own steps. A crawler reads a text for links, and no header of this name. */
export const REASON_HEADER = "x-qaphela-egress-reason";
/** A reason as a header may carry it: one line of plain characters, cut. The log holds it as it is. */
export const headerReason = (reason: string): string => reason.replace(/[^\x20-\x7e]/g, "?").slice(0, 600);

/** Spaces requests out to at most `maxRps` a second. Returns how long the caller must wait, in ms. */
export function createPacer(maxRps: number | undefined, nowMs: () => number = () => performance.now()): () => number {
  if (!maxRps || maxRps <= 0) return () => 0;
  const gap = 1000 / maxRps;
  let next = 0;
  return () => {
    const now = nowMs();
    const slot = Math.max(now, next);
    next = slot + gap;
    return slot - now;
  };
}

/** How a refusal starts in the log once the scan has sent as many requests as it may. */
export const BUDGET_REFUSED = "request budget used up:";

/** The requests a scan may still send. One for every listener and relay of the scan. */
export interface Budget {
  limit: number;
  /** Take one. False: there is none left, and none was taken. */
  take(): boolean;
  /** How many were taken. Never more than the limit. */
  sent(): number;
}

/** Null without a limit. A limit that is no whole number above zero is no limit: a scan is not stopped by a slip of the pen. */
export function createBudget(limit: number | undefined): Budget | null {
  if (limit === undefined || !Number.isInteger(limit) || limit <= 0) return null;
  let sent = 0;
  return {
    limit,
    take: () => sent < limit && ++sent > 0,
    sent: () => sent,
  };
}

function normaliseHost(host: string): string {
  return host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

function pathUnder(prefix: string, path: string): boolean {
  if (prefix === "/" || prefix === "") return true;
  const p = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  return path === p || path.startsWith(p + "/");
}

export function decide(config: ProxyConfig, rawHost: string, port: number, path?: string): Decision {
  const host = normaliseHost(rawHost);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return { allow: false, reason: "invalid port" };
  const allowed = config.allow.some((o) => normaliseHost(o.host) === host && o.port === port);
  if (!allowed) return { allow: false, reason: "host and port not in scope" };
  // When the whole origin is in scope there is no path to check, and a scanner's odd-looking paths
  // (encoded separators, dot segments) are legitimate probes of the target itself.
  const wholeOrigin = !config.pathPrefixes || config.pathPrefixes.length === 0 || config.pathPrefixes.some((p) => p === "/" || p === "");
  if (path !== undefined && !wholeOrigin && config.pathPrefixes) {
    if (/%2f|%5c/i.test(path)) return { allow: false, reason: "encoded path separator" };
    let decoded: string;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      return { allow: false, reason: "malformed path encoding" };
    }
    if (decoded.split(/[\\/]/).includes("..")) return { allow: false, reason: "path traversal" };
    if (!config.pathPrefixes.some((prefix) => pathUnder(prefix, decoded))) {
      return { allow: false, reason: "path not in scope" };
    }
  }
  return { allow: true, upstreamHost: config.hostMap?.[host] ?? host };
}

/** How a refusal for the method starts in the log. The summary counts these apart from scope refusals. */
export const METHOD_REFUSED = "method not allowed on this profile:";

/** The methods of the profile that are also in `only`. Null: no narrower limit. */
export function narrowed(profile: string[] | undefined, only: string[] | null): string[] | undefined {
  if (only === null) return profile;
  return profile ? profile.filter((method) => only.includes(method)) : only;
}

export function methodAllowed(config: ProxyConfig, method: string): boolean {
  return !config.methods || config.methods.includes(method.toUpperCase());
}

/** How a refusal for the Host header starts in the log. */
export const HOST_REFUSED = "host header not in scope:";
/** How a refusal starts in the log when a header, the query or the body names another method, path or site than the request does (routing.ts). */
export const ROUTE_REFUSED = "overrides the request:";
/** How a refusal by the guard starts in the log: an address that looks like it changes something, or ends the session. */
export const GUARD_REFUSED = "not opened:";
/** How a refusal by the canary ledger starts in the log. */
export const WRITE_REFUSED = "change not allowed:";
/** The reason once an identity's session is gone for good. */
export const SESSION_LOST = "the identity's session was lost";

/**
 * The Host header decides which site a shared server answers as, so it is held to the scope like
 * the address is. A registered host passes, on any port. So does a name under `.invalid`, which is
 * reserved (RFC 2606) and can never be anybody's site: a Host header test can use one.
 */
export function hostHeaderAllowed(config: ProxyConfig, header: string | undefined): boolean {
  if (header === undefined) return true;
  const match = /^(\[[0-9a-f:.]+\]|[^:@/\\\s,]+)(?::\d{1,5})?$/i.exec(header.trim());
  if (!match?.[1]) return false;
  const host = normaliseHost(match[1]);
  return host === "invalid" || host.endsWith(".invalid") || config.allow.some((o) => normaliseHost(o.host) === host);
}

/**
 * A host in a forwarded header. Stricter than the Host header: the port has to be registered too, and
 * a name under `.invalid` does not pass. A cache in front of the target does not know this header, so
 * it could keep a page that was made for a test and give it to a visitor. Only a probe, which the
 * proxy itself gave a cache key that nobody else asks for, may name one.
 */
function forwardedHostAllowed(config: ProxyConfig, value: string, probe = false): boolean {
  const match = /^(\[[0-9a-f:.]+\]|[^:@/\\\s,]+)(?::(\d{1,5}))?$/i.exec(value);
  if (!match?.[1]) return false;
  const host = normaliseHost(match[1]);
  if (probe && host.endsWith(".invalid")) return true;
  return config.allow.some((o) => normaliseHost(o.host) === host && (match[2] === undefined || o.port === Number(match[2])));
}

/** What a second method, path or site in a request is held to: what the request line is held to. `guard`: why a scan would not open a path. */
function routeRules(config: ProxyConfig, target: { secure: boolean; host: string; port: number; probe?: boolean }, guard: (path: string) => string | null = () => null): RouteRules {
  const rules: RouteRules = {
    method: (method) => methodAllowed(config, method),
    host: (host) => forwardedHostAllowed(config, host, target.probe),
    scheme: target.secure ? "https" : "http",
    port: target.port,
    own: config.overrideNames,
    probe: target.probe,
    path: (path) => {
      const address = decide(config, target.host, target.port, path.split(/[?#]/)[0]);
      return address.allow ? (guard(path) ?? queryRefusal(path, rules)?.reason ?? null) : address.reason;
    },
  };
  return rules;
}

const routeReason = ({ reason, detail }: RouteRefusal) => `${ROUTE_REFUSED} ${reason}: ${detail}`;

/** Close both ends of a piped pair once neither has carried a byte for `idleMs`. */
function closeWhenIdle(a: Duplex & { setTimeout?: (ms: number, cb: () => void) => unknown }, b: net.Socket, idleMs: number): void {
  let timer: NodeJS.Timeout;
  const close = () => {
    a.destroy();
    b.destroy();
  };
  const touch = () => {
    clearTimeout(timer);
    timer = setTimeout(close, idleMs);
  };
  a.on("data", touch);
  b.on("data", touch);
  a.on("close", () => clearTimeout(timer));
  b.on("close", () => clearTimeout(timer));
  touch();
}

const READ_ONLY = new Set(["GET", "HEAD", "OPTIONS"]);
const RECORD_BODY = 16 * 1024;
const RECORD_LIMIT = 500;
const PAGE_LIMIT = 2 * 1024 * 1024;
const LEARNED_LIMIT = 5000;
/** With other parameter values: `?doc=mine` and `?doc=shared` can be different records. */
const RECORD_PER_ROUTE = 3;

/** Headers that belong to one hop and must not be forwarded. */
const HOP_HEADERS = new Set([
  "proxy-connection",
  "proxy-authorization",
  "proxy-authenticate",
  "connection",
  "keep-alive",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

function forwardHeaders(headers: http.IncomingHttpHeaders): http.OutgoingHttpHeaders {
  const out: http.OutgoingHttpHeaders = {};
  for (const [name, value] of Object.entries(headers)) {
    if (value !== undefined && !HOP_HEADERS.has(name.toLowerCase())) out[name] = value;
  }
  return out;
}

interface Target {
  secure: boolean;
  host: string;
  port: number;
  /** Path and query, as they go on the request line. */
  path: string;
  /** One of our own header checks. Only `probe` sets it, and only after it added a cache key. */
  probe?: boolean;
  /** Read by the proxy itself, for a form token: never recorded. */
  unseen?: boolean;
  /** The ledger reading a test record back. Only the ledger's door sets it. It takes nothing from the budget. */
  own?: boolean;
  /** A change that the ledger let through. Only `change` sets it: nothing that arrives on a socket can. */
  write?: WriteNote & { id: string; method: string; hide?: string[] };
}

const originOf = (t: Target) => {
  const host = t.host.includes(":") ? `[${t.host}]` : t.host;
  return `${t.secure ? "https" : "http"}://${host}${t.port === (t.secure ? 443 : 80) ? "" : `:${t.port}`}`;
};

/** Reused connections to the target. The certificate is recorded, not enforced. */
const plainAgent = new http.Agent({ keepAlive: true });
const secureAgent = new https.Agent({ keepAlive: true, rejectUnauthorized: false });

function certErrorOf(res: http.IncomingMessage): string | undefined {
  const socket = res.socket as tls.TLSSocket;
  return socket.encrypted && !socket.authorized ? String(socket.authorizationError ?? "not trusted") : undefined;
}

const strictAgent = new https.Agent({ keepAlive: true });

/** Where a self-signed certificate is normal, and a session can be sent all the same. */
const LOCAL = new Set(["localhost", "127.0.0.1", "::1", "host.docker.internal"]);
/** The computer Docker runs on. The worker maps a name here only when that computer's own hosts file does. */
const DOCKER_HOST = "host.docker.internal";
const isHere = (host: string, upstreamHost: string, config: ProxyConfig) => LOCAL.has(host) || upstreamHost === DOCKER_HOST || config.pinned?.includes(host) === true;

/** Closes every connection that comes from the target's own networks, before a byte of it is read. */
export function keepOut(server: net.Server, subnets: string[] = []): void {
  if (subnets.length === 0) return;
  const refused = new net.BlockList();
  for (const subnet of subnets) {
    const [address = "", bits = ""] = subnet.split("/");
    if (net.isIPv4(address)) refused.addSubnet(address, Number(bits), "ipv4");
    else refused.addSubnet(address, Number(bits), "ipv6");
  }
  server.prependListener("connection", (socket: net.Socket) => {
    const from = (socket.remoteAddress ?? "").replace(/^::ffff:/, "");
    if (!net.isIP(from) || refused.check(from, net.isIPv4(from) ? "ipv4" : "ipv6")) socket.destroy();
  });
}

/** Was the connection of this request ever open? If not, the target cannot have received it. */
function connectionOpened(request: http.ClientRequest): () => boolean {
  let open = false;
  request.once("socket", (socket) => {
    if (!socket.connecting) open = true;
    else socket.once("connect", () => (open = true));
  });
  return () => open;
}

function openUpstream(target: Target, upstreamHost: string, method: string, headers: http.OutgoingHttpHeaders, signedIn: boolean, config: ProxyConfig): http.ClientRequest {
  const options = { host: upstreamHost, port: target.port, method, path: target.path, headers };
  if (!target.secure) return http.request({ ...options, agent: plainAgent });
  // The name asked for in the handshake is the registered host, never one a tool chose.
  return https.request({ ...options, agent: signedIn && !isHere(target.host, upstreamHost, config) ? strictAgent : secureAgent, ...(net.isIP(target.host) ? {} : { servername: target.host }) });
}

const CONNECT_MS = 5_000;

/**
 * Drop a request whose connection is not open in time. A request's own timeout starts counting only
 * once it is connected, so a firewall (or Docker's host gateway) that swallows the first packet
 * would otherwise hold it for minutes. Nothing has been sent by then, so asking again is safe.
 */
function limitConnect(request: http.ClientRequest, ms: number, onStall: () => void): void {
  request.once("socket", (socket) => {
    if (!socket.connecting) return;
    const timer = setTimeout(() => {
      onStall();
      request.destroy(new Error("no connection in time"));
    }, ms);
    const clear = () => clearTimeout(timer);
    socket.once("connect", clear);
    socket.once("close", clear);
  });
}

export interface ProxyExtras {
  /** Everything through this listener is sent as this identity. Absent: as nobody. */
  session?: IdentitySession;
  /** Receives exchanges while it returns a function. */
  recorder?: () => ((exchange: RecordedExchange) => void) | null;
  /** The scan's certificate authority. Made on first use when absent. */
  authority?: ScanAuthority;
  /** Addresses whose link said it deletes or signs out, with what it said. One map for every listener of a scan. */
  learned?: Map<string, string>;
  /** One pacer for every listener of a scan, so the ceiling is the scan's and not each port's. */
  pace?: () => number;
  /** One budget for every listener of a scan. Absent: the one of the configuration, for this listener alone. */
  budget?: Budget | null;
  /** Where a change waits until its entry is saved. Absent: no change leaves this listener. */
  gate?: ChangeGate;
  /** This listener is the change port of one template. Every request through it is a change, a GET as well. */
  template?: Pick<ApprovedTemplate, "id" | "sha256">;
}

/** What the worker's own checks get back for one request. The body is text, cut to a length, without the session's secrets. */
export interface AskAnswer {
  status: number;
  headers: Record<string, string | string[]>;
  body: string;
  truncated: boolean;
}

export interface EgressServer extends http.Server {
  /** Send one GET from inside the proxy. It takes the same road as a tool's request, so every rule applies to it. */
  /** `own`: the ledger reading a test record back, which takes nothing from the budget. No command of the worker can set it. */
  ask(url: string, headers?: Record<string, string>, own?: boolean): Promise<AskAnswer>;
  /**
   * Send one GET with a header that a server may believe too much. The proxy adds a cache key to the
   * address, so that no cache can give the answer to a visitor. Pass a key back to ask for the same
   * cached page again; one that this proxy did not make is refused.
   */
  probe(url: string, headers?: Record<string, string>, key?: string): Promise<ProbeAnswer>;
  /** Send one change that the ledger has judged. Only the write step (ledger.ts) calls it. Scope, headers, query and body are checked here once more. */
  change(method: string, url: string, headers: Record<string, string>, body: string | undefined, about: WriteNote, token?: FormToken): Promise<AskAnswer>;
  /** Is the identity of this listener signed in? False for nobody. */
  alive(): Promise<boolean>;
}

export type ProbeAnswer = AskAnswer & { key: string };
/** The name of the cache key in the address. */
export const CACHE_KEY = "qaphela";
/** The headers a probe may set. Each still has to pass the rules: a host is registered or ends in `.invalid`, a path is in scope. */
const PROBE_HEADERS = new Set(["host", "x-forwarded-host", "x-host", "forwarded", "x-forwarded-proto", "x-forwarded-for", "x-original-url", "x-rewrite-url", "origin", "referer"]);

const ASK_BODY = 256 * 1024;
/** Headers a check may set. Who is asking, and which site, are never among them. */
const ASK_HEADER = /^(accept|x-(?!forwarded|real-ip|original|rewrite|host|http-method|qaphela)[a-z0-9-]{1,60})$/i;

const isText = (type: string) => /^(text\/|application\/(json|xml|javascript|x-javascript|xhtml|[a-z.+-]*\+(json|xml)))/i.test(type);

export function createEgressProxy(
  config: ProxyConfig,
  log: (entry: ProxyLogEntry) => void,
  now: () => Date = () => new Date(),
  extras: ProxyExtras = {},
): EgressServer {
  const idleMs = config.idleMs ?? 10_000;
  const { session, template } = extras;
  /** May it go without an entry in the ledger? On a change port nothing may: there a GET writes as well as a POST. */
  const onlyReads = (method: string) => !template && READ_ONLY.has(method.toUpperCase());
  const learned = extras.learned ?? new Map<string, string>();
  const pace = extras.pace ?? createPacer(config.maxRps);
  const budget = extras.budget === undefined ? createBudget(config.budget) : extras.budget;
  const paced = (run: () => void) => {
    const wait = pace();
    if (wait <= 0) run();
    else setTimeout(run, wait);
  };
  let authority = extras.authority;
  const recorded = new Map<string, Set<string>>();
  let recordings = 0;

  /** Check one request against the profile and the scope, then forward it. The one way out for every request, plain or from inside a tunnel. */
  const handle = (target: Target, req: http.IncomingMessage, res: http.ServerResponse) => {
    const method = req.method ?? "GET";
    /** Its entry in the ledger of changes. One that only reads has none. */
    const entry = target.write?.id ?? changeId();
    const base = {
      event: "request" as const,
      at: now().toISOString(),
      kind: target.write ? ("write" as const) : ("http" as const),
      method,
      host: target.host,
      port: target.port,
      path: target.path,
      ...(target.secure ? { secure: true } : {}),
      ...(session ? { identity: session.config.label } : {}),
      ...(target.write ? { op: target.write.op, ...(target.write.record === undefined ? {} : { record: target.write.record }) } : {}),
      ...(target.write || !onlyReads(method) ? { change: entry } : {}),
      ...(template ? { template: template.id } : {}),
    };
    const guard = (path: string): string | null => {
      if (target.write) return session?.guardWrite(path) ?? null;
      // Level 2: signed in, more than a read goes only where the name of the address does not say that it pays, messages or changes an account.
      if (config.sourceChangesLater) return "the routes of its source that change something have not been told yet";
      if (session && !onlyReads(method)) {
        const deep = config.activeDeep === true;
        const never = activeRefusal(path, config.activeRules, deep);
        if (never) return never;
        // What a form does when it is sent is known from the source alone, whatever its address is called.
        const sends = activeMay(path, config.activeRules) ? null : sendReason(config.sourceSends ?? [], path);
        if (sends) return sends;
        // Signing out ends the scan's own session, and a destructive change stays shut unless the deep
        // switch is on and the change is one of the owner's own system (never money or a person).
        const change = session.guard(path);
        if (change && !(change === CHANGES_REASON && deep && openableChange(path))) return change;
        return sourceReason(config.sourceChanges ?? [], path);
      }
      const source = sourceReason(config.sourceChanges ?? [], path);
      if (source) return source;
      const said = learned.get(originOf(target) + path);
      // An address that forgot to ask who is calling works for a visitor too, so what its link says counts for both.
      const usual = (session ? session.guard(path) : visitorGuardReason(path)) ?? (said !== undefined && (session || visitorLabel(said)) ? `its link says "${said}"` : null);
      // Signed in, an address that sets a language or a preference is left for the session check: some applications end the session on it, in the middle of a scan.
      if (usual || !session || target.write || !onlyReads(method)) return usual;
      return setsPreference(path) ? PREFERENCE_REASON : session.suspected(path) ? SUSPECT_REASON : null;
    };
    const guarded = guard(target.path);
    const address = decide(config, target.host, target.port, target.path.split("?")[0]);
    const decision: Decision = !address.allow
      ? address
      : !(target.write ? target.write.method === method : methodAllowed(config, method))
      ? { allow: false, reason: `${METHOD_REFUSED} ${method.toUpperCase()}` }
      : !hostHeaderAllowed(config, req.headers.host)
        ? { allow: false, reason: `${HOST_REFUSED} ${(req.headers.host ?? "").slice(0, 120)}` }
        : session?.state === "lost"
          ? { allow: false, reason: SESSION_LOST }
          : guarded
            ? { allow: false, reason: `${GUARD_REFUSED} ${guarded}` }
            : address;

    const refuse = (reason: string, shown = reason) => {
      log({ ...base, decision: "deny", reason });
      req.resume();
      res.writeHead(403, { "content-type": "text/plain", [DENIED_HEADER]: "denied", [REASON_HEADER]: headerReason(shown) }).end(`Qaphela egress proxy: refused (${shownReason(shown)})`);
    };
    // The tool is told what was refused and not what it had asked for: a check that looks for its own text in the answer would find it.
    const refuseRoute = (refusal: RouteRefusal) => refuse(routeReason(refusal), `${ROUTE_REFUSED} ${refusal.reason}`);
    // Held for nothing but its name, so the session check may open it: everything else that keeps an address shut was asked first.
    if (!decision.allow && guarded === PREFERENCE_REASON && decision.reason === `${GUARD_REFUSED} ${guarded}` && method === "GET") session?.noteGet(target.path, "held");
    if (!decision.allow) return refuse(decision.reason);

    const upstreamHost = decision.upstreamHost;
    const headers = forwardHeaders(req.headers);
    // Some tools have to be given the usual port in writing. A browser leaves it out, so the target is asked as by a browser.
    if (typeof headers.host === "string") headers.host = headers.host.replace(target.secure ? /:443$/ : /:80$/, "");
    const toolHeaders = { ...headers };
    session?.apply(headers);
    // Judged as they will be sent, the session's own headers included.
    const rules = target.write
      ? { ...routeRules({ ...config, methods: [target.write.method] }, target, guard), path: () => "a change names one address only", ...(target.write.mutation ? { judgedMutation: true } : {}) }
      : routeRules(config, target, guard);
    const rerouted = queryRefusal(target.path, rules) ?? headerRefusal(headers, rules);
    if (rerouted) return refuseRoute(rerouted);
    // The links on a page are read here, so it has to come uncompressed.
    if (session || method === "GET") headers["accept-encoding"] = "identity";

    // A few recordings per method, path, parameter names and custom headers: the route is replayed, not each visit.
    const record = target.write || target.unseen ? null : (extras.recorder?.() ?? null);
    const [pathname = "", search = ""] = target.path.split("?");
    const key = `${method} ${pathname}?${[...new Set(new URLSearchParams(search).keys())].sort().join("&")} ${Object.keys(toolHeaders).filter((name) => /^x-/i.test(name)).sort().join()}`;
    const before = recorded.get(key);
    const recording = record !== null && recordings < RECORD_LIMIT && (before?.size ?? 0) < RECORD_PER_ROUTE && !before?.has(search);
    if (recording) {
      recorded.set(key, (before ?? new Set<string>()).add(search));
      recordings++;
      headers["accept-encoding"] = "identity"; // a body that can be read back
    }

    const hasBody = req.headers["content-length"] !== undefined || req.headers["transfer-encoding"] !== undefined;
    const repeatable = onlyReads(method) && !hasBody;
    /** Told to the ledger once, whatever happens first. Without a change there is nobody to tell. */
    const ended = (end: ChangeEnd) => extras.gate?.ended(entry, end);
    const send = (retried: boolean, body?: Buffer) => {
      let upstream: http.ClientRequest;
      try {
        upstream = openUpstream(target, upstreamHost, method, headers, session !== undefined, config);
      } catch (error) {
        // A request line Node will not write, e.g. a raw control character in the path.
        log({ ...base, decision: "deny", reason: `cannot be sent: ${error instanceof Error ? error.message : "invalid request"}` });
        ended({ outcome: "not_sent", reason: "the request cannot be sent" });
        req.resume();
        res.writeHead(400, { "content-type": "text/plain", [DENIED_HEADER]: "denied" }).end("Qaphela egress proxy: this request cannot be sent");
        return;
      }
      let timedOut = false;
      let stalled = false;
      limitConnect(upstream, config.connectMs ?? CONNECT_MS, () => (stalled = true));
      const opened = connectionOpened(upstream);
      upstream.on("close", () => ended({ outcome: "lost", reason: "the connection ended without an answer" }));
      upstream.on("response", (upstreamRes) => {
        const status = upstreamRes.statusCode ?? 0;
        ended({ outcome: "answered", status });
        const certError = certErrorOf(upstreamRes);
        log({ ...base, decision: "allow", status, ...(certError ? { certError } : {}) });
        const answer = forwardHeaders(upstreamRes.headers);
        if (session) {
          if (method === "GET" && !target.write) session.sawGet(target.path, upstreamRes.headers["set-cookie"]);
          const masked = session.absorb(upstreamRes.headers["set-cookie"]);
          if (masked) answer["set-cookie"] = masked;
          session.noteStatus(status);
        }
        // Over https, HSTS from the target would stick in a crawler's browser. Harmless, and evidence, so it is left alone.
        const page = /^text\/html/i.test(String(upstreamRes.headers["content-type"] ?? "")) && method !== "HEAD";
        if (page) {
          // Read before the tool does: a crawler opens a link as soon as it has the page.
          readPage(upstreamRes, res, status, answer, (html) => {
            for (const [path, label] of actionLinks(html, originOf(target) + target.path)) {
              const key = originOf(target) + path;
              // One address can have two links. The label that counts for a visitor as well is the one to keep.
              if (learned.size < LEARNED_LIMIT && (visitorLabel(label) || (session && !learned.has(key)))) learned.set(key, label);
            }
          });
        } else {
          res.writeHead(status || 502, answer);
          upstreamRes.pipe(res);
        }
        if (recording && record) collect(upstreamRes, (body, bytes, truncated) => record(exchange(body, bytes, truncated)));

        const exchange = (body: string | null, bodyBytes: number, truncated: boolean): RecordedExchange => {
          const strike = (text: string) => (session?.secrets() ?? []).reduce((out, secret) => out.split(secret).join("****"), text);
          const plain = (from: http.OutgoingHttpHeaders) =>
            Object.fromEntries(Object.entries(from).map(([name, value]) => [name, Array.isArray(value) ? value.map(strike) : strike(String(value ?? ""))]));
          return {
            event: "exchange",
            at: base.at,
            identity: session?.config.id ?? null,
            method,
            url: strike(originOf(target) + target.path),
            requestHeaders: plain(toolHeaders) as Record<string, string>,
            status,
            responseHeaders: plain(answer),
            body: body === null ? null : strike(body),
            bodyBytes,
            truncated,
          };
        };
      });
      upstream.setTimeout(idleMs * 3, () => {
        timedOut = true;
        upstream.destroy(new Error("no answer in time"));
      });
      upstream.on("error", (error) => {
        // The target may close a kept connection just as it is reused. That is not an answer; ask once more.
        if ((upstream.reusedSocket || stalled) && repeatable && !retried && !timedOut && !res.headersSent && !res.destroyed) {
          send(true);
          return;
        }
        timedOut ||= stalled;
        ended(opened() ? { outcome: "lost", reason: timedOut ? "the time ran out" : error.message } : { outcome: "not_sent", reason: `no connection was opened: ${error.message}` });
        // "timeout" is its own word in the log: a slow answer is not the same as a target that is down.
        if (!res.headersSent) log({ ...base, decision: "allow", status: timedOut ? 504 : 502, reason: `${timedOut ? "upstream timeout" : "upstream error"}: ${error.message}` });
        // The target does not speak TLS on this port. A tool that tried https first must see a broken
        // connection, as it would without a proxy, or it takes our 502 for an https site and never tries http.
        if (target.secure && (error as NodeJS.ErrnoException).code === "EPROTO" && !res.headersSent) {
          req.socket.destroy();
          return;
        }
        if (!res.headersSent) res.writeHead(timedOut ? 504 : 502, { "content-type": "text/plain", [DENIED_HEADER]: timedOut ? "timeout" : "unreachable" });
        res.end(timedOut ? "Qaphela egress proxy: upstream did not answer in time" : "Qaphela egress proxy: upstream unreachable");
      });
      res.once("close", () => {
        if (!res.writableFinished) upstream.destroy();
      });
      upstream.end(body);
    };
    /** The last point before the target. A change waits here until its entry is saved. */
    const leave = (body?: Buffer) => {
      // Checked last, so that a request the proxy refuses for what it is takes nothing. What reads a test record back or removes it is free:
      // a scan that has used its budget up can still tidy up. Making a record, or changing one, is a test like any other.
      const free = target.unseen === true || target.own === true || (target.write !== undefined && (target.write.cleanup === true || target.write.op === "read" || target.write.op === "delete"));
      if (budget && !free && !budget.take()) return refuse(`${BUDGET_REFUSED} ${budget.limit} were sent`, BUDGET_REFUSED.slice(0, -1));
      paced(() => {
        const { write } = target;
        if (!write && onlyReads(method)) return send(false, body);
        if (!extras.gate) return refuse(`${WRITE_REFUSED} there is no ledger to write it down in`);
        const text = (write?.hide ?? []).reduce((out, secret) => (secret === "" ? out : out.split(secret).join("****")), body?.toString("utf8") ?? "");
        const held: HeldChange = {
          id: entry,
          kind: write ? "write" : template ? "template" : "scan",
          ...(template && !write ? { template: { id: template.id, sha256: template.sha256 } } : {}),
          op: write?.op ?? "probe",
          method,
          url: originOf(target) + target.path,
          ...(session ? { identity: session.config.label } : {}),
          ...(write?.marker === undefined ? {} : { marker: write.marker }),
          ...(write?.record === undefined ? {} : { record: write.record }),
          ...(write?.cleanup ? { cleanup: true } : {}),
          ...describeBody(text),
        };
        extras.gate.hold(held).then(
          () => {
            if (res.destroyed) return ended({ outcome: "not_sent", reason: "nobody waited for it any more" });
            send(false, body);
          },
          (error: unknown) => refuse(`${WRITE_REFUSED} ${error instanceof Error ? error.message : "it could not be written down"}`),
        );
      });
    };
    if (!hasBody) {
      req.resume();
      leave();
      return;
    }
    // Read to its end before anything is sent: a body can name another method, and half a request cannot be taken back.
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size <= BODY_LIMIT) chunks.push(chunk);
      else chunks.length = 0;
    });
    req.on("end", () => {
      if (size > BODY_LIMIT) return refuseRoute({ reason: "the body is too long to be checked", detail: `${size} bytes` });
      const body = Buffer.concat(chunks);
      const refused = bodyRefusal(body, req.headers["content-encoding"], rules);
      if (refused) return refuseRoute(refused);
      headers["content-length"] = body.length;
      leave(body);
    });
  };

  const server = http.createServer((req, res) => {
    let url: URL;
    try {
      url = new URL(req.url ?? "");
    } catch {
      // Not a proxy request (no absolute URL). Only the readiness probe is answered.
      if (req.url === "/__qaphela/ready") {
        res.writeHead(200, { "content-type": "text/plain" }).end("ready");
      } else {
        res.writeHead(400, { "content-type": "text/plain" }).end("Qaphela egress proxy: absolute URL required");
      }
      return;
    }
    const target: Target = { secure: false, host: url.hostname, port: url.port ? Number(url.port) : 80, path: url.pathname + url.search };
    const refused = url.protocol !== "http:" ? "only http is proxied in plain form" : url.username !== "" || url.password !== "" ? "URL carries credentials" : null;
    if (refused) {
      log({ event: "request", at: now().toISOString(), kind: "http", method: req.method ?? "GET", host: target.host, port: target.port, path: target.path, decision: "deny", reason: refused });
      req.resume();
      res.writeHead(403, { "content-type": "text/plain", [DENIED_HEADER]: "denied" }).end(`Qaphela egress proxy: refused (${refused})`);
      return;
    }
    handle(target, req, res);
  });

  // What comes out of a tunnel, decrypted or plain, is parsed as HTTP here and checked like any other request.
  const tunnels = new WeakMap<object, { secure: boolean; host: string; port: number; probe?: boolean; unseen?: boolean; own?: boolean; write?: Target["write"] }>();
  const inside = http.createServer((req, res) => {
    const tunnel = tunnels.get(req.socket);
    const path = req.url ?? "/";
    if (!tunnel || (!path.startsWith("/") && path !== "*")) {
      // An absolute URL inside a tunnel asks the target to be a proxy itself, to somewhere we would not see.
      if (tunnel) log({ event: "request", at: now().toISOString(), kind: "connect", method: req.method ?? "GET", host: tunnel.host, port: tunnel.port, decision: "deny", reason: "absolute URL inside a tunnel" });
      req.resume();
      res.writeHead(403, { "content-type": "text/plain", [DENIED_HEADER]: "denied" }).end("Qaphela egress proxy: refused (absolute URL inside a tunnel)");
      return;
    }
    handle({ ...tunnel, path }, req, res);
  });
  inside.keepAliveTimeout = idleMs;
  // Longer than the wait for a slow target, so the 504 reaches the tool.
  inside.setTimeout(idleMs * 4);
  server.on("close", () => inside.close());

  server.on("connect", (req: http.IncomingMessage, client: net.Socket, head: Buffer) => {
    const asked = req.url ?? "";
    const split = asked.lastIndexOf(":");
    const host = split > 0 ? asked.slice(0, split) : asked;
    const port = split > 0 ? Number(asked.slice(split + 1)) : NaN;
    const base = { event: "request" as const, at: now().toISOString(), kind: "connect" as const, method: "CONNECT", host, port };
    const decision = decide(config, host, port);
    client.on("error", () => {});

    if (!decision.allow) {
      log({ ...base, decision: "deny", reason: decision.reason });
      client.end(`HTTP/1.1 403 Forbidden\r\n${DENIED_HEADER}: denied\r\ncontent-length: 0\r\n\r\n`);
      return;
    }

    // A client has to ignore a length here (RFC 9110, 9.3.6). The raw sender of nuclei does not: without one it waits for a body until the tunnel closes, and sends nothing.
    client.write("HTTP/1.1 200 Connection Established\r\ncontent-length: 0\r\n\r\n");
    const name = normaliseHost(host);
    client.setTimeout(idleMs, () => client.destroy());
    // The first byte says what the tunnel carries: 0x16 opens a TLS handshake, a letter opens an HTTP request. Nothing else goes out.
    const begin = (first: Buffer) => {
      client.setTimeout(0);
      client.pause();
      client.unshift(first);
      const opening = first[0] ?? 0;
      if (opening === 0x16) {
        authority ??= createScanAuthority(now());
        const secure = new tls.TLSSocket(client, { isServer: true, secureContext: authority.contextFor(name), ALPNProtocols: ["http/1.1"] });
        let open = false;
        secure.once("secure", () => (open = true));
        secure.on("error", (error) => {
          // Before the handshake ends, this is most often a tool that checks certificates and was not given the scan's authority.
          if (!open) log({ ...base, decision: "deny", reason: `TLS with the tool failed: ${error.message.slice(0, 160)}` });
          client.destroy();
        });
        tunnels.set(secure, { secure: true, host: name, port });
        inside.emit("connection", secure);
      } else if (/[A-Za-z]/.test(String.fromCharCode(opening))) {
        tunnels.set(client, { secure: false, host: name, port });
        inside.emit("connection", client);
        client.resume();
      } else {
        log({ ...base, decision: "deny", reason: "the tunnel carries neither TLS nor HTTP" });
        client.destroy();
      }
    };
    if (head.length > 0) begin(head);
    else client.once("data", begin);
  });

  /** `unseen`: read by the proxy itself, for a form token. Not recorded, and handed back as it came. */
  const question = (raw: string, headers: Record<string, string>, probing = false, write?: NonNullable<Target["write"]> & { body?: string }, unseen = false, own = false): Promise<AskAnswer> =>
    new Promise((resolve, reject) => {
      const url = new URL(raw);
      const secure = url.protocol === "https:";
      if (!secure && url.protocol !== "http:") throw new Error("Only http and https can be asked.");
      const [client, serverSide] = duplexPair();
      tunnels.set(serverSide, { secure, host: normaliseHost(url.hostname), port: Number(url.port || (secure ? 443 : 80)), ...(probing ? { probe: true } : {}), ...(write ? { write: { id: write.id, method: write.method, op: write.op, record: write.record, mutation: write.mutation, marker: write.marker, cleanup: write.cleanup, hide: write.hide } } : {}), ...(unseen ? { unseen } : {}), ...(own ? { own } : {}) });
      inside.emit("connection", serverSide);
      // A body with a file holds one character for each byte.
      const bytes = write?.body === undefined ? undefined : Buffer.from(write.body, isUpload(headers["content-type"]) ? "latin1" : "utf8");
      const request = http.request({
        createConnection: () => client as net.Socket,
        method: write?.method ?? "GET",
        path: url.pathname + url.search,
        headers: { accept: "*/*", "user-agent": "Qaphela", "accept-encoding": "identity", host: url.host, ...headers, ...(bytes === undefined ? {} : { "content-length": bytes.length }), connection: "close" },
      });
      request.on("error", reject);
      request.on("response", (res) => {
        const kind = String(res.headers["content-type"] ?? "text/plain");
        // Many servers know no type for a log and send it as bytes. Its text is read all the same, so that its form can be judged.
        const text = (isText(kind) || (/^application\/octet-stream\b/i.test(kind) && /[._]log$/i.test(url.pathname))) && !res.headers["content-encoding"];
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          if (text && size < ASK_BODY) chunks.push(chunk.subarray(0, ASK_BODY - size));
          size += chunk.length;
        });
        res.on("error", reject);
        res.on("close", () => {
          client.destroy();
          if (!res.complete) reject(new Error("the answer was cut off"));
        });
        res.on("end", () => {
          const strike = (value: string) => (unseen ? [] : (session?.secrets() ?? [])).reduce((out, secret) => out.split(secret).join("****"), value);
          const plain = Object.entries(res.headers).flatMap(([name, value]) => (value === undefined ? [] : [[name, Array.isArray(value) ? value.map(strike) : strike(value)] as const]));
          resolve({ status: res.statusCode ?? 0, headers: Object.fromEntries(plain), body: strike(Buffer.concat(chunks).toString("utf8")), truncated: text && size > ASK_BODY });
        });
      });
      request.end(bytes);
    });

  /** A fresh form token, and for nobody the cookies that came with it: the two belong together. */
  const fetchToken = async (origin: string, { page, from }: FormToken): Promise<{ value: string; cookie: string | null }> => {
    const jar = new CookieJar();
    let at = origin + page;
    let answer = await question(at, { accept: "text/html" }, false, undefined, true);
    const keep = () => !session && jar.absorb([answer.headers["set-cookie"] ?? []].flat(), now().getTime());
    keep();
    // A visitor is often sent on to the page to sign in, and that page has a token of its own.
    for (let hop = 0; hop < 3 && answer.status >= 300 && answer.status < 400; hop++) {
      const to = URL.canParse(String(answer.headers.location), at) ? new URL(String(answer.headers.location), at) : null;
      if (to?.origin !== origin) break;
      at = to.toString();
      const cookie = jar.header();
      answer = await question(at, { accept: "text/html", ...(cookie ? { cookie } : {}) }, false, undefined, true);
      keep();
    }
    const value = from.place === "cookie" ? cookieValue((session ? session.credentials().cookies : jar.all())[from.name]) : tokenOnPage(answer.body, from.place, from.name);
    if (!value || answer.headers[DENIED_HEADER] !== undefined) throw new WriteRefused(`no form token was found on ${page}, so the request was not sent`);
    return { value, cookie: jar.header() };
  };

  const change: EgressServer["change"] = async (method, url, headers, body, about, token) => {
    const id = about.id ?? changeId();
    if (!token) return question(url, headers, false, { method, body, ...about, id });
    const { origin } = new URL(url);
    const { value, cookie } = await fetchToken(origin, token);
    const sent: Record<string, string> = { ...headers, origin, referer: origin + token.page, ...(cookie ? { cookie } : {}) };
    let filled = body;
    if (token.to.place === "header") sent[token.to.name.toLowerCase()] = value;
    else if (body === undefined) {
      // A delete without a body of its own: the token is all it carries.
      sent["content-type"] = "application/x-www-form-urlencoded";
      filled = new URLSearchParams([[token.to.name, value]]).toString();
    } else if (sent["content-type"] === "application/json") filled = JSON.stringify({ ...(JSON.parse(body) as object), [token.to.name]: value });
    else if (isUpload(sent["content-type"])) filled = withPart(body, token.to.name, value);
    else filled = `${body}&${new URLSearchParams([[token.to.name, value]]).toString()}`;
    const answer = await question(url, sent, false, { method, body: filled, ...about, id, hide: [value, encodeURIComponent(value), new URLSearchParams([["", value]]).toString().slice(1), JSON.stringify(value).slice(1, -1)] });
    const strike = (text: string) => [value, encodeURIComponent(value)].reduce((out, secret) => (secret.length < 6 ? out : out.split(secret).join("****")), text);
    return { ...answer, body: strike(answer.body), headers: Object.fromEntries(Object.entries(answer.headers).map(([name, one]) => [name, Array.isArray(one) ? one.map(strike) : strike(one)])) };
  };
  const alive = () => session?.verify() ?? Promise.resolve(false);
  const ask = (raw: string, headers: Record<string, string> = {}, own = false) => question(raw, Object.fromEntries(Object.entries(headers).filter(([name]) => ASK_HEADER.test(name))), false, undefined, false, own);
  const keys = new Set<string>();
  const probe = async (raw: string, headers: Record<string, string> = {}, key?: string): Promise<ProbeAnswer> => {
    if (key !== undefined && !keys.has(key)) throw new Error("That cache key was not made by this proxy.");
    const lower = Object.fromEntries(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value]));
    const wrong = Object.keys(lower).find((name) => !PROBE_HEADERS.has(name));
    if (wrong !== undefined) throw new Error(`A probe does not set the header ${wrong.slice(0, 60)}.`);
    const used = key ?? randomBytes(8).toString("hex");
    keys.add(used);
    const url = new URL(raw);
    // Added to the text, so the rest of the query stays as it was written.
    url.search = `${url.search === "" ? "?" : `${url.search}&`}${CACHE_KEY}=${used}`;
    return { ...(await question(url.toString(), lower, true)), key: used };
  };

  return Object.assign(server, { ask, probe, change, alive });
}

/**
 * Hold a page until its links have been read, then pass it on. A page larger than the limit is read
 * as far as that and passed on from there.
 */
function readPage(from: http.IncomingMessage, to: http.ServerResponse, status: number, headers: http.OutgoingHttpHeaders, read: (html: string) => void): void {
  const held: Buffer[] = [];
  let size = 0;
  let open = false;
  const pass = () => {
    open = true;
    read(Buffer.concat(held).toString("utf8"));
    to.writeHead(status || 502, headers);
    for (const chunk of held) to.write(chunk);
  };
  from.on("data", (chunk: Buffer) => {
    if (open) {
      if (!to.write(chunk)) {
        from.pause();
        to.once("drain", () => from.resume());
      }
      return;
    }
    held.push(chunk);
    size += chunk.length;
    if (size > PAGE_LIMIT) pass();
  });
  from.on("end", () => {
    if (!open) pass();
    to.end();
  });
  // Cut off half way: the tool must see a broken connection, not a short page.
  from.on("close", () => {
    if (!from.complete) to.destroy();
  });
}

/** Read up to a fixed length of a response body that is also being piped to the tool. */
function collect(res: http.IncomingMessage, done: (body: string | null, bytes: number, truncated: boolean) => void): void {
  const text = isText(String(res.headers["content-type"] ?? "")) && !res.headers["content-encoding"];
  const chunks: Buffer[] = [];
  let kept = 0;
  let bytes = 0;
  res.on("data", (chunk: Buffer) => {
    bytes += chunk.length;
    if (text && kept < RECORD_BODY) {
      chunks.push(chunk.subarray(0, RECORD_BODY - kept));
      kept += Math.min(chunk.length, RECORD_BODY - kept);
    }
  });
  res.on("end", () => done(text ? Buffer.concat(chunks).toString("utf8") : null, bytes, bytes > kept));
}

const SIGN_IN_METHODS = [...READ_ONLY, "POST"];

/** Where the proxy's own requests wait. Every one of them that is no GET does. Without a gate none of those is sent. */
export interface OwnWay {
  kind: "recovery" | "login" | "payment";
  gate: ChangeGate | undefined;
  describe: (request: SentRequest) => Pick<HeldChange, "op" | "excerpt" | "bodySha256" | "bodyBytes" | "cleanup"> & { path: string };
  /** A GET that is held like a change, because a weak target changes something when it is opened. Absent: no GET is held. */
  holdsGet?: (request: SentRequest) => boolean;
}

/** The way of an identity's sign-in. Only the names of the fields are kept. `cleaning`: is it for removing records? */
export function signInWay(identity: Pick<IdentityConfig, "label" | "logoutPath">, gate: ChangeGate | undefined, cleaning: () => boolean = () => false): OwnWay {
  return {
    kind: "login",
    gate,
    describe: (request) => ({
      op: request.path === identity.logoutPath ? "sign-out" : "sign-in",
      path: request.path.split("?")[0] ?? "",
      ...(cleaning() ? { cleanup: true } : {}),
      ...describeBody(namesOnly(request.body, request.headers["content-type"] ?? "", [])),
    }),
  };
}

/**
 * The proxy's own requests, for signing an identity in and checking that it still is. They pass the
 * same scope check and are logged. The POST of a sign-in is allowed on every profile: the person
 * gave Qaphela the account to sign in with, and it goes only to the address they configured. A form that
 * asks for another method in a hidden field is not sent: no profile sends those.
 */
export function createSender(config: ProxyConfig, identity: Pick<IdentityConfig, "origin" | "label"> & Partial<IdentityConfig>, log: (entry: ProxyLogEntry) => void, now: () => Date = () => new Date(), way: OwnWay | null = null) {
  const recovery = way?.kind === "recovery";
  const origin = new URL(identity.origin);
  const secure = origin.protocol === "https:";
  return (request: SentRequest): Promise<ReceivedResponse> =>
    new Promise((resolve, reject) => {
      const target: Target = { secure, host: normaliseHost(origin.hostname), port: Number(origin.port || (secure ? 443 : 80)), path: request.path };
      const [logPath = ""] = request.path.split("?");
      const base = { event: "request" as const, at: now().toISOString(), kind: way?.kind ?? ("login" as const), method: request.method, host: target.host, port: target.port, path: logPath, identity: identity.label, ...(secure ? { secure } : {}) };
      const decision = decide(config, target.host, target.port, logPath);
      if (!decision.allow) {
        log({ ...base, decision: "deny", reason: decision.reason });
        reject(new Error(`${logPath} is outside the target's scope.`));
        return;
      }
      const rules = routeRules({ ...config, methods: SIGN_IN_METHODS }, { ...target, probe: recovery });
      const rerouted = queryRefusal(request.path, rules) ?? headerRefusal(request.headers, rules) ?? bodyRefusal(Buffer.from(request.body ?? ""), undefined, rules);
      if (rerouted) {
        log({ ...base, decision: "deny", reason: routeReason(rerouted) });
        reject(new Error(`The sign-in request to ${logPath} was not sent: ${rerouted.reason}.`));
        return;
      }
      const headers: http.OutgoingHttpHeaders = { host: origin.host, "user-agent": "Qaphela", "accept-encoding": "identity", ...request.headers };
      if (request.body !== undefined) headers["content-length"] = Buffer.byteLength(request.body);
      // Credentials never go over a connection that could be anyone's. A local address is exempt: there a self-signed certificate is normal.
      const options = { host: decision.upstreamHost, port: target.port, method: request.method, path: target.path, headers, agent: false as const };
      const local = isHere(target.host, decision.upstreamHost, config);
      const change = request.method !== "GET" || way?.holdsGet?.(request) ? changeId() : null;
      const gate = way?.gate;
      const ended = (end: ChangeEnd) => change !== null && gate?.ended(change, end);
      const attempt = (retried: boolean) => {
        const outgoing = secure ? https.request({ ...options, rejectUnauthorized: !local, ...(net.isIP(target.host) ? {} : { servername: target.host }) }) : http.request(options);
        let stalled = false;
        const opened = connectionOpened(outgoing);
        const fail = (message: string) => {
          ended(opened() ? { outcome: "lost", reason: message } : { outcome: "not_sent", reason: `no connection was opened: ${message}` });
          log({ ...base, decision: "allow", status: 502, reason: `upstream error: ${message}`, ...(change === null ? {} : { change }) });
          const untrusted = /certificate|self-signed|self signed|altname/i.test(message);
          reject(new Error(untrusted ? "The target's certificate is not trusted, so no credential was sent to it." : `No answer from ${logPath}: ${message}.`));
        };
        limitConnect(outgoing, config.connectMs ?? CONNECT_MS, () => (stalled = true));
        outgoing.setTimeout((config.idleMs ?? 10_000) * 3, () => outgoing.destroy(new Error("no answer in time")));
        outgoing.on("error", (error) => {
          if (stalled && !retried) attempt(true);
          else fail(error.message);
        });
        outgoing.on("response", (res) => {
          ended({ outcome: "answered", status: res.statusCode ?? 0 });
          const chunks: Buffer[] = [];
          let size = 0;
          res.on("data", (chunk: Buffer) => {
            size += chunk.length;
            if (size <= 1024 * 1024) chunks.push(chunk);
          });
          res.on("end", () => {
            log({ ...base, decision: "allow", status: res.statusCode ?? 0, ...(change === null ? {} : { change }) });
            resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8"), ...(change === null ? {} : { change }) });
          });
          // Cut off in the middle of the body: there is no "end", and the request itself may report nothing.
          res.on("error", () => {});
          res.on("close", () => {
            if (!res.complete) fail("the answer was cut off");
          });
        });
        outgoing.end(request.body);
      };
      if (change === null) return attempt(false);
      const refused = (reason: string) => {
        log({ ...base, decision: "deny", reason: `${WRITE_REFUSED} ${reason}` });
        reject(new Error(`The request to ${logPath} was not sent: ${reason}.`));
      };
      if (!way || !gate) return refused("there is no ledger to write it down in");
      const { path, ...described } = way.describe(request);
      gate.hold({ id: change, kind: way.kind, method: request.method, url: origin.origin + path, identity: identity.label, ...described }).then(
        () => attempt(false),
        (error: unknown) => refused(error instanceof Error ? error.message : "it could not be written down"),
      );
    });
}

const MAIL_BODY = 1024 * 1024;

/** Reads a Mailpit: the messages to a throwaway account, and nothing else in it. Only GET, only its two addresses. */
export function createMailReader(recovery: NonNullable<ProxyConfig["recovery"]>, log: (entry: ProxyLogEntry) => void, now: () => Date = () => new Date()): (account: string) => Promise<Mail[]> {
  const box = new URL(recovery.mailbox);
  const known = new Map<string, Mail>();
  const read = (path: string, query = "") =>
    new Promise<unknown>((resolve, reject) => {
      const base = { event: "request" as const, at: now().toISOString(), kind: "mailbox" as const, method: "GET", host: normaliseHost(box.hostname), port: Number(box.port || 80), path };
      const fail = (message: string) => {
        log({ ...base, decision: "allow", status: 502, reason: `mailbox error: ${message}` });
        reject(new Error(message));
      };
      const request = http.request({ host: recovery.mailboxVia ?? base.host, port: base.port, method: "GET", path: path + query, headers: { host: box.host, accept: "application/json" }, agent: false }, (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAIL_BODY) request.destroy(new Error("the answer is too long"));
          else chunks.push(chunk);
        });
        res.on("end", () => {
          if (res.statusCode !== 200) return fail(`it answered ${res.statusCode}`);
          log({ ...base, decision: "allow", status: 200 });
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch {
            reject(new Error("it did not answer with JSON"));
          }
        });
      });
      request.setTimeout(10_000, () => request.destroy(new Error("no answer in time")));
      request.on("error", (error) => fail(error.message));
      request.end();
    });
  return async (account) => {
    if (account !== recovery.email && account !== recovery.second) throw new Error("that is not a throwaway account");
    const list = (await read("/api/v1/search", `?query=${encodeURIComponent(`to:"${account}"`)}&limit=50`)) as { messages?: { ID?: unknown; To?: { Address?: unknown }[] }[] };
    // The search finds an address inside another one, so the recipient is compared here.
    const own = (Array.isArray(list.messages) ? list.messages : []).filter((one) => Array.isArray(one.To) && one.To.some((to) => String(to?.Address).toLowerCase() === account.toLowerCase()));
    const mails: Mail[] = [];
    for (const { ID } of own) {
      const id = String(ID);
      if (!/^[A-Za-z0-9_-]{1,80}$/.test(id)) continue;
      let mail = known.get(id);
      if (!mail) {
        const full = (await read(`/api/v1/message/${id}`)) as { Text?: unknown; HTML?: unknown };
        mail = { id, text: typeof full.Text === "string" ? full.Text : "", html: typeof full.HTML === "string" ? full.HTML : "" };
        known.set(id, mail);
      }
      mails.push(mail);
    }
    return mails;
  };
}

/** The recovery check of a running proxy. Refused where it may not run, whatever the worker said. Every secret it comes to know is struck out of the log. */
export function recoveryOf(config: ProxyConfig, write: (entry: ProxyLogEntry) => void, gate: ChangeGate | undefined, wait: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), now: () => number = () => Date.now()): Promise<RecoveryFacts> {
  const { recovery } = config;
  if (!recovery) return Promise.reject(new Error("the recovery of an account was not set up for this scan"));
  const problem = recoveryProblem(recovery);
  if (problem) return Promise.reject(new Error(problem));
  if (![new URL(recovery.origin).hostname, ...config.allow.map((one) => one.host)].every((host) => isLocalHost(host) || config.pinned?.includes(host))) return Promise.reject(new Error("The recovery of an account is tested only on this computer and on private networks."));
  if (recovery.mailboxVia === undefined && !isLocalHost(new URL(recovery.mailbox).hostname)) return Promise.reject(new Error("The mailbox is not on the network of the target."));
  const hidden = new Set<string>();
  const strike = (text: string) => [...hidden].reduce((out, secret) => out.split(secret).join("****"), text);
  const log = (entry: ProxyLogEntry) => write({ ...entry, ...(entry.path === undefined ? {} : { path: strike(entry.path) }), ...(entry.reason === undefined ? {} : { reason: strike(entry.reason) }) });
  const accounts = [recovery.email, ...(recovery.second === undefined ? [] : [recovery.second])];
  // Of a body only the names of its fields and the account. Every other value is a token, a password or a hidden field.
  const describe: OwnWay["describe"] = (request) => ({
    op: request.path === recovery.signIn.loginPath ? "sign-in" : request.path === recovery.request.path ? "reset-request" : "reset",
    path: strike(request.path.split("?")[0] ?? ""),
    ...describeBody(namesOnly(request.body, request.headers["content-type"] ?? "", accounts)),
  });
  const { earlier, ...settings } = recovery;
  return checkRecovery(settings, {
    send: createSender(config, { origin: recovery.origin, label: "the throwaway account" }, log, undefined, { kind: "recovery", gate, describe }),
    seen: (change, detail) => gate?.checked(change, { effect: "seen", detail }),
    mail: createMailReader(recovery, log),
    hide: (secret) => {
      if (secret.length >= 4) hidden.add(secret);
    },
    now,
    wait,
  }, earlier);
}

const RECORD_BODY_MOST = 4 * 1024 * 1024;

/** What the payment checks may ask of the stand-in provider: its record, and its page for one payment. Nothing else, and nowhere else. */
export function createProviderClient(payment: NonNullable<ProxyConfig["payment"]>, controlToken: string, log: (entry: ProxyLogEntry) => void, gate: ChangeGate | undefined, now: () => Date = () => new Date()) {
  const at = new URL(payment.provider);
  const port = Number(at.port || 80);
  const call = (method: "GET" | "POST", path: string, headers: Record<string, string>, body?: string) =>
    new Promise<{ status: number; location: string | null; body: string }>((resolve, reject) => {
      const base = { event: "request" as const, at: now().toISOString(), kind: "provider" as const, method, host: normaliseHost(at.hostname), port, path };
      const fail = (message: string) => {
        log({ ...base, decision: "allow", status: 502, reason: `provider error: ${message}` });
        reject(new Error(message));
      };
      // To the address that Docker gave for the stand-in, and to no name that anything could answer to.
      const request = http.request({ host: payment.providerVia, port, method, path, headers: { host: at.host, ...headers, ...(body === undefined ? {} : { "content-length": Buffer.byteLength(body) }) }, agent: false }, (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > RECORD_BODY_MOST) request.destroy(new Error("the answer is too long"));
          else chunks.push(chunk);
        });
        res.on("end", () => {
          log({ ...base, decision: "allow", status: res.statusCode ?? 0 });
          const location = res.headers.location;
          resolve({ status: res.statusCode ?? 0, location: typeof location === "string" ? location : null, body: Buffer.concat(chunks).toString("utf8") });
        });
      });
      request.setTimeout(15_000, () => request.destroy(new Error("no answer in time")));
      request.on("error", (error) => fail(error.message));
      request.end(body);
    });
  return {
    async record(): Promise<StandInRecord> {
      const answer = await call("GET", "/_standin/record", { accept: "application/json", "x-standin-control": controlToken });
      if (answer.status !== 200) throw new Error(`it answered ${answer.status}`);
      const read = JSON.parse(answer.body) as Partial<StandInRecord>;
      if (!Array.isArray(read.calls) || !Array.isArray(read.deliveries) || !Array.isArray(read.payments)) throw new Error("it is not the record of the stand-in");
      return read as StandInRecord;
    },
    /** The one request that carries a card number. Held like every change, and of the number the ledger is told the last four digits. */
    async pay(id: string, card: string): Promise<{ status: number; location: string | null; change?: string }> {
      if (!/^pay_[0-9a-f]{1,64}$/.test(id)) throw new Error("that is no payment of the stand-in");
      if (!gate) throw new Error("there is no ledger to write the payment down in");
      const change = changeId();
      const path = `/pay/${id}`;
      await gate.hold({ id: change, kind: "payment", op: "pay", method: "POST", url: at.origin + path, identity: "a payer at the stand-in provider", ...describeBody(`card=test card ending in ${card.slice(-4)}`) });
      try {
        const answer = await call("POST", path, { "content-type": "application/x-www-form-urlencoded" }, `card=${card}`);
        gate.ended(change, { outcome: "answered", status: answer.status });
        return { status: answer.status, location: answer.location, change };
      } catch (error) {
        gate.ended(change, { outcome: "lost", reason: error instanceof Error ? error.message : "no answer" });
        throw new Error("The stand-in's page did not answer.");
      }
    },
  };
}

/** The name of the header the stand-in signs its messages with. The same as SIGNATURE_HEADER in pay-standin/standin.ts. */
const STANDIN_SIGNATURE_HEADER = "x-standin-signature";
/** How far outside the tolerance window an "old" forged message is dated. Longer than any sensible window. */
const CALLBACK_OLD_SECONDS = 3600;
/** `t=<seconds>,v1=<hmac of "t.body">`: the form the stand-in and the large providers use. */
const webhookSignature = (secret: string, timestamp: number, body: string): string => `t=${timestamp},v1=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;
/** A secret that is not the given one, for the forged message signed with the wrong secret. */
const notTheSecret = (secret: string): string => `${secret}~qaphela~not-the-secret`;

/**
 * The payment checks of a running proxy. Refused where they may not run, whatever the worker said: the settings
 * are judged again, the target has to be a container that Docker gave the address of, and so has the stand-in.
 * The two secrets of the stand-in stay here: they are never put in a log, a finding or an environment variable.
 */
export function paymentOf(config: ProxyConfig, write: (entry: ProxyLogEntry) => void, gate: ChangeGate | undefined, buyer: IdentitySession | undefined, controlToken: unknown, webhookSecret: unknown, other: IdentitySession | undefined = undefined, wait: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms))): Promise<PaymentFacts> {
  const { payment } = config;
  if (!payment) return Promise.reject(new Error("the payment checks were not set up for this scan"));
  const outside = payment.outside === true;
  const problem = paymentProblem(payment, { outside });
  if (problem) return Promise.reject(new Error(problem));
  const target = new URL(payment.origin).hostname.toLowerCase();
  if (config.allow.length === 0) return Promise.reject(new Error("The payment checks have no target in scope."));
  if (!outside && ![target, ...config.allow.map((one) => one.host)].every((host) => config.pinned?.includes(host))) return Promise.reject(new Error("The payment checks run only on a target that is a container, on its own network, or on a target that a person declared a test system."));
  if (outside && !config.allow.some((one) => one.host.toLowerCase() === target)) return Promise.reject(new Error("The address of the payment checks is not in the scope of the scan."));
  // In a container: the address Docker gave the stand-in. Outside one: this computer, or the private address that was entered.
  const via = payment.providerVia;
  if (outside ? !(via === DOCKER_HOST || (net.isIP(via) !== 0 && isLocalHost(via))) : !net.isIP(via) || !isLocalHost(via)) return Promise.reject(new Error(outside ? "The stand-in provider is not on this computer or on a private network address." : "The stand-in provider is not on the network of the target."));
  if (new URL(payment.provider).hostname.toLowerCase() === target) return Promise.reject(new Error("The stand-in provider is the target itself."));
  if (typeof controlToken !== "string" || secretProblem(controlToken, "The token for the record") !== null) return Promise.reject(new Error("The token for the record of the stand-in was not given."));
  if (!buyer || buyer.config.id !== payment.owner) return Promise.reject(new Error("The identity that buys is not signed in."));
  // A second identity that is not signed in holds back only the check that needs it (payment-check.ts says so in a note).
  const stranger = payment.other !== undefined && other && other.config.id === payment.other ? other : undefined;
  if (typeof webhookSecret !== "string" || secretProblem(webhookSecret, "The secret for the messages") !== null) return Promise.reject(new Error("The secret for the stand-in's messages was not given."));
  const held = [controlToken, webhookSecret];
  const strike = (text: string) => held.reduce((out, secret) => out.split(secret).join("****"), text);
  const log = (entry: ProxyLogEntry) => write({ ...entry, ...(entry.path === undefined ? {} : { path: strike(entry.path) }), ...(entry.reason === undefined ? {} : { reason: strike(entry.reason) }) });
  // What a request of the checks is, by the path of the settings it goes to. The ledger says so in its own words.
  const fits = (pattern: string | undefined, path: string) => pattern !== undefined && new RegExp(`^${pattern.split("{order}").map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[^/]+")}$`).test(path);
  const opOf = (request: SentRequest): HeldChange["op"] => {
    const [path = ""] = request.path.split("?");
    if (path === payment.order.path || path === payment.topup?.path) return "order";
    if (fits(payment.refundPath, path)) return "refund";
    if (fits(payment.cancelPath, path)) return "cancel";
    if (path === payment.voucher?.issuePath || path === payment.voucher?.redeem.path) return "voucher";
    if (fits(payment.returnPath, path)) return "return";
    if (fits(payment.pay.path, path)) return "ask-to-pay";
    return request.method === "GET" ? "read" : "update";
  };
  // The fields of an order are fixed values of the settings, and none of them is a secret (payment-rules.ts).
  const describe: OwnWay["describe"] = (request) => ({ op: opOf(request), path: request.path.split("?")[0] ?? "", ...describeBody(request.body) });
  // The return page is opened by GET, and a weak target marks an order as paid for it. So it is written down first too.
  const holdsGet = (request: SentRequest) => opOf(request) === "return";
  const sender = createSender(config, { origin: payment.origin, label: buyer.config.label }, log, undefined, { kind: "payment", gate, describe, holdsGet });
  // The second identity, for the "whose payment" check, with its own session. Built only where it is signed in.
  const otherSender = stranger ? createSender(config, { origin: payment.origin, label: stranger.config.label }, log, undefined, { kind: "payment", gate, describe }) : undefined;
  const provider = createProviderClient(payment, controlToken, log, gate);
  // The forged provider's messages. Sent as nobody, for the signature is what a webhook authenticates with, not a session.
  const webhookDescribe: OwnWay["describe"] = (request) => ({ op: "webhook", path: request.path.split("?")[0] ?? "", ...describeBody(request.body) });
  const webhookSender = createSender(config, { origin: payment.origin, label: "a forged provider's message" }, log, undefined, { kind: "payment", gate, describe: webhookDescribe });
  const callback = async (message: CallbackSend): Promise<{ status: number; change?: string }> => {
    const headers: Record<string, string> = { accept: "application/json", "content-type": "application/json" };
    if (message.sign) {
      const timestamp = Math.floor(Date.now() / 1000) - (message.sign.age === "old" ? CALLBACK_OLD_SECONDS : 0);
      const secret = message.sign.secret === "wrong" ? notTheSecret(webhookSecret) : webhookSecret;
      headers[STANDIN_SIGNATURE_HEADER] = webhookSignature(secret, timestamp, message.sign.over);
    }
    const answer = await webhookSender({ method: "POST", path: message.path, headers, body: message.body });
    return { status: answer.status, ...(answer.change === undefined ? {} : { change: answer.change }) };
  };
  return checkPayment(payment, {
    // As the buyer: with what makes a request signed in now, and nothing that an answer sets is kept.
    send: (request) => {
      const { cookies, headers } = buyer.credentials();
      const cookie = Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join("; ");
      return sender({ ...request, headers: { ...request.headers, ...headers, ...(cookie ? { cookie } : {}) } });
    },
    // As the second identity, with that identity's own session. Built only where the settings name it.
    ...(otherSender && stranger
      ? {
          sendAsOther: (request: SentRequest) => {
            const { cookies, headers } = stranger.credentials();
            const cookie = Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join("; ");
            return otherSender({ ...request, headers: { ...request.headers, ...headers, ...(cookie ? { cookie } : {}) } });
          },
        }
      : {}),
    record: provider.record,
    pay: provider.pay,
    callback,
    seen: (change, detail) => gate?.checked(change, { effect: "seen", detail }),
    wait,
  });
}

/**
 * The scoped TCP relay, for tools that speak raw TCP and cannot use an HTTP proxy (testssl.sh).
 * One listener per allowed origin, on that origin's own port: a connection to this container on
 * port 443 is piped to the one registered host that has port 443, and to nothing else. The
 * destination is fixed when the proxy starts; nothing the client sends can change it.
 *
 * What it carries cannot be read, so it is kept small instead: the worker opens it for the one step
 * that needs it, the first container to connect is the only one that may, it carries TLS and nothing
 * else, and only so many bytes.
 *
 * A port is skipped when it is the proxy's own port, or when two allowed origins share it (the
 * relay could not tell which one was meant).
 */
export function relayPlan(config: ProxyConfig, proxyPort: number): AllowedOrigin[] {
  const byPort = new Map<number, AllowedOrigin[]>();
  for (const origin of config.allow) byPort.set(origin.port, [...(byPort.get(origin.port) ?? []), origin]);
  const plan: AllowedOrigin[] = [];
  for (const [port, origins] of byPort) {
    const only = origins[0];
    if (port !== proxyPort && origins.length === 1 && only) plan.push(only);
  }
  return plan;
}

export function createTcpRelay(
  config: ProxyConfig,
  origin: AllowedOrigin,
  log: (entry: ProxyLogEntry) => void,
  now: () => Date = () => new Date(),
  budget: Budget | null = null,
): net.Server & { shut(): Promise<void> } {
  const pace = createPacer(config.maxRps);
  let owner: string | undefined;
  const clients = new Set<net.Socket>();
  const relay = net.createServer((client) => {
    clients.add(client);
    client.on("close", () => clients.delete(client));
    const base = { event: "request" as const, at: now().toISOString(), kind: "relay" as const, method: "TCP", host: origin.host, port: origin.port };
    const decision = decide(config, origin.host, origin.port);
    client.on("error", () => {});
    if (!decision.allow) {
      log({ ...base, decision: "deny", reason: decision.reason });
      client.destroy();
      return;
    }
    owner ??= client.remoteAddress;
    if (client.remoteAddress !== owner) {
      log({ ...base, decision: "deny", reason: "the relay is in use by another container" });
      client.destroy();
      return;
    }
    // A connection is what a relay can count: what it carries is encrypted.
    if (budget && !budget.take()) {
      log({ ...base, decision: "deny", reason: `${BUDGET_REFUSED} ${budget.limit} were sent` });
      client.destroy();
      return;
    }
    const upstreamHost = decision.upstreamHost;
    const open = (retried = false) => {
      if (client.destroyed) return;
      let stalled = false;
      const timer = setTimeout(() => {
        stalled = true;
        upstream.destroy(new Error("no connection in time"));
      }, config.connectMs ?? CONNECT_MS);
      const upstream = net.connect(origin.port, upstreamHost, () => {
        log({ ...base, decision: "allow", status: 200 });
        upstream.pipe(client);
        const refuse = (reason: string) => {
          log({ ...base, decision: "deny", reason });
          client.destroy();
          upstream.destroy();
        };
        client.pipe(onlyTls(refuse)).pipe(upstream);
        closeWhenIdle(client, upstream, config.idleMs ?? 10_000);
      });
      upstream.on("close", () => clearTimeout(timer));
      upstream.once("connect", () => clearTimeout(timer));
      upstream.on("error", (error) => {
        if (stalled && !retried) {
          open(true);
          return;
        }
        log({ ...base, decision: "allow", status: 502, reason: `upstream error: ${error.message}` });
        client.destroy();
      });
      client.on("close", () => upstream.destroy());
    };
    const wait = pace();
    if (wait <= 0) open();
    else setTimeout(open, wait);
  });
  return Object.assign(relay, {
    shut: () =>
      new Promise<void>((resolve) => {
        relay.close(() => resolve());
        for (const client of clients) client.destroy();
      }),
  });
}

/** More than testssl.sh sends on one connection. */
const RELAY_BYTES = 256 * 1024;

/** Lets a connection through that opens as TLS does, or as SSL 2 did, up to a number of bytes. */
function onlyTls(refuse: (reason: string) => void): Transform {
  let sent = 0;
  let held: Buffer = Buffer.alloc(0);
  let known = false;
  return new Transform({
    transform(chunk: Buffer, _encoding, done) {
      sent += chunk.length;
      if (sent > RELAY_BYTES) return refuse("the relay carried more than a TLS test sends");
      if (known) return done(null, chunk);
      held = Buffer.concat([held, chunk]);
      // A TLS record of the type handshake, or an SSL 2 length followed by a client hello.
      const first = held[0] ?? 0;
      if (first !== 0x16 && first < 0x80) return refuse("the relay carries TLS only");
      if (first !== 0x16 && held.length < 3) return done();
      if (first !== 0x16 && held[2] !== 1) return refuse("the relay carries TLS only");
      known = true;
      done(null, held);
    },
  });
}

/**
 * The write step of a running proxy. `door`: the listener of an identity, or of nobody. A configuration
 * that may not write gives a writer that refuses everything, with the reason.
 */
export function createWriter(config: ProxyConfig, door: (as: string | null) => EgressServer | undefined, log: (entry: ProxyLogEntry) => void, label: (as: string) => string | undefined = () => undefined, now: () => Date = () => new Date(), gate?: ChangeGate): CanaryWriter {
  let ledger: WriteLedger | null = null;
  let why: string | undefined;
  try {
    if (config.writes) ledger = new WriteLedger(config.writes, config.allow, config.writes.origin, config.pinned);
  } catch (error) {
    why = error instanceof Error ? error.message : "write tests cannot run here";
  }
  return new CanaryWriter({
    ledger,
    why,
    door,
    ownAnswer: DENIED_HEADER,
    checked: (id, check) => gate?.checked(id, check),
    refused: (ask, reason) => {
      const url = URL.canParse(ask.url) ? new URL(ask.url) : null;
      const identity = ask.as === null ? undefined : label(ask.as);
      log({ event: "request", at: now().toISOString(), kind: "write", method: ask.method.slice(0, 20), host: url?.hostname ?? "", port: Number(url?.port || (url?.protocol === "https:" ? 443 : 80)), path: url?.pathname ?? "", decision: "deny", reason: `${WRITE_REFUSED} ${reason}`, ...(identity ? { identity } : {}) });
    },
  });
}

/** Why no change port may be opened for this template, or null. The worker has checked all of it already. */
export function changePortProblem(config: ProxyConfig, asked: { id: string; sha256: string }): string | null {
  if (!config.templates?.some((one) => one.id === asked.id && one.sha256 === asked.sha256)) return "that template was not approved for this scan";
  return config.allow.length > 0 && config.allow.every((one) => config.pinned?.includes(one.host)) ? null : "the target is not a container that was checked";
}

/**
 * The port for templates that change something (ROADMAP, 3F, step 5). It exists only while one approved template
 * runs, so every request that comes through it belongs to that one. Nothing leaves it before its entry is saved,
 * and nothing is sent twice. Everything else that holds for a visitor holds here too.
 */
export function createChangePort(config: ProxyConfig, log: (entry: ProxyLogEntry) => void, extras: Omit<ProxyExtras, "session" | "recorder" | "template">, host = "0.0.0.0") {
  let current: { server: EgressServer; sockets: Set<net.Socket> } | null = null;
  const close = async (): Promise<void> => {
    const was = current;
    current = null;
    if (!was) return;
    const closed = new Promise<void>((resolve) => was.server.close(() => resolve()));
    for (const socket of was.sockets) socket.destroy();
    await closed;
  };
  return {
    close,
    /** Resolves with the port. Closes the one of the template before it. */
    async open(asked: { id: string; sha256: string }): Promise<number> {
      await close();
      const problem = changePortProblem(config, asked);
      if (problem) throw new Error(problem);
      const template = config.templates?.find((one) => one.id === asked.id && one.sha256 === asked.sha256);
      const server = createEgressProxy({ ...config, methods: [...READ_ONLY, ...(template?.posts ? ["POST"] : [])] }, log, undefined, { ...extras, template: asked });
      const sockets = new Set<net.Socket>();
      server.on("connection", (socket: net.Socket) => {
        sockets.add(socket);
        socket.on("close", () => sockets.delete(socket));
      });
      keepOut(server, config.refuseFrom);
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, host, () => resolve());
      });
      current = { server, sockets };
      return (server.address() as net.AddressInfo).port;
    },
  };
}

/** What the worker can ask of a running proxy, one JSON line each on stdin. Credentials arrive this way and no other: not in the environment, not on a command line. */
export type ProxyCommand =
  | { cmd: "identity"; config: IdentityConfig }
  /** The routes of the source that change something when they are opened, where the list is too long for the settings. */
  | { cmd: "source-changes"; changes: SourceChange[]; sends?: SourceChange[] }
  | { cmd: "verify"; id: string }
  /** What the token of this identity says about its role. Nothing else of the token comes back. */
  | { cmd: "token-roles"; id: string }
  | { cmd: "record"; on: boolean }
  /** `as`: the identity to ask as, or null for nobody. `id` only ties the answer to the question. */
  | { cmd: "ask"; id: string; as: string | null; url: string; headers?: Record<string, string> }
  /** As `ask`, for our own header checks. `key`: the cache key of an earlier probe, to look at the same cached page. */
  | { cmd: "probe"; id: string; as: string | null; url: string; headers?: Record<string, string>; key?: string }
  /** Sign the identity in once more and test that session, its end included. */
  | { cmd: "session-check"; id: string }
  /** Test its second sign-in step: can it be skipped, and does a code work twice. `pages`: where its private texts were seen. */
  | { cmd: "second-step"; id: string; pages: PrivatePage[] }
  /** Test the recovery of the throwaway account this proxy was started with. */
  | { cmd: "recovery-check" }
  /** Run the payment checks this proxy was started with, as the buyer. The two secrets of the stand-in come here and nowhere else: the token for its record, and the secret its messages are signed with. */
  | { cmd: "payment-check"; controlToken: string; webhookSecret: string }
  /** Open the raw TCP relays for the step that needs them, or close them. */
  | { cmd: "relay"; on: boolean }
  /** Look which of these ports of one registered host take a connection, and what the service there says. */
  | { cmd: "ports"; id: string; host: string; ports: number[]; also?: string[] }
  /** Hold the visitor's port to fewer methods than the profile, for one step. Null: the profile's own again. It can never add one. */
  | { cmd: "methods"; only: string[] | null }
  /** Open the change port for one approved template, or close it. It is closed unless a template runs. */
  | { cmd: "change-port"; template: { id: string; sha256: string } | null }
  /** Open the write step, or close it. Refused on a target that is not marked disposable. */
  | { cmd: "writes"; on: boolean }
  | { cmd: "write"; id: string; ask: WriteAsk }
  /** The worker is there. Sent while a scan may change something: when it stops, no change is taken any more. */
  | { cmd: "alive" }
  /** The answer to a held change. Only `ok` lets it go, and only once its entry is committed. */
  | { cmd: "change"; id: string; ok: boolean; reason?: string }
  /** The owner deletes a record of this scan and looks whether it is gone. */
  | { cmd: "canary-remove"; id: string; marker: string }
  /** After a crash: take a record on again, to delete it. */
  | { cmd: "canary-adopt"; id: string; canary: { recipe: string; marker: string; id: string; owner: string } };

/** The answers, one JSON line each on stdout. */
export type ProxyReply =
  | ChangeEvent
  | { event: "identity"; id: string; ok: true; port: number }
  | { event: "identity"; id: string; ok: false; reason: string }
  | { event: "verified"; id: string; ok: boolean }
  | { event: "token-roles"; id: string; facts: RoleFact[] }
  | ({ event: "answer"; id: string; ok: true; key?: string } & AskAnswer)
  | { event: "session-facts"; id: string; ok: true; facts: SessionFacts }
  | { event: "session-facts"; id: string; ok: false; reason: string }
  | { event: "second-step"; id: string; ok: true; facts: SecondStepFacts }
  | { event: "second-step"; id: string; ok: false; reason: string }
  | { event: "recovery-facts"; id: "recovery"; ok: true; facts: RecoveryFacts }
  | { event: "recovery-facts"; id: "recovery"; ok: false; reason: string }
  | { event: "payment-facts"; id: "payment"; ok: true; facts: PaymentFacts }
  | { event: "payment-facts"; id: "payment"; ok: false; reason: string }
  | { event: "relay"; id: "relay"; on: boolean }
  | { event: "ports"; id: string; ok: true; facts: PortsFacts }
  | { event: "ports"; id: string; ok: false; reason: string }
  | { event: "methods"; id: "methods" }
  | { event: "source-changes"; id: "source-changes"; count: number; sends: number }
  | { event: "change-port"; id: "change-port"; ok: true; port: number | null }
  | { event: "change-port"; id: "change-port"; ok: false; reason: string }
  /** `result` is null for an answer with nothing to tell, and false for a record that was to be taken on and is not there. */
  | { event: "written"; id: string; ok: true; result: WriteResult | boolean | null }
  /** `refused`: it was not sent. Otherwise that is not known. */
  | { event: "written"; id: string; ok: false; reason: string; refused: boolean }
  | { event: "answer"; id: string; ok: false; reason: string }
  | { event: "session"; id: string; state: string; detail: string };

// Container entry point. The unit tests import this file without the variable set, so nothing starts.
const rawConfig = process.env.QAPHELA_PROXY_CONFIG;
if (rawConfig) {
  const config = JSON.parse(rawConfig) as ProxyConfig;
  const port = Number(process.env.QAPHELA_PROXY_PORT ?? 8080);
  const write = (entry: ProxyLogEntry | RecordedExchange | ProxyReply) => process.stdout.write(JSON.stringify(entry) + "\n");
  const authority = createScanAuthority(new Date());
  const pace = createPacer(config.maxRps);
  const budget = createBudget(config.budget);
  const learned = new Map<string, string>();
  const gate = new ChangeGate({ tell: write });
  let recording = false;
  const recorder = () => (recording ? write : null);
  // A copy, because a step can narrow it. The ports of the identities have their own.
  const visitor = { ...config };
  const server = createEgressProxy(visitor, write, undefined, { authority, recorder, pace, budget, learned, gate });
  keepOut(server, config.refuseFrom);
  const relays = relayPlan(config, port);
  const openRelays: ReturnType<typeof createTcpRelay>[] = [];
  const setRelays = async (on: boolean) => {
    await Promise.all(openRelays.splice(0).map((relay) => relay.shut()));
    if (on) {
      for (const origin of relays) {
        const relay = createTcpRelay(config, origin, write, undefined, budget);
        keepOut(relay, config.refuseFrom);
        await new Promise<void>((resolve) => {
          // A port that cannot be bound only costs the raw-TCP tools.
          relay.on("error", (error) => {
            process.stderr.write(`relay ${origin.port}: ${error.message}\n`);
            resolve();
          });
          relay.listen(origin.port, "0.0.0.0", () => {
            openRelays.push(relay);
            resolve();
          });
        });
      }
    }
    write({ event: "relay", id: "relay", on });
  };
  let relaying = Promise.resolve();
  const changePort = createChangePort(config, write, { authority, pace, budget, learned, gate });
  let changing: Promise<unknown> = Promise.resolve();

  // A proxy that may only clean up signs in for nothing else.
  const way = (identity: IdentityConfig) => signInWay(identity, gate, () => config.writes?.cleanupOnly === true || writer.busyCleaning);
  const sessions = new Map<string, IdentitySession>();
  const listeners = new Map<string, EgressServer>();
  const addIdentity = async (identity: IdentityConfig) => {
    try {
      const session = new IdentitySession(identity, createSender(config, identity, write, undefined, way(identity)), () => Date.now(), (state, detail) => write({ event: "session", id: identity.id, state, detail }));
      await session.start();
      // Signed in, a scan only reads, unless a person said yes to attack requests as the identities of this target (level 2).
      // Then it may send what the profile sends, a POST too, and every such request is written down before it leaves.
      const listener = createEgressProxy({ ...config, methods: config.activeSignedIn ? config.methods : [...READ_ONLY] }, write, undefined, { authority, recorder, session, pace, budget, learned, gate });
      keepOut(listener, config.refuseFrom);
      sessions.set(identity.id, session);
      listeners.set(identity.id, listener);
      listener.listen(0, "0.0.0.0", () => write({ event: "identity", id: identity.id, ok: true, port: (listener.address() as net.AddressInfo).port }));
    } catch (error) {
      write({ event: "identity", id: identity.id, ok: false, reason: error instanceof Error ? error.message : "The sign-in failed." });
    }
  };
  const writer = createWriter(config, (as) => (as === null ? server : listeners.get(as)), write, (as) => sessions.get(as)?.config.label, undefined, gate);
  const written = (id: string, work: Promise<WriteResult | boolean | void>) =>
    void work.then(
      (result) => write({ event: "written", id, ok: true, result: result ?? null }),
      (error: unknown) => write({ event: "written", id, ok: false, reason: error instanceof Error ? error.message : "no answer", refused: error instanceof WriteRefused }),
    );
  const input = readline.createInterface({ input: process.stdin });
  input.on("close", () => gate.close("the worker is gone, so no change can be written down"));
  input.on("line", (line) => {
    if (line.trim() === "") return;
    gate.heard();
    let command: ProxyCommand;
    try {
      command = JSON.parse(line) as ProxyCommand;
    } catch {
      // Never echoed: a broken line could hold a credential.
      process.stderr.write("A command could not be read.\n");
      return;
    }
    if (command.cmd === "change") gate.answer(command.id, command.ok === true, command.reason);
    else if (command.cmd === "identity") void addIdentity(command.config);
    else if (command.cmd === "source-changes") {
      // Both: the visitor's settings are a copy, and the identities read the first.
      const changes = Array.isArray(command.changes) ? command.changes : null;
      const sends = command.sends === undefined ? [] : Array.isArray(command.sends) ? command.sends : null;
      if (changes !== null && sends !== null) for (const one of [config, visitor]) Object.assign(one, { sourceChanges: changes, sourceSends: sends, sourceChangesLater: false });
      write({ event: "source-changes", id: "source-changes", count: changes?.length ?? -1, sends: sends?.length ?? -1 });
    } else if (command.cmd === "record") recording = command.on;
    else if (command.cmd === "relay") {
      const { on } = command;
      relaying = relaying.then(() => setRelays(on));
    } else if (command.cmd === "methods") {
      visitor.methods = narrowed(config.methods, command.only);
      write({ event: "methods", id: "methods" });
    } else if (command.cmd === "change-port") {
      const { template } = command;
      // One after the other, so that two templates never share a port.
      changing = changing
        .then(() => (template ? changePort.open(template) : changePort.close().then(() => null)))
        .then(
          (opened) => write({ event: "change-port", id: "change-port", ok: true, port: opened }),
          (error: unknown) => write({ event: "change-port", id: "change-port", ok: false, reason: error instanceof Error ? error.message : "the port could not be opened" }),
        );
    } else if (command.cmd === "writes") written("writes", writer.setOpen(command.on));
    else if (command.cmd === "ports") {
      const { id } = command;
      const asked = typeof command.host === "string" ? normaliseHost(command.host) : "";
      // The host is one that was registered. Nothing in the command can name another address.
      const origin = config.allow.find((one) => normaliseHost(one.host) === asked);
      const ports = portList(command.ports);
      if (!origin || !ports) write({ event: "ports", id, ok: false, reason: origin ? "The list of ports is no list of ports." : "This host is not in the scope of the scan." });
      else {
        const base = { event: "request" as const, kind: "port" as const, method: "TCP", host: origin.host };
        void checkPorts({
          host: origin.host,
          upstreamHost: config.hostMap?.[asked] ?? asked,
          ports,
          // Only for a target on this computer, which is the one reached through the gateway of Docker.
          also: config.hostMap?.[asked] === "host.docker.internal" ? privateAddresses(command.also) : [],
          pace,
          take: () => (budget ? budget.take() : true),
          connectMs: Math.min(config.connectMs ?? 1500, 1500),
          onOpen: (fact) => write({ ...base, at: new Date().toISOString(), port: fact.port, decision: "allow", status: 200 }),
        }).then(
          (facts) => {
            if (facts.leftOut > 0) write({ ...base, at: new Date().toISOString(), port: 0, decision: "deny", reason: `${BUDGET_REFUSED} ${budget?.limit} were sent, so ${facts.leftOut} port(s) were not asked` });
            write({ event: "ports", id, ok: true, facts });
          },
          (error: unknown) => write({ event: "ports", id, ok: false, reason: error instanceof Error ? error.message : "The ports could not be asked." }),
        );
      }
    } else if (command.cmd === "write") written(command.id, writer.write(command.ask));
    else if (command.cmd === "canary-remove") written(command.id, writer.remove(command.marker));
    else if (command.cmd === "canary-adopt") written(command.id, writer.adopt(command.canary));
    else if (command.cmd === "recovery-check") {
      recoveryOf(config, write, gate).then(
        (facts) => write({ event: "recovery-facts", id: "recovery", ok: true, facts }),
        (error: unknown) => write({ event: "recovery-facts", id: "recovery", ok: false, reason: error instanceof Error ? error.message : "no answer" }),
      );
    } else if (command.cmd === "payment-check") {
      const { controlToken, webhookSecret } = command;
      paymentOf(config, write, gate, config.payment ? sessions.get(config.payment.owner) : undefined, controlToken, webhookSecret, config.payment?.other ? sessions.get(config.payment.other) : undefined).then(
        (facts) => write({ event: "payment-facts", id: "payment", ok: true, facts }),
        // A reason could repeat what it was told. Both secrets are struck out of it.
        (error: unknown) => write({ event: "payment-facts", id: "payment", ok: false, reason: [String(controlToken), String(webhookSecret)].reduce((out, secret) => out.split(secret).join("****"), error instanceof Error ? error.message : "no answer") }),
      );
    } else if (command.cmd === "session-check") {
      const { id } = command;
      const scanned = sessions.get(id);
      const identity = scanned?.config;
      const facts = identity ? checkSession(identity, createSender(config, identity, write, undefined, way(identity)), () => Date.now(), undefined, scanned.getsToTest()) : Promise.reject(new Error("that identity is not signed in"));
      facts.then(
        (got) => write({ event: "session-facts", id, ok: true, facts: got }),
        (error: unknown) => write({ event: "session-facts", id, ok: false, reason: error instanceof Error ? error.message : "no answer" }),
      );
    } else if (command.cmd === "second-step") {
      const { id, pages } = command;
      const identity = sessions.get(id)?.config;
      const facts = identity ? checkSecondStep(identity, pages, createSender(config, identity, write, undefined, way(identity)), () => Date.now()) : Promise.reject(new Error("that identity is not signed in"));
      facts.then(
        (got) => write({ event: "second-step", id, ok: true, facts: got }),
        (error: unknown) => write({ event: "second-step", id, ok: false, reason: error instanceof Error ? error.message : "no answer" }),
      );
    } else if (command.cmd === "ask" || command.cmd === "probe") {
      const { id, as, url, headers } = command;
      const key = command.cmd === "probe" ? command.key : undefined;
      const probing = command.cmd === "probe";
      const through = as === null ? server : listeners.get(as);
      const answer: Promise<AskAnswer & { key?: string }> = through ? Promise.resolve().then(() => (probing ? through.probe(url, headers, key) : through.ask(url, headers))) : Promise.reject(new Error("that identity is not signed in"));
      answer.then(
        (got) => write({ event: "answer", id, ok: true, ...got }),
        (error: unknown) => write({ event: "answer", id, ok: false, reason: error instanceof Error ? error.message : "no answer" }),
      );
    } else if (command.cmd === "token-roles") {
      const session = sessions.get(command.id);
      write({ event: "token-roles", id: command.id, facts: session ? tokenRoles(session.credentials()) : [] });
    } else if (command.cmd === "verify") {
      const { id } = command;
      void (sessions.get(id)?.verify() ?? Promise.resolve(false)).then((ok) => write({ event: "verified", id, ok }));
    }
  });

  server.listen(port, "0.0.0.0", () => {
    process.stdout.write(JSON.stringify({ event: "listening", port, allow: config.allow, relays: relays.map((o) => o.port), ca: authority.caPem }) + "\n");
  });
  const stop = () => server.close(() => process.exit(0));
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}

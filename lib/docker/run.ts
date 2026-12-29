import http from "node:http";
import https from "node:https";
import { type Duplex, PassThrough } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import type Docker from "dockerode";
import { getDocker } from "./client";

/**
 * The sandbox every scanner container runs in. Scanners parse content the target controls, so a
 * scanner is treated as something that may be compromised:
 *
 *   - not root, all capabilities dropped, no new privileges
 *   - read-only root filesystem, with a small in-memory /tmp for scratch files
 *   - memory, CPU and process caps
 *   - no network at all unless a scan network is given, and a scan network has no route out
 *     (see createScanNetwork); the egress proxy is the only exit
 *   - host paths mounted read-only
 *
 * One kind of container is not on a scan network and does reach the internet: the one that fetches
 * the public databases of advisories (lib/scan/vuln-db.ts). It is given nothing of the project and
 * nothing of the target, and it is the only one that may write to the volume the databases are kept in.
 *
 * One kind of container keeps a capability: the one that reads what a disposable target sends
 * (`startCapture`). It has that one and no other, and is started only where Docker gives the target
 * itself no way out, because it stands in the network of the target.
 *
 * Every container and network carries the scan label, and cleanupScan() removes whatever carries
 * it. Callers run it in a `finally`, so a failed or killed scan leaves nothing behind.
 */

export const SCAN_LABEL = "qaphela.scan";
export const ROLE_LABEL = "qaphela.role";

export type LogStream = "stdout" | "stderr";
export type LogSink = (stream: LogStream, line: string) => void;

export interface SandboxOptions {
  scanId: string;
  image: string;
  cmd?: string[];
  /** Replaces the image's entrypoint. Used to wrap a tool in `sh -c` so its report can be printed to stdout. */
  entrypoint?: string[];
  env?: Record<string, string>;
  /** Default "65534:65534" (nobody). Set only when an image cannot run without its own user. */
  user?: string;
  /** A scan network name, or "container:<id>" to stand where that container stands. Omitted means no network at all. */
  network?: string;
  /** DNS names for this container on the scan network. */
  aliases?: string[];
  /** Host paths, always mounted read-only. */
  readOnlyMounts?: { hostPath: string; containerPath: string }[];
  /** Named Docker volumes, read-only unless `writable`. Only the databases of advisories are kept in one: it outlives a scan. */
  volumes?: { name: string; containerPath: string; writable?: boolean }[];
  memoryMb?: number;
  cpus?: number;
  pidsLimit?: number;
  tmpfsMb?: number;
  role?: string;
  /** Extra /etc/hosts entries, e.g. "host.docker.internal:host-gateway". */
  extraHosts?: string[];
  onLog?: LogSink;
}

export interface RunOptions extends SandboxOptions {
  timeoutMs?: number;
  /** Cap on collected stdout, so a runaway tool cannot exhaust the worker's memory. */
  maxStdoutBytes?: number;
  signal?: AbortSignal;
}

export interface RunResult {
  exitCode: number;
  stdout: string;
  stdoutTruncated: boolean;
  timedOut: boolean;
  durationMs: number;
}

const NOBODY = "65534:65534";

function createOptions(o: SandboxOptions, capabilities: string[] = []): Docker.ContainerCreateOptions {
  const tmpfsMb = o.tmpfsMb ?? 64;
  return {
    Image: o.image,
    Cmd: o.cmd,
    ...(o.entrypoint ? { Entrypoint: o.entrypoint } : {}),
    // HOME points at the scratch space: many tools write a config or cache directory on start.
    Env: Object.entries({ HOME: "/tmp", ...o.env }).map(([k, v]) => `${k}=${v}`),
    User: o.user ?? NOBODY,
    Tty: false,
    AttachStdout: true,
    AttachStderr: true,
    Labels: { [SCAN_LABEL]: o.scanId, [ROLE_LABEL]: o.role ?? "scanner" },
    HostConfig: {
      NetworkMode: o.network ?? "none",
      ReadonlyRootfs: true,
      CapDrop: ["ALL"],
      ...(capabilities.length > 0 ? { CapAdd: capabilities } : {}),
      SecurityOpt: ["no-new-privileges"],
      Memory: (o.memoryMb ?? 512) * 1024 * 1024,
      NanoCpus: Math.round((o.cpus ?? 1) * 1e9),
      PidsLimit: o.pidsLimit ?? 256,
      Tmpfs: { "/tmp": `rw,nosuid,nodev,size=${tmpfsMb}m` },
      Binds: [...(o.readOnlyMounts ?? []).map((m) => `${m.hostPath}:${m.containerPath}:ro`), ...(o.volumes ?? []).map((v) => `${v.name}:${v.containerPath}:${v.writable ? "rw" : "ro"}`)],
      ...(o.extraHosts ? { ExtraHosts: o.extraHosts } : {}),
      AutoRemove: false,
    },
    NetworkingConfig:
      o.network && o.aliases?.length ? { EndpointsConfig: { [o.network]: { Aliases: o.aliases } } } : undefined,
  };
}

/** Splits a byte stream into lines and hands each to `emit`. `flush()` emits a last unterminated line. */
function lineSplitter(emit: (line: string) => void) {
  let pending = "";
  // A character can be split across two chunks; decoding each chunk alone would break it.
  const decoder = new StringDecoder("utf8");
  return {
    write(chunk: Buffer) {
      pending += decoder.write(chunk);
      let index: number;
      while ((index = pending.indexOf("\n")) >= 0) {
        emit(pending.slice(0, index).replace(/\r$/, ""));
        pending = pending.slice(index + 1);
      }
    },
    flush() {
      if (pending.length > 0) emit(pending.replace(/\r$/, ""));
      pending = "";
    },
  };
}

const ATTACH_TIMEOUT_MS = 15_000;

/** How docker-modem holds the engine's address. Its type definitions leave these out. */
interface EngineAddress {
  protocol: string;
  host?: string;
  port?: number | string;
  ca?: string | Buffer | (string | Buffer)[];
  cert?: string | Buffer;
  key?: string | Buffer;
  getSocketPath(): Promise<string | undefined>;
}

/**
 * Attach to a container with its stdin open. dockerode can do this, but it sends its options as a
 * request body while Docker is switching the connection over, and now and then that body lands in the
 * container's stdin, ahead of and glued to the first line we send. Here there is no body.
 */
async function attachWithStdin(docker: Docker, container: Docker.Container): Promise<Duplex> {
  const engine = docker.modem as unknown as EngineAddress;
  if (engine.protocol === "ssh") throw new Error("A Docker engine reached over ssh is not supported.");
  const socketPath = engine.host ? undefined : await engine.getSocketPath();
  const { host, port, ca, cert, key } = engine;
  const where = socketPath ? { socketPath } : { host, port, ca, cert, key };
  return new Promise((resolve, reject) => {
    const request = (!socketPath && engine.protocol === "https" ? https : http).request({
      ...where,
      method: "POST",
      path: `/containers/${container.id}/attach?stream=1&stdin=1&stdout=1&stderr=1`,
      headers: { connection: "Upgrade", upgrade: "tcp" },
      agent: false,
    });
    const timer = setTimeout(() => request.destroy(new Error("Docker did not attach to the container in time.")), ATTACH_TIMEOUT_MS);
    request.on("upgrade", (_response, socket, head) => {
      clearTimeout(timer);
      if (head.length > 0) socket.unshift(head);
      resolve(socket);
    });
    request.on("response", (response) => {
      clearTimeout(timer);
      response.resume();
      reject(new Error(`Docker refused to attach to the container (${response.statusCode}).`));
    });
    request.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    request.end();
  });
}

async function attach(docker: Docker, container: Docker.Container, onStdout: (c: Buffer) => void, onStderr: (c: Buffer) => void, stdin = false) {
  const stream: NodeJS.ReadWriteStream = stdin ? await attachWithStdin(docker, container) : await container.attach({ stream: true, stdout: true, stderr: true });
  const out = new PassThrough();
  const err = new PassThrough();
  out.on("data", onStdout);
  err.on("data", onStderr);
  docker.modem.demuxStream(stream, out, err);
  const ended = new Promise<void>((resolve) => {
    stream.on("end", () => resolve());
    stream.on("close", () => resolve());
    stream.on("error", () => resolve());
  });
  return { ended, stream };
}

async function forceRemove(container: Docker.Container): Promise<void> {
  try {
    await container.remove({ force: true, v: true });
  } catch {
    // Already gone.
  }
}

/** Run a one-shot tool to completion in the sandbox and return its exit code and stdout. */
export async function runContainer(options: RunOptions, docker: Docker = getDocker()): Promise<RunResult> {
  const maxBytes = options.maxStdoutBytes ?? 32 * 1024 * 1024;
  const chunks: Buffer[] = [];
  let size = 0;
  let truncated = false;
  const outLines = lineSplitter((line) => options.onLog?.("stdout", line));
  const errLines = lineSplitter((line) => options.onLog?.("stderr", line));

  const container = await docker.createContainer(createOptions(options));
  let timer: NodeJS.Timeout | undefined;
  let timedOut = false;
  const kill = () => void container.kill().catch(() => {});
  const onAbort = () => kill();
  const started = performance.now();

  try {
    const { ended } = await attach(
      docker,
      container,
      (chunk) => {
        outLines.write(chunk);
        if (size + chunk.length <= maxBytes) {
          chunks.push(chunk);
          size += chunk.length;
        } else {
          truncated = true;
        }
      },
      (chunk) => errLines.write(chunk),
    );
    options.signal?.addEventListener("abort", onAbort, { once: true });
    await container.start();
    if (options.timeoutMs) {
      timer = setTimeout(() => {
        timedOut = true;
        kill();
      }, options.timeoutMs);
    }
    const { StatusCode } = (await container.wait()) as { StatusCode: number };
    await ended;
    outLines.flush();
    errLines.flush();
    return {
      exitCode: StatusCode,
      stdout: Buffer.concat(chunks).toString("utf8"),
      stdoutTruncated: truncated,
      timedOut,
      durationMs: Math.round(performance.now() - started),
    };
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", onAbort);
    await forceRemove(container);
  }
}

export interface ServiceHandle {
  id: string;
  /** The loopback port Docker gave a published container port, or null. */
  hostPort(containerPort: number): Promise<number | null>;
  /** Resolves when a line matching the predicate has been logged, or rejects after the timeout or if the service exits. */
  waitForLine(predicate: (line: string) => boolean, timeoutMs: number): Promise<string>;
  /** Write one line to the service's stdin. Only for a service started with `stdin`. The line is never logged. */
  send(line: string): void;
  stop(): Promise<void>;
}

export interface ServiceOptions extends SandboxOptions {
  /** More networks to join before start. Used only by the egress proxy, which must reach the target. */
  egressNetworks?: string[];
  /**
   * A container port to publish on this machine's loopback address, on a port Docker picks. Used
   * only by the out-of-band listener, which a local target must be able to call.
   */
  publishPort?: number;
  /** Keep stdin open, for `send()`. */
  stdin?: boolean;
  /** Keep no copy of the output in Docker's own log files. The worker still reads it as it is printed. */
  unlogged?: boolean;
}

/** Startup lines kept for `waitForLine` to look back over. A service can print for an hour after that. */
const SEEN_LINES = 200;

/** Why nothing may stand in the network of this container to read it, or null. Asked of Docker now. */
export async function captureProblem(containerId: string, docker: Docker = getDocker()): Promise<string | null> {
  const info = await docker.getContainer(containerId).inspect();
  if (!info.State.Running) return "the container of the target is not running";
  const names = Object.keys(info.NetworkSettings.Networks);
  if (names.length === 0) return "the container of the target is on no network";
  const networks = await Promise.all(names.map((name) => docker.getNetwork(name).inspect() as Promise<{ Internal?: boolean; Driver?: string }>));
  const open = names.filter((_, at) => networks[at]?.Internal !== true || networks[at]?.Driver !== "bridge");
  return open.length === 0 ? null : `the network ${open.join(", ")} of the target has a way out, and what reads there would have it too. In the compose file, the network needs "internal: true"`;
}

/**
 * Start the container that reads what the container of a target sends. It stands in the network of that
 * container, which is the only place where that can be read. It gets the capability to read packets,
 * which no other container of Qaphela has, and needs root inside for it: a capability does not reach
 * another user without a file that carries it. It is not started where the target has a way out.
 */
export async function startCapture(options: Pick<ServiceOptions, "scanId" | "image" | "env" | "onLog"> & { targetContainerId: string }, docker: Docker = getDocker()): Promise<ServiceHandle> {
  const { targetContainerId, ...rest } = options;
  const problem = await captureProblem(targetContainerId, docker);
  if (problem) throw new Error(`Not started: ${problem}.`);
  return launch({ ...rest, role: "capture", network: `container:${targetContainerId}`, user: "0:0", memoryMb: 384, pidsLimit: 64, stdin: true, unlogged: true }, docker, ["NET_RAW"]);
}

/** Start a long-lived container (the egress proxy, later ZAP) in the sandbox. */
export const startService = (options: ServiceOptions, docker: Docker = getDocker()): Promise<ServiceHandle> => launch(options, docker);

async function launch(options: ServiceOptions, docker: Docker, capabilities: string[] = []): Promise<ServiceHandle> {
  const create = createOptions(options, capabilities);
  if (options.stdin) Object.assign(create, { OpenStdin: true, AttachStdin: true, StdinOnce: false });
  if (options.unlogged) create.HostConfig = { ...create.HostConfig, LogConfig: { Type: "none", Config: {} } };
  if (options.publishPort) {
    const port = `${options.publishPort}/tcp`;
    create.ExposedPorts = { [port]: {} };
    create.HostConfig = { ...create.HostConfig, PortBindings: { [port]: [{ HostIp: "127.0.0.1", HostPort: "" }] } };
  }
  const container = await docker.createContainer(create);

  const seen: string[] = [];
  const waiters = new Set<{ predicate: (line: string) => boolean; resolve: (line: string) => void }>();
  let exited = false;
  const exitListeners = new Set<() => void>();
  const record = (stream: LogStream) => (line: string) => {
    if (stream === "stdout") {
      if (seen.length < SEEN_LINES) seen.push(line);
      for (const waiter of waiters) {
        if (waiter.predicate(line)) {
          waiters.delete(waiter);
          waiter.resolve(line);
        }
      }
    }
    options.onLog?.(stream, line);
  };
  const outLines = lineSplitter(record("stdout"));
  const errLines = lineSplitter(record("stderr"));
  let input: NodeJS.ReadWriteStream | null = null;

  try {
    const { ended, stream } = await attach(docker, container, (c) => outLines.write(c), (c) => errLines.write(c), options.stdin);
    if (options.stdin) input = stream;
    void ended.then(() => {
      outLines.flush();
      errLines.flush();
      exited = true;
      for (const listener of exitListeners) listener();
    });
    for (const name of options.egressNetworks ?? []) await docker.getNetwork(name).connect({ Container: container.id });
    await container.start();
  } catch (error) {
    await forceRemove(container);
    throw error;
  }

  return {
    id: container.id,
    async hostPort(containerPort) {
      const info = await container.inspect();
      const bound = info.NetworkSettings.Ports[`${containerPort}/tcp`]?.[0]?.HostPort;
      return bound ? Number(bound) : null;
    },
    waitForLine(predicate, timeoutMs) {
      const already = seen.find(predicate);
      if (already !== undefined) return Promise.resolve(already);
      if (exited) return Promise.reject(new Error("The service exited before it was ready."));
      return new Promise<string>((resolve, reject) => {
        const waiter = {
          predicate,
          resolve: (line: string) => {
            clearTimeout(timer);
            exitListeners.delete(onExit);
            resolve(line);
          },
        };
        const onExit = () => {
          clearTimeout(timer);
          waiters.delete(waiter);
          reject(new Error("The service exited before it was ready."));
        };
        const timer = setTimeout(() => {
          waiters.delete(waiter);
          exitListeners.delete(onExit);
          reject(new Error(`The service was not ready after ${timeoutMs} ms.`));
        }, timeoutMs);
        waiters.add(waiter);
        exitListeners.add(onExit);
      });
    },
    send(line) {
      if (!input || exited) throw new Error("The service is not taking input.");
      input.write(`${line}\n`);
    },
    stop: () => forceRemove(container),
  };
}

export function scanNetworkName(scanId: string): string {
  return `qaphela-scan-${scanId}`;
}

/**
 * A network for one scan. `Internal: true` means Docker gives it no gateway to the outside:
 * a container attached only to this network can talk to its neighbours and to nothing else.
 */
export async function createScanNetwork(scanId: string, docker: Docker = getDocker()): Promise<string> {
  const name = scanNetworkName(scanId);
  await docker.createNetwork({
    Name: name,
    Driver: "bridge",
    Internal: true,
    Labels: { [SCAN_LABEL]: scanId },
  });
  return name;
}

export interface CleanupResult {
  containers: number;
  networks: number;
}

/**
 * Remove every container and network that carries a scan label. With a scan id, only that scan's;
 * without one, every scan's (the worker does this on start, to clear anything a crash left).
 */
export async function cleanupScan(scanId: string | null, docker: Docker = getDocker()): Promise<CleanupResult> {
  const label = scanId ? `${SCAN_LABEL}=${scanId}` : SCAN_LABEL;
  const filters = { label: [label] };
  const containers = await docker.listContainers({ all: true, filters });
  await Promise.all(containers.map((c) => forceRemove(docker.getContainer(c.Id))));
  const networks = await docker.listNetworks({ filters });
  let removed = 0;
  for (const n of networks) {
    try {
      await docker.getNetwork(n.Id).remove();
      removed++;
    } catch {
      // Still in use or already gone; the next cleanup takes it.
    }
  }
  return { containers: containers.length, networks: removed };
}

/** How many containers and networks still carry this scan's label. Zero after a correct cleanup. */
export async function leftovers(scanId: string, docker: Docker = getDocker()): Promise<CleanupResult> {
  const filters = { label: [`${SCAN_LABEL}=${scanId}`] };
  const [containers, networks] = await Promise.all([
    docker.listContainers({ all: true, filters }),
    docker.listNetworks({ filters }),
  ]);
  return { containers: containers.length, networks: networks.length };
}

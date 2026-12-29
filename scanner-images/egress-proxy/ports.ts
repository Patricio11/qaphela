import net from "node:net";
import { type Hello, HELLOS } from "./hellos.ts";

/**
 * What listens beside the web application, on a registered host (ROADMAP.md, Phase 8). No dependency.
 *
 * The proxy opens the connections itself, so the scope cannot be left: the host is one that a person
 * registered, the address is the one the proxy already uses for it, and the only thing that varies is
 * the port. No tool in a container is handed a way to another host.
 *
 * For every port: one connection. Where it opens, what the service says by itself is read (an SSH or
 * FTP server names itself). Some services are then asked one question that only reads, each only on the
 * port where it is expected: which, and how the answer is read, is in hellos.ts. Nothing is sent that
 * writes, that carries a password or that guesses one.
 */

export interface PortFact {
  port: number;
  /** What the service said before anything was sent to it. Empty: nothing, in the time it was given. */
  banner: string;
  /** What was asked, by its kind, and what the answer was read as. Null: nothing was asked and the service is none of these. */
  hello: { kind: Hello; is: boolean; open: boolean | null; answer: string } | null;
  /**
   * Asked for a target on this computer only. The proxy reaches such a target through Docker, which
   * also reaches what listens on the loopback address alone, so an open port does not say that anybody
   * else reaches it. "network": the port also answered on a network address of this computer.
   * "this-computer": every network address of this computer refused it. Absent: it was not asked, or one of them gave no answer, so it is not known.
   */
  reach?: Reach;
}

export type Reach = "network" | "this-computer";

export interface PortsFacts {
  host: string;
  /** How many ports were asked. */
  asked: number;
  open: PortFact[];
  /** Ports that gave no answer at all in time: a firewall dropped the request, or the host is slow. */
  silent: number;
  /** Ports left out because the scan had sent as many requests as it may. */
  leftOut: number;
}

export interface PortsInput {
  /** The registered host, as it is named in the scope. */
  host: string;
  /** The address the proxy uses for it. */
  upstreamHost: string;
  ports: number[];
  /** Network addresses of this computer, for a target that is on it. Each open port is asked there too. */
  also?: string[];
  /** True when this computer has an address that is not in `also`. Then nothing can say that no other machine reaches a port. */
  alsoLeft?: boolean;
  /** Milliseconds to wait before the next connection may start. */
  pace: () => number;
  /** One request of the scan's budget. False: none is left. */
  take: () => boolean;
  connectMs?: number;
  bannerMs?: number;
  /** For a test. */
  connect?: (port: number, host: string) => net.Socket;
  onOpen?: (fact: PortFact) => void;
}

/** The most ports one command may name. */
export const MOST_PORTS = 2000;
const AT_ONCE = 12;
const READ_MAX = 512;
/** The most that is read of an answer. Longer ones are read as far as this. */
const ANSWER_MAX = 16_384;
/** How long a service is given to take the last word. */
const BYE_MS = 300;
export const SHOWN_MAX = 200;

/** What a service said, as text a person can read: printable ASCII, everything else a dot, cut. */
export function shown(bytes: Buffer): string {
  return bytes
    .subarray(0, READ_MAX)
    .toString("latin1")
    .replace(/\r?\n/g, "\\n")
    .replace(/[^\x20-\x7e]/g, ".")
    .slice(0, SHOWN_MAX)
    .replace(/(\\n|\.)+$/, "");
}

/** A valid list of ports, each once, in order. Null: the list is no such list. */
export function portList(raw: unknown): number[] | null {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MOST_PORTS) return null;
  if (!raw.every((port) => Number.isInteger(port) && port >= 1 && port <= 65535)) return null;
  return [...new Set(raw as number[])].sort((a, b) => a - b);
}

/** An address of a private network, written as four numbers. Nothing else is asked beside the registered host. */
export function privateAddresses(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const one = /^(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}\.\d{1,3}$/;
  return [...new Set(raw.filter((address): address is string => typeof address === "string" && one.test(address)))].slice(0, MOST_ADDRESSES);
}
export const MOST_ADDRESSES = 8;

/** The addresses of a command that may be asked, and whether any was left out: too many of them, or not of a private network. */
export function addressesToAsk(raw: unknown): { also: string[]; alsoLeft: boolean } {
  const also = privateAddresses(raw);
  return { also, alsoLeft: Array.isArray(raw) && new Set(raw).size > also.length };
}

/** Windows tries a refused connection again for about two seconds before it says so: a shorter wait reads it as silence. */
const REFUSAL_MS = 4000;

/** Whether a connection to this address opens. No byte is sent. */
function knock(input: PortsInput, port: number, address: string): Promise<"open" | "refused" | "silent"> {
  return new Promise((resolve) => {
    const socket = (input.connect ?? ((p, h) => net.connect(p, h)))(port, address);
    let done = false;
    const end = (result: "open" | "refused" | "silent") => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    };
    const timer = setTimeout(() => end("silent"), REFUSAL_MS);
    socket.once("connect", () => end("open"));
    socket.on("error", (error: NodeJS.ErrnoException) => end(error.code === "ECONNREFUSED" ? "refused" : "silent"));
  });
}

/**
 * Whether another machine could reach an open port of this computer. "this-computer" lowers a finding, so it
 * is said only when every address of the computer was asked and refused. One that gave no answer may be a
 * firewall in front of a port that is open to others.
 */
async function reachOf(input: PortsInput, port: number): Promise<Reach | undefined> {
  const addresses = input.also ?? [];
  const asked: Promise<"open" | "refused" | "silent">[] = [];
  for (const address of addresses) {
    if (!input.take()) break;
    const wait = input.pace();
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
    asked.push(knock(input, port, address));
  }
  const answers = await Promise.all(asked);
  if (answers.includes("open")) return "network";
  return addresses.length > 0 && !input.alsoLeft && answers.length === addresses.length && answers.every((one) => one === "refused") ? "this-computer" : undefined;
}

type Probe = { state: "closed" | "silent" } | { state: "open"; fact: PortFact };

function probe(input: PortsInput, port: number): Promise<Probe> {
  const connectMs = input.connectMs ?? 1500;
  const bannerMs = input.bannerMs ?? 1500;
  return new Promise((resolve) => {
    const socket = (input.connect ?? ((p, h) => net.connect(p, h)))(port, input.upstreamHost);
    const hello = HELLOS[port];
    let phase: "connecting" | "greeting" | "answer" | "echo" = "connecting";
    let done = false;
    let read: Buffer = Buffer.alloc(0);
    let banner = "";
    let timer: ReturnType<typeof setTimeout>;
    const wait = (next: () => void, ms: number) => {
      clearTimeout(timer);
      timer = setTimeout(next, ms);
    };
    const end = (result: Probe) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (phase === "answer" && hello?.bye && !socket.destroyed && socket.writable) {
        socket.end(Buffer.from(hello.bye, "latin1"));
        setTimeout(() => socket.destroy(), BYE_MS).unref();
      } else socket.destroy();
      resolve(result);
    };
    const found = (fact: Omit<PortFact, "port">) => end({ state: "open", fact: { port, ...fact } });
    const answered = () => {
      if (!hello) return found({ banner, hello: null });
      const { said, ...reading } = hello.read(read.toString("latin1"));
      if (phase === "answer" && reading.open && hello.echo !== undefined && !socket.destroyed) {
        phase = "echo";
        socket.write(Buffer.from(hello.echo, "latin1"));
        return wait(answered, bannerMs);
      }
      // Asked at once, it had no time to speak first: what it said instead of an answer is its greeting.
      if (hello.atOnce && !reading.is) banner = shown(read);
      found({ banner, hello: { kind: hello.kind, ...reading, answer: said } });
    };
    const ask = () => {
      if (!hello) return;
      phase = "answer";
      read = Buffer.alloc(0);
      socket.write(Buffer.from(hello.send, "latin1"));
      wait(answered, bannerMs);
    };
    /** The service said nothing by itself, or said it: now the question, where there is one for this port. */
    const greeted = (gone = false) => {
      const said = read.toString("latin1");
      banner = shown(read);
      if (!hello) return found({ banner, hello: null });
      if (hello.after ? !hello.after.test(said) : said !== "") {
        // Some say unasked what the question is for. Then the line made from it stands in place of what they said.
        const { said: answer, ...reading } = hello.read(said);
        return found(reading.is ? { banner: "", hello: { kind: hello.kind, ...reading, answer } } : { banner, hello: null });
      }
      if (gone) return found({ banner, hello: null });
      ask();
    };
    const over = () => (phase === "connecting" ? end({ state: "closed" }) : phase === "greeting" ? greeted(true) : answered());
    timer = setTimeout(() => end({ state: "silent" }), connectMs);
    socket.once("connect", () => {
      if (hello?.atOnce) return ask();
      phase = "greeting";
      // A service that waits for the client is given less time to speak first.
      wait(() => greeted(), hello && !hello.after ? Math.min(bannerMs, 400) : bannerMs);
    });
    socket.on("data", (chunk: Buffer) => {
      if (done) return;
      const most = phase === "greeting" ? READ_MAX : ANSWER_MAX;
      read = Buffer.concat([read, chunk]).subarray(0, most);
      if (phase === "echo") return answered();
      if (phase === "answer") {
        if (read.length >= most || hello?.whole?.(read.toString("latin1"))) return answered();
        // One line, and a little longer for an answer of more than one.
        if (!hello?.whole && read.includes(0x0a)) wait(answered, 80);
      } else if (read.length >= most || read.includes(0x0a)) wait(() => greeted(), 80);
    });
    socket.on("error", over);
    socket.on("close", over);
  });
}

/** Ask every port of the list once, a few at a time and no faster than the scan may send. */
export async function checkPorts(input: PortsInput): Promise<PortsFacts> {
  const facts: PortsFacts = { host: input.host, asked: 0, open: [], silent: 0, leftOut: 0 };
  const queue = [...input.ports];
  const worker = async () => {
    for (;;) {
      const port = queue.shift();
      if (port === undefined) return;
      if (!input.take()) {
        facts.leftOut += 1 + queue.splice(0).length;
        return;
      }
      const wait = input.pace();
      if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
      facts.asked++;
      const result = await probe(input, port);
      if (result.state === "silent") facts.silent++;
      if (result.state === "open") {
        const reach = await reachOf(input, port);
        const fact = reach ? { ...result.fact, reach } : result.fact;
        facts.open.push(fact);
        input.onOpen?.(fact);
      }
    }
  };
  await Promise.all(Array.from({ length: AT_ONCE }, worker));
  facts.open.sort((a, b) => a.port - b.port);
  return facts;
}

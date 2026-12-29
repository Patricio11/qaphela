/**
 * Reads what the container of a target sends, from inside that container's own network, and prints
 * cleaned facts (facts.ts), one JSON line each. It is told on standard input to hold while Qaphela's
 * own probes run there, and to finish.
 *
 * The packets are kept in the memory of this container only, in two files of a few megabytes that are
 * written over. They are never printed and are gone when the container is.
 *
 * To know that it reads at all, it opens a connection of its own from the target's address to the
 * target's address, on a port where nothing listens, and waits until it has read that. It does so when
 * it starts, and again at the end: then everything before it has been read too.
 */
import { spawn } from "node:child_process";
import net from "node:net";
import { networkInterfaces } from "node:os";
import { createInterface } from "node:readline";
import { BETWEEN, factsOf, fieldsOf, FIELDS, PROTOCOLS, teller } from "./facts.ts";

/** Addresses whose traffic is left out: the proxy of the scan. */
const skip = (JSON.parse(process.env.QAPHELA_CAPTURE_SKIP ?? "[]") as string[]).filter((one) => net.isIP(one) !== 0);
const own = new Set(Object.values(networkInterfaces()).flatMap((list) => list ?? []).filter((one) => !one.internal).map((one) => one.address));
const self = [...own].find((one) => net.isIPv4(one));
const SELF_PORT = 1;
const say = (value: object) => process.stdout.write(`${JSON.stringify(value)}\n`);

if (!self) {
  say({ event: "failed", why: "the container of the target has no address" });
  process.exit(1);
}

const filter = [`(not net 127.0.0.0/8 or src port 53)`, ...skip.map((one) => `not host ${one}`)].join(" and ");
const tshark = spawn(
  "tshark",
  ["-i", "any", "-p", "-n", "-l", "-Q", "-P", "-s", "4096", "-w", "/tmp/c.pcapng", "-b", "filesize:8192", "-b", "files:2", "--only-protocols", PROTOCOLS.join(","), "-f", filter, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", `aggregator=${BETWEEN}`, ...FIELDS.flatMap((name) => ["-e", name])],
  { stdio: ["ignore", "pipe", "pipe"] },
);

const told = teller();
let packets = 0;
let held = false;
let ending = false;
let awaited: (() => void) | null = null;
let lastWords = "";

createInterface({ input: tshark.stdout }).on("line", (line) => {
  const at = fieldsOf(line);
  if (at && at["tcp.dstport"] === String(SELF_PORT) && at["ip.src"] === self && at["ip.dst"] === self) {
    awaited?.();
    return;
  }
  packets++;
  if (held) return;
  for (const fact of factsOf(line, own)) if (told.tell(fact, performance.now())) say(fact);
});
// Its own words hold no packet. The last are kept for the reason when it stops.
createInterface({ input: tshark.stderr }).on("line", (line) => {
  lastWords = line.slice(0, 300);
});
tshark.on("error", (error) => {
  say({ event: "failed", why: error.message });
  process.exit(1);
});
tshark.on("exit", (code) => {
  if (ending) return;
  say({ event: "failed", why: `TShark stopped (${code}): ${lastWords}` });
  process.exit(1);
});

/** Resolves true when a connection of our own was read, false when it was not in time. */
async function reads(withinMs: number): Promise<boolean> {
  let seen = false;
  awaited = () => {
    seen = true;
  };
  for (const until = performance.now() + withinMs; !seen && performance.now() < until; ) {
    const socket = net.connect({ host: self, port: SELF_PORT, localAddress: self });
    socket.on("error", () => {});
    socket.on("connect", () => socket.destroy());
    await new Promise((resolve) => setTimeout(resolve, 250));
    socket.destroy();
  }
  awaited = null;
  return seen;
}

createInterface({ input: process.stdin }).on("line", (line) => {
  const word = line.trim();
  // What was sent before the word is read first, so that nothing of the target is lost and nothing of a probe is kept.
  if (word === "hold") void reads(5_000).then(() => ((held = true), say({ event: "held" })));
  else if (word === "go on") void reads(5_000).then(() => ((held = false), say({ event: "going on" })));
  else if (word === "finish")
    void reads(10_000).then((seen) => {
      ending = true;
      tshark.kill("SIGTERM");
      say(seen ? { event: "end", packets, full: told.full } : { event: "failed", why: "it no longer read what the target sends" });
      process.exit(0);
    });
});

if (await reads(20_000)) say({ event: "listening" });
else {
  say({ event: "failed", why: `it read nothing. ${lastWords}` });
  process.exit(1);
}

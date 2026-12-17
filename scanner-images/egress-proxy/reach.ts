/**
 * What can be reached from here? Run by the worker inside the network of a container (Docker's
 * `--network container:<id>`), so it stands exactly where that container stands and touches nothing in it.
 * It opens connections and closes them, sends no data, and prints one line of JSON.
 */
import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";

type Try = { what: "internet" | "host" | "gateway"; to: string; result: string };
const asked = JSON.parse(process.env.QAPHELA_REACH ?? "{}") as { internet?: string[]; names?: string[]; host?: string[]; gateway?: string[]; ports?: number[]; resolveHost?: string };
const WAIT_MS = 4_000;

const connect = (host: string, port: number) =>
  new Promise<string>((resolve) => {
    const socket = net.connect({ host, port });
    const done = (result: string) => {
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(WAIT_MS, () => done("timeout"));
    socket.on("connect", () => done("connected"));
    socket.on("error", (error: NodeJS.ErrnoException) => done(error.code ?? "error"));
  });

const lookup = (name: string) =>
  Promise.race([
    dns.lookup(name, { family: 4 }).then(
      (one) => one.address,
      (error: NodeJS.ErrnoException) => error.code ?? "error",
    ),
    new Promise<string>((resolve) => setTimeout(() => resolve("timeout"), WAIT_MS)),
  ]);

/** `absent`: what it means when there is no such file. Null: it could not be read. */
const read = <T>(path: string, parse: (lines: string[]) => T, absent: T | null): T | null => {
  try {
    return parse(fs.readFileSync(path, "utf8").trim().split("\n"));
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? absent : null;
  }
};

const address = asked.resolveHost ? await lookup(asked.resolveHost) : null;
const hostAddress = address !== null && net.isIPv4(address) ? address : null;
const hosts = [...(asked.host ?? []), ...(hostAddress ? [hostAddress] : [])];
const ports = asked.ports ?? [];
const tries: Try[] = await Promise.all([
  ...(asked.internet ?? []).map(async (to): Promise<Try> => {
    const at = to.lastIndexOf(":");
    return { what: "internet", to, result: await connect(to.slice(0, at), Number(to.slice(at + 1))) };
  }),
  ...(asked.names ?? []).map(async (name): Promise<Try> => ({ what: "internet", to: `a name server, which knew ${name}`, result: await lookup(name) })),
  ...hosts.flatMap((host) => ports.map(async (port): Promise<Try> => ({ what: "host", to: `${host}:${port}`, result: await connect(host, port) }))),
  ...(asked.gateway ?? []).flatMap((host) => ports.map(async (port): Promise<Try> => ({ what: "gateway", to: `${host}:${port}`, result: await connect(host, port) }))),
]);

const ip = (hex: string) => (hex.match(/../g) ?? []).reverse().map((two) => parseInt(two, 16)).join(".");
// Columns: the interface, where to, the gateway. A route with a gateway, or to everywhere, leads out.
const routes = read("/proc/net/route", (lines) => lines.slice(1).map((line) => line.split(/\s+/)).map(([, to = "", gateway = ""]) => ({ out: !/^0+$/.test(gateway) || /^0+$/.test(to), to: ip(to) })), null);
const ipv6 = read("/proc/net/if_inet6", (lines) => lines.filter((line) => line !== "" && !/\slo$/.test(line)).map((line) => line.split(/\s+/)[0] ?? ""), []);
process.stdout.write(JSON.stringify({ event: "reach", hostAddress, routes, ipv6, tries }) + "\n");

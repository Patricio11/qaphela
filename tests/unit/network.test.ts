import net from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { COMMON_PORTS, named, normaliseNetwork, portsFor } from "@/lib/engine/normalisers/network";
import { ownAddresses } from "@/lib/scan/egress";
import { HELLOS } from "@/scanner-images/egress-proxy/hellos";
import { addressesToAsk, checkPorts, MOST_PORTS, portList, type PortFact, type PortsFacts, privateAddresses, shown } from "@/scanner-images/egress-proxy/ports";

const facts = (...open: PortFact[]): PortsFacts => ({ host: "shop.example", asked: 60, open, silent: 0, leftOut: 0 });
const port = (number: number, banner = "", hello: PortFact["hello"] = null): PortFact => ({ port: number, banner, hello });
/** A service that was asked, with what it answered, read as the proxy reads it. */
const asked = (number: number, answer: string): PortFact => {
  const { said, ...reading } = HELLOS[number]!.read(answer);
  return port(number, "", { kind: HELLOS[number]!.kind, ...reading, answer: said });
};
const there = { ownPorts: [443], local: false };

describe("what listens beside the application, as findings", () => {
  it("leaves the application's own port alone", () => {
    expect(normaliseNetwork(facts(port(443)), there)).toEqual([]);
  });

  it("reports Redis that answers PING without a password, as seen and high", () => {
    const [draft, ...rest] = normaliseNetwork(facts(asked(6379, "+PONG\r\n")), there);
    expect(rest).toEqual([]);
    expect(draft).toMatchObject({ ruleId: "network:no-password:redis", category: "network", severity: "high", confidence: "high", cwe: "CWE-306", location: { kind: "host", value: "shop.example", port: 6379, protocol: "tcp" } });
    expect(draft?.evidence).toEqual({ kind: "text", text: expect.stringContaining("Sent: PING\nAnswer: +PONG") });
  });

  it("and the safe twin: Redis that asks for a password is an open port and no more", () => {
    const [draft] = normaliseNetwork(facts(asked(6379, "-NOAUTH Authentication required.\r\n")), there);
    expect(draft).toMatchObject({ ruleId: "network:open-port", severity: "medium" });
    expect(draft?.description).toContain("So it does ask who is there");
  });

  it("rates the Docker API without a password critical", () => {
    const [draft] = normaliseNetwork(facts(asked(2375, 'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"ApiVersion":"1.51"}')), there);
    expect(draft).toMatchObject({ ruleId: "network:no-password:docker", severity: "critical" });
  });

  it("reads an old SSH version from the banner, and says that it rests on the number", () => {
    const [draft] = normaliseNetwork(facts(port(2222, "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13")), there);
    expect(draft).toMatchObject({ ruleId: "network:old-ssh", severity: "medium", confidence: "low", restsOn: "version" });
    expect(draft?.title).toContain("OpenSSH 6.6");
  });

  it("and the safe twin: a current SSH server is an open port for managing the host, low", () => {
    const [draft] = normaliseNetwork(facts(port(22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")), there);
    expect(draft).toMatchObject({ ruleId: "network:open-port", severity: "low" });
    expect(draft?.title).toBe("Port 22 is open beside the application (SSH)");
  });

  it("reports a protocol in the clear: FTP by its banner with high confidence, Telnet by its port with low", () => {
    const [ftp, telnet] = normaliseNetwork(facts(port(21, "220 ProFTPD Server (FTP) ready"), port(23, "...")), there);
    expect(ftp).toMatchObject({ ruleId: "network:plain-protocol", severity: "medium", confidence: "high" });
    expect(telnet).toMatchObject({ ruleId: "network:plain-protocol", confidence: "low" });
    expect(telnet?.title).toContain("usually listens");
  });

  it("reports SSH protocol 1 as high", () => {
    expect(normaliseNetwork(facts(port(22, "SSH-1.5-OpenSSH_3.4")), there)[0]).toMatchObject({ ruleId: "network:plain-protocol", severity: "high" });
  });

  it("says usually for a port whose service did not name itself", () => {
    const [draft] = normaliseNetwork(facts(port(5432)), there);
    expect(draft?.title).toBe("Port 5432 is open beside the application (usually PostgreSQL)");
    expect(draft?.severityReasons.join(" ")).toContain("rests on the port number");
  });

  it("on this machine an open port is information, and says why; a service without a password stays high", () => {
    const [redis, postgres] = normaliseNetwork(facts(port(5432), asked(6379, "+PONG\r\n")), { ownPorts: [80], local: true }).sort((a, b) => a.ruleId.localeCompare(b.ruleId));
    expect(redis).toMatchObject({ severity: "high" });
    expect(postgres).toMatchObject({ severity: "info" });
    expect(postgres?.severityReasons.join(" ")).toContain("same machine");
  });

  it("gives each port its own finding and the same port the same finding twice", () => {
    const one = normaliseNetwork(facts(port(5432), port(3306)), there);
    const again = normaliseNetwork(facts(port(5432)), there);
    expect(new Set(one.map((draft) => draft.fingerprint)).size).toBe(2);
    expect(again[0]?.fingerprint).toBe(one.find((draft) => draft.title.includes("5432"))?.fingerprint);
  });

  it("knows a service by what it says", () => {
    expect(named("SSH-2.0-dropbear_2022.83")).toMatchObject({ name: "SSH", version: "dropbear_2022.83" });
    expect(named("220 mail.example ESMTP Postfix")).toMatchObject({ name: "SMTP" });
    expect(named("hello")).toBeNull();
  });

  it("asks more ports on Deep, each once", () => {
    expect(new Set(COMMON_PORTS).size).toBe(COMMON_PORTS.length);
    const deep = portsFor("deep");
    expect(deep.length).toBeGreaterThan(1024);
    expect(deep.length).toBeLessThanOrEqual(MOST_PORTS);
    expect(new Set(deep).size).toBe(deep.length);
    expect(portsFor("standard")).toEqual(COMMON_PORTS);
  });
});

describe("the port check of the proxy", () => {
  const servers: net.Server[] = [];
  const got: string[] = [];
  const listen = (onClient: (socket: net.Socket) => void) =>
    new Promise<number>((resolve) => {
      const server = net.createServer((socket) => {
        socket.on("error", () => {});
        onClient(socket);
      });
      servers.push(server);
      server.listen(0, "127.0.0.1", () => resolve((server.address() as net.AddressInfo).port));
    });
  let ssh = 0;
  let quiet = 0;
  let redis = 0;
  let closed = 0;

  beforeAll(async () => {
    ssh = await listen((socket) => socket.write("SSH-2.0-OpenSSH_6.6.1\r\n"));
    quiet = await listen(() => {});
    redis = await listen((socket) => socket.on("data", (chunk) => (got.push(chunk.toString()), socket.write("+PONG\r\n"))));
    closed = await listen(() => {});
    await new Promise<void>((resolve) => servers.pop()?.close(() => resolve()));
  });
  afterAll(() => Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve)))));

  const run = (ports: number[], over: Partial<Parameters<typeof checkPorts>[0]> = {}) => checkPorts({ host: "shop.example", upstreamHost: "127.0.0.1", ports, pace: () => 0, take: () => true, connectMs: 500, bannerMs: 300, ...over });

  it("finds what is open, reads what a service says, and sends nothing to a port it has no line for", async () => {
    const result = await run([ssh, quiet, closed]);
    expect(result.asked).toBe(3);
    expect(result.open).toEqual([{ port: ssh, banner: "SSH-2.0-OpenSSH_6.6.1", hello: null }, { port: quiet, banner: "", hello: null }].sort((a, b) => a.port - b.port));
    expect(result.host).toBe("shop.example");
  });

  it("sends its one line only to the port where that service is expected", async () => {
    // The stand-in listens on a port of its own, so the line is sent to it through a connection that is named 6379.
    const result = await run([6379], { connect: () => net.connect(redis, "127.0.0.1") });
    expect(result.open).toEqual([{ port: 6379, banner: "", hello: { kind: "redis", is: true, open: true, answer: "+PONG" } }]);
    expect(got).toEqual([HELLOS[6379]?.send]);
  });

  it("connects to the address it was given and to no other, whatever the ports are", async () => {
    const hosts = new Set<string>();
    await run([ssh, closed, 6379], { connect: (p, h) => (hosts.add(h), net.connect(p === 6379 ? closed : p, "127.0.0.1")) });
    expect([...hosts]).toEqual(["127.0.0.1"]);
  });

  it("stops at the budget of the scan and counts what it left out", async () => {
    let left = 1;
    const result = await run([ssh, quiet, closed], { take: () => left-- > 0 });
    expect(result.asked).toBe(1);
    expect(result.leftOut).toBe(2);
  });

  it("takes a list of ports only when every one is a port, and each once", () => {
    expect(portList([443, 22, 22])).toEqual([22, 443]);
    for (const bad of [[], [0], [65536], [1.5], ["22"], "22", null, Array.from({ length: MOST_PORTS + 1 }, (_, at) => at + 1)]) expect(portList(bad)).toBeNull();
  });

  it("shows what a service said as text a person can read", () => {
    expect(shown(Buffer.from("SSH-2.0-x\r\n"))).toBe("SSH-2.0-x");
    expect(shown(Buffer.from([0xff, 0xfb, 0x01, 0x41]))).toBe("...A");
    expect(shown(Buffer.from("a".repeat(900))).length).toBe(200);
  });
});

describe("whether anybody else reaches a port of this computer", () => {
  const here = { ownPorts: [443], local: true };
  const redis = (reach?: PortFact["reach"]): PortFact => ({ ...asked(6379, "+PONG\r\n"), ...(reach ? { reach } : {}) });

  it("rates a service on this computer only as low and says so", () => {
    const [draft] = normaliseNetwork(facts(redis("this-computer")), here);
    expect(draft).toMatchObject({ severity: "low", confidence: "high" });
    expect(draft?.title).toContain("on this computer only");
    expect(draft?.severityReasons.join(" ")).toContain("no other machine reaches it");
  });

  it("keeps it high where the network address answered too, and as one and the same finding", () => {
    const [onNetwork] = normaliseNetwork(facts(redis("network")), here);
    const [onComputer] = normaliseNetwork(facts(redis("this-computer")), here);
    expect(onNetwork).toMatchObject({ severity: "high" });
    expect(onNetwork?.fingerprint).toBe(onComputer?.fingerprint);
  });

  it("does not call an open database port mere information when the network reaches it", () => {
    expect(normaliseNetwork(facts({ ...port(3306), reach: "network" }), here)[0]).toMatchObject({ severity: "medium" });
    expect(normaliseNetwork(facts({ ...port(3306), reach: "this-computer" }), here)[0]).toMatchObject({ severity: "info" });
  });

  it("asks each open port on the network address: open there, refused there, or nothing told", async () => {
    // The gateway has 1, 2 and 3 open. The network address opens 1 and refuses 2. Port 3 meets another error.
    const connect = (number: number, host: string) => {
      const socket = new net.Socket();
      queueMicrotask(() => {
        if (host === "gateway" ? number <= 3 : number === 1) socket.emit("connect");
        else socket.emit("error", Object.assign(new Error("no"), { code: number === 2 ? "ECONNREFUSED" : "EHOSTUNREACH" }));
      });
      return socket;
    };
    const found = await checkPorts({ host: "localhost", upstreamHost: "gateway", ports: [1, 2, 3], also: ["192.168.1.5"], pace: () => 0, take: () => true, connect, bannerMs: 20 });
    expect(found.open.map((one) => one.reach)).toEqual(["network", "this-computer", undefined]);
  });

  it("takes addresses of a private network only", () => {
    expect(privateAddresses(["192.168.1.5", "10.0.0.2", "172.20.0.1", "8.8.8.8", "172.32.0.1", "example.com", "169.254.169.254", 7])).toEqual(["192.168.1.5", "10.0.0.2", "172.20.0.1"]);
    expect(privateAddresses("10.0.0.1")).toEqual([]);
  });
});

describe("a port is called this computer's only when every address said so", () => {
  const facts = async (answers: Record<string, string>, more: { alsoLeft?: boolean; take?: () => boolean } = {}) => {
    const connect = (_: number, host: string) => {
      const socket = new net.Socket();
      const answer = answers[host];
      queueMicrotask(() => (host === "gateway" || answer === "open" ? socket.emit("connect") : socket.emit("error", Object.assign(new Error("no"), { code: answer }))));
      return socket;
    };
    return (await checkPorts({ host: "localhost", upstreamHost: "gateway", ports: [6379], also: Object.keys(answers), pace: () => 0, take: () => true, connect, bannerMs: 20, ...more })).open[0]?.reach;
  };

  it("not when one refuses and another gives no answer", async () => {
    expect(await facts({ "10.0.0.1": "ECONNREFUSED", "10.0.0.2": "ECONNREFUSED" })).toBe("this-computer");
    expect(await facts({ "10.0.0.1": "ECONNREFUSED", "10.0.0.2": "ETIMEDOUT" })).toBeUndefined();
    expect(await facts({ "10.0.0.1": "ETIMEDOUT", "10.0.0.2": "open" })).toBe("network");
  });

  it("not when an address was left out, or the budget ended before the last one", async () => {
    expect(await facts({ "10.0.0.1": "ECONNREFUSED" }, { alsoLeft: true })).toBeUndefined();
    let left = 2;
    expect(await facts({ "10.0.0.1": "ECONNREFUSED", "10.0.0.2": "ECONNREFUSED" }, { take: () => left-- > 0 })).toBeUndefined();
    expect(addressesToAsk(["10.0.0.1", "8.8.4.4"])).toEqual({ also: ["10.0.0.1"], alsoLeft: true });
    expect(addressesToAsk(["10.0.0.1", "10.0.0.1"])).toEqual({ also: ["10.0.0.1"], alsoLeft: false });
    expect(addressesToAsk(Array.from({ length: 9 }, (_, at) => `10.0.0.${at}`)).alsoLeft).toBe(true);
    expect(addressesToAsk(undefined)).toEqual({ also: [], alsoLeft: false });
  });

  it("asks on the networks that others are on, and not on one inside this computer", () => {
    const at = (address: string, internal = false) => [{ address, internal, family: "IPv4" }] as never;
    expect(ownAddresses({ "Wi-Fi 2": at("192.168.101.252"), "vEthernet (WSL (Hyper-V firewall))": at("172.17.112.1"), "vEthernet (Office LAN)": at("10.1.1.1"), docker0: at("172.17.0.1"), veth1a2b3c4: at("172.17.0.9"), "br-lan": at("192.168.1.1"), Ethernet: at("169.254.3.3"), lo: at("127.0.0.1", true), wan: at("8.8.4.4") })).toEqual(["192.168.101.252", "10.1.1.1", "192.168.1.1", "8.8.4.4"]);
  });
});

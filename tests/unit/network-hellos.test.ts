import net from "node:net";
import { afterAll, describe, expect, it } from "vitest";
import { COMMON_PORTS, normaliseNetwork } from "@/lib/engine/normalisers/network";
import { type Hello, HELLOS } from "@/scanner-images/egress-proxy/hellos";
import { checkPorts, type PortFact } from "@/scanner-images/egress-proxy/ports";

const bin = (digits: string) => Buffer.from(digits.replace(/ /g, ""), "hex").toString("latin1");
const read = (port: number, answer: string) => HELLOS[port]!.read(answer);
const drafts = (fact: PortFact, local = false) => normaliseNetwork({ host: "shop.example", asked: 1, open: [fact], silent: 0, leftOut: 0 }, { ownPorts: [], local });
const factOf = (port: number, answer: string, more: Partial<PortFact> = {}): PortFact => {
  const { said, ...reading } = read(port, answer);
  return { port, banner: "", hello: { kind: HELLOS[port]!.kind, ...reading, answer: said }, ...more };
};
/** One OP_MSG answer of MongoDB. Only its head and the words in it are read. */
const mongo = (words: string) => {
  const head = Buffer.alloc(16);
  head.writeInt32LE(16 + 5 + words.length, 0);
  head.writeInt32LE(1, 8);
  head.writeInt32LE(2013, 12);
  return head.toString("latin1") + "\0".repeat(5) + words;
};
const kafka = (topics: { name: string; error?: number }[]) => {
  const i32 = (n: number) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };
  const i16 = (n: number) => { const b = Buffer.alloc(2); b.writeInt16BE(n); return b; };
  const word = (s: string) => Buffer.concat([i16(s.length), Buffer.from(s)]);
  const body = Buffer.concat([
    i32(0x51617068), i32(0), i32(1), i32(1), word("kafka.internal"), i32(9092), i16(-1), word("cluster"), i32(1), i32(topics.length),
    ...topics.flatMap((one) => [i16(one.error ?? 0), word(one.name), Buffer.from([0]), i32(1), i16(0), i32(0), i32(1), i32(1), i32(1), i32(1), i32(1)]),
  ]);
  return Buffer.concat([i32(body.length), body]).toString("latin1");
};

/** What an open service answers, and what the safe one does. The answers were seen from the real products, but for Dubbo and Checkmk. */
const CASES: { port: number; kind: Hello; open: string; safe: string; severity: string; here: string; rule?: string }[] = [
  { port: 6379, kind: "redis", open: "+PONG\r\n", safe: "-NOAUTH Authentication required.\r\n", severity: "high", here: "low" },
  { port: 11211, kind: "memcached", open: "VERSION 1.6.21\r\n", safe: "ERROR\r\n", severity: "high", here: "low" },
  { port: 9200, kind: "elasticsearch", open: 'HTTP/1.0 200 OK\r\nX-elastic-product: Elasticsearch\r\n\r\n{"cluster_name":"c","tagline":"You Know, for Search"}', safe: 'HTTP/1.0 401 Unauthorized\r\n\r\n{"error":{"type":"security_exception"}}', severity: "high", here: "low" },
  { port: 2375, kind: "docker", open: 'HTTP/1.0 200 OK\r\nApi-Version: 1.51\r\nServer: Docker/28.3.3 (linux)\r\n\r\n{"ApiVersion":"1.51"}', safe: "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<h1>Welcome</h1>", severity: "critical", here: "medium" },
  { port: 27017, kind: "mongodb", open: mongo("totalLinesWritten"), safe: mongo("errmsg\0Command getLog requires authentication"), severity: "high", here: "low" },
  { port: 2181, kind: "zookeeper", open: "Environment:\nzookeeper.version=3.9.7-0cc\nhost.name=planted-secret\nuser.home=/home/planted-secret\n", safe: "envi is not executed because it is not in the whitelist.\n", severity: "high", here: "low" },
  { port: 9092, kind: "kafka", open: kafka([{ name: "orders" }]), safe: "", severity: "high", here: "low" },
  { port: 5005, kind: "jdwp", open: "JDWP-Handshake", safe: "", severity: "critical", here: "medium" },
  { port: 873, kind: "rsync", open: "backup         \tnightly\nsite           \t\n@RSYNCD: EXIT\n", safe: "@RSYNCD: EXIT\n", severity: "medium", here: "info" },
  { port: 3310, kind: "clamav", open: "/nonexistent/qaphela: File path check failure: No such file or directory. ERROR\n", safe: "", severity: "medium", here: "info" },
  { port: 11300, kind: "beanstalkd", open: "OK 900\r\n---\ncurrent-jobs-urgent: 0\ncurrent-jobs-ready: 4\ncmd-peek: 0\n", safe: "UNKNOWN_COMMAND\r\n", severity: "high", here: "low" },
  { port: 20880, kind: "dubbo", open: "Please input help\r\n trace [service] [method] [times] - Trace the service.\r\ndubbo>", safe: "help\r\n", severity: "high", here: "low" },
  { port: 6556, kind: "checkmk", open: "<<<check_mk>>>\nVersion: 2.3\nHostname: planted-secret\n", safe: "16", severity: "medium", here: "info" },
  { port: 4369, kind: "epmd", open: `${bin("00001111")}name rabbit at port 25672\n`, safe: bin("00001111"), severity: "low", here: "info" },
  { port: 25, kind: "smtp", open: "250-mail.example\r\n250-SIZE 10240000\r\n250 8BITMIME\r\n", safe: "250-mail.example\r\n250-STARTTLS\r\n250 8BITMIME\r\n", severity: "low", here: "info", rule: "network:mail-without-tls" },
  { port: 5432, kind: "postgres", open: bin("52 00000008 00000000"), safe: bin("52 00000017 0000000a") + "SCRAM-SHA-256\0\0", severity: "high", here: "low" },
  { port: 1883, kind: "mqtt", open: bin("20020000"), safe: bin("20020005"), severity: "high", here: "low" },
];

describe("what a service answered to its one question", () => {
  it.each(CASES)("$kind: open is a finding, and the safe answer is an open port and no more", ({ port, kind, open, safe, severity, here, rule }) => {
    expect(HELLOS[port]?.kind).toBe(kind);
    const [draft, ...rest] = drafts(factOf(port, open));
    expect(rest).toEqual([]);
    expect(draft).toMatchObject({ ruleId: rule ?? `network:no-password:${kind}`, severity, confidence: "high" });
    expect(drafts(factOf(port, open, { reach: "this-computer" }), true)[0]).toMatchObject({ ruleId: draft?.ruleId, fingerprint: draft?.fingerprint, severity: here });
    expect(drafts(factOf(port, safe))[0]?.ruleId).toBe("network:open-port");
  });

  it("has a case here for every service, and a port that is asked on Standard", () => {
    expect(new Set(CASES.map((one) => one.kind))).toEqual(new Set(Object.values(HELLOS).map((one) => one.kind)));
    for (const port of Object.keys(HELLOS)) expect(COMMON_PORTS).toContain(Number(port));
  });

  it("does not take a web server, or a service that repeats what it is sent, for any of them", () => {
    for (const [port, hello] of Object.entries(HELLOS)) {
      const web = `HTTP/1.1 ${hello.send.startsWith("GET") ? "200 OK" : "400 Bad Request"}\r\nConnection: close\r\n\r\n<h1>ok</h1>`;
      expect(hello.read(web), port).toMatchObject({ is: false, open: null });
      expect(drafts(factOf(Number(port), web))[0]).toMatchObject({ ruleId: "network:open-port", severity: "info", title: `Port ${port} is open beside the application (a web server)` });
      if (hello.kind !== "jdwp") expect(hello.read(hello.send), port).toMatchObject({ is: false, open: null });
    }
  });

  it("does not trip over an answer that is cut, empty or noise", () => {
    for (const { port, open } of CASES) {
      for (let length = 0; length < open.length; length += 3) expect(() => read(port, open.slice(0, length))).not.toThrow();
      for (const noise of ["", "\0", "\xff".repeat(64), bin("7fffffff7fffffff7fffffff7fffffff7fffffff7fffffff")]) expect(read(port, noise), `${port}`).toMatchObject({ is: false, open: null });
    }
  });

  it("keeps the settings of a server out of the evidence", () => {
    for (const port of [2181, 6556]) expect(JSON.stringify(drafts(factOf(port, CASES.find((one) => one.port === port)!.open)))).not.toContain("planted-secret");
  });

  it("sends no password: PostgreSQL gets a name only, and MQTT neither", () => {
    expect(HELLOS[5432]?.send.slice(8)).toBe("user\0postgres\0database\0postgres\0application_name\0qaphela\0\0");
    // The flags of CONNECT: a clean session, and no user name and no password.
    expect(HELLOS[1883]?.send.charCodeAt(9)).toBe(0x02);
  });

  it("does not call Kafka open when it names no topic, or only topics this client may not see", () => {
    expect(read(9092, kafka([]))).toMatchObject({ is: true, open: null });
    expect(read(9092, kafka([{ name: "secret", error: 29 }]))).toMatchObject({ is: true, open: null });
  });

  it("names a service that answered in its protocol, and no longer says usually", () => {
    const [draft] = drafts(factOf(27017, mongo("requires authentication")));
    expect(draft?.title).toBe("Port 27017 is open beside the application (MongoDB)");
    expect(draft?.description).toContain("So it does ask who is there.");
    expect(draft?.severityReasons.join(" ")).not.toContain("did not name itself");
  });

  it("says when a mail server takes a password without encryption", () => {
    expect(read(587, "250-mail\r\n250 AUTH PLAIN LOGIN\r\n")).toMatchObject({ open: true, said: "STARTTLS is not offered, and a sign-in is offered before it" });
  });
});

describe("the question on the wire", () => {
  const servers: net.Server[] = [];
  const clients: net.Socket[] = [];
  afterAll(() => {
    for (const client of clients) client.destroy();
    return Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve))));
  });
  /** The answer to a check of `port`, whose service is a stand-in on another port. */
  const ask = async (port: number, onClient: (socket: net.Socket, got: (text: string) => void) => void) => {
    let got = "";
    const at = await new Promise<number>((resolve) => {
      const server = net.createServer((socket) => {
        clients.push(socket);
        socket.on("error", () => {});
        onClient(socket, (text) => (got += text));
      });
      servers.push(server);
      server.listen(0, "127.0.0.1", () => resolve((server.address() as net.AddressInfo).port));
    });
    const facts = await checkPorts({ host: "shop.example", upstreamHost: "x", ports: [port], pace: () => 0, take: () => true, bannerMs: 300, connect: () => net.connect(at, "127.0.0.1") });
    return { fact: facts.open[0], got: () => got };
  };

  it("greets the Java debugger at once, because a JVM hangs up on a client that waits", async () => {
    const { fact } = await ask(5005, (socket) => {
      const patience = setTimeout(() => socket.destroy(), 200);
      let read = "";
      socket.on("data", (chunk) => {
        read += chunk.toString("latin1");
        if (read !== "JDWP-Handshake") return;
        clearTimeout(patience);
        socket.write(read);
      });
    });
    expect(fact?.hello).toMatchObject({ kind: "jdwp", is: true, open: true });
  });

  it("and does not take a service that repeats everything for one", async () => {
    const { fact } = await ask(5005, (socket) => socket.pipe(socket));
    expect(fact?.hello).toMatchObject({ is: false, open: null });
  });

  it("still reads the greeting of another service on that port", async () => {
    const { fact } = await ask(5005, (socket) => socket.write("SSH-2.0-OpenSSH_9.6\r\n"));
    expect(fact?.banner).toBe("SSH-2.0-OpenSSH_9.6");
  });

  it("asks a service that speaks first only after its own greeting, and takes its leave", async () => {
    const mail = await ask(25, (socket, got) => {
      socket.write("220 mail.example ESMTP Postfix\r\n");
      socket.on("data", (chunk) => (got(chunk.toString()), chunk.toString().startsWith("EHLO") && socket.write("250-mail.example\r\n250 STARTTLS\r\n")));
    });
    expect(mail.fact?.hello).toMatchObject({ kind: "smtp", is: true, open: false });
    await expect.poll(mail.got).toBe("EHLO x\r\nQUIT\r\n");
    const other = await ask(25, (socket, got) => (socket.write("hello there\r\n"), socket.on("data", (chunk) => got(chunk.toString()))));
    expect(other.fact).toMatchObject({ banner: "hello there", hello: null });
    expect(other.got()).toBe("");
  });

  it("reads a report that is given unasked, and keeps no more of it than one line", async () => {
    const { fact, got } = await ask(6556, (socket, sent) => (socket.on("data", (chunk) => sent(chunk.toString())), socket.end("<<<check_mk>>>\nHostname: planted-secret\n")));
    expect(fact).toMatchObject({ banner: "", hello: { kind: "checkmk", is: true, open: true } });
    expect(JSON.stringify(fact)).not.toContain("planted-secret");
    expect(got()).toBe("");
  });
});

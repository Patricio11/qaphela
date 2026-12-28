import type { Hello, PortFact, PortsFacts } from "@/scanner-images/egress-proxy/ports";
import { fingerprint } from "../fingerprint";
import type { ObservationDraft, Severity } from "../types";

/**
 * What listens beside the web application, to observations (ROADMAP.md, Phase 8). Pure.
 *
 * Three things are told apart, because they are not equally certain. That a port takes a connection
 * was seen. That a service answers without a password was seen too, with one line that only reads.
 * That a service is old is read from the version it names, and a distribution can repair a version
 * without changing its number: such a finding says so and has low confidence.
 *
 * A port says nothing certain about what listens on it. Where the service did not name itself, the
 * finding says "usually", and never more.
 */

const TOOL = "network";

/** The ports asked on the Standard profile: where the services are usually found that a web application has beside it. */
export const COMMON_PORTS = [
  21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 514, 587, 636, 873, 993, 995, 1080, 1433, 1521, 1883, 2049, 2181, 2222, 2375, 2376, 2379, 3000, 3306, 3389, 4369, 5000, 5432, 5601, 5672, 5900, 5984,
  6379, 6443, 7001, 8000, 8008, 8080, 8081, 8088, 8200, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9200, 9300, 9418, 10250, 11211, 15672, 25565, 27017, 50000,
];

/** Deep: every port up to 1024 as well. */
export function portsFor(profile: string): number[] {
  if (profile !== "deep") return [...COMMON_PORTS];
  return [...new Set([...Array.from({ length: 1024 }, (_, at) => at + 1), ...COMMON_PORTS])].sort((a, b) => a - b);
}

type Kind = "data" | "admin" | "plain" | "other";

/** What is usually found on a port, and what kind of thing that is. */
const USUAL: Record<number, { name: string; kind: Kind }> = {
  21: { name: "FTP", kind: "plain" },
  22: { name: "SSH", kind: "admin" },
  23: { name: "Telnet", kind: "plain" },
  25: { name: "SMTP", kind: "other" },
  53: { name: "DNS", kind: "other" },
  110: { name: "POP3", kind: "plain" },
  111: { name: "RPC portmapper", kind: "admin" },
  135: { name: "Windows RPC", kind: "admin" },
  139: { name: "NetBIOS file sharing", kind: "admin" },
  143: { name: "IMAP", kind: "plain" },
  389: { name: "LDAP", kind: "data" },
  445: { name: "SMB file sharing", kind: "admin" },
  873: { name: "rsync", kind: "data" },
  1433: { name: "Microsoft SQL Server", kind: "data" },
  1521: { name: "Oracle Database", kind: "data" },
  1883: { name: "MQTT", kind: "data" },
  2049: { name: "NFS", kind: "data" },
  2181: { name: "ZooKeeper", kind: "data" },
  2375: { name: "the Docker API without TLS", kind: "admin" },
  2376: { name: "the Docker API", kind: "admin" },
  2379: { name: "etcd", kind: "data" },
  3306: { name: "MySQL or MariaDB", kind: "data" },
  3389: { name: "Remote Desktop", kind: "admin" },
  4369: { name: "the Erlang port mapper", kind: "admin" },
  5432: { name: "PostgreSQL", kind: "data" },
  5601: { name: "Kibana", kind: "admin" },
  5672: { name: "RabbitMQ", kind: "data" },
  5900: { name: "VNC", kind: "admin" },
  5984: { name: "CouchDB", kind: "data" },
  6379: { name: "Redis", kind: "data" },
  6443: { name: "the Kubernetes API", kind: "admin" },
  9042: { name: "Cassandra", kind: "data" },
  9092: { name: "Kafka", kind: "data" },
  9200: { name: "Elasticsearch", kind: "data" },
  9300: { name: "Elasticsearch, between nodes", kind: "data" },
  10250: { name: "the Kubernetes kubelet", kind: "admin" },
  11211: { name: "Memcached", kind: "data" },
  15672: { name: "the RabbitMQ management screen", kind: "admin" },
  27017: { name: "MongoDB", kind: "data" },
};

/** What a service that speaks first called itself. Null: it did not, or not in a way that is known here. */
export function named(banner: string): { name: string; kind: Kind; version: string | null } | null {
  const ssh = /^SSH-(\d+\.\d+)-(\S+)/.exec(banner);
  if (ssh) return { name: "SSH", kind: "admin", version: ssh[2] ?? null };
  if (/^220[ -].*\b(ftp|ftpd|filezilla)\b/i.test(banner)) return { name: "FTP", kind: "plain", version: null };
  if (/^220[ -].*\b(e?smtp|postfix|exim|sendmail)\b/i.test(banner)) return { name: "SMTP", kind: "other", version: null };
  if (/^\+OK\b/.test(banner)) return { name: "POP3", kind: "plain", version: null };
  if (/^\* OK\b/.test(banner)) return { name: "IMAP", kind: "plain", version: null };
  if (/mysql_native_password|caching_sha2_password|MariaDB/.test(banner)) return { name: "MySQL or MariaDB", kind: "data", version: null };
  if (/^RFB \d{3}\.\d{3}/.test(banner)) return { name: "VNC", kind: "admin", version: null };
  if (/^HTTP\/\d/.test(banner)) return { name: "a web server", kind: "other", version: null };
  return null;
}

const WORD: Record<Hello, string> = { redis: "Redis", memcached: "Memcached", elasticsearch: "Elasticsearch", docker: "the Docker API" };
const SENT: Record<Hello, string> = { redis: "PING", memcached: "version", elasticsearch: "GET /", docker: "GET /version" };

/** True when the answer to the one line shows that the service serves anybody who connects. */
export function servesAnybody(kind: Hello, answer: string): boolean {
  switch (kind) {
    case "redis":
      return answer.startsWith("+PONG");
    case "memcached":
      return /^VERSION \S/.test(answer);
    case "elasticsearch":
      return /^HTTP\/\d\.\d 200\b/.test(answer) && /cluster_name|"tagline"|X-elastic-product/i.test(answer);
    case "docker":
      return /^HTTP\/\d\.\d 200\b/.test(answer);
  }
}

const GAIN: Record<Hello, string> = {
  redis: "Anybody who can connect can read and change every key, and on many installations write files as the user Redis runs as.",
  memcached: "Anybody who can connect can read and change everything that is cached, which often includes sessions.",
  elasticsearch: "Anybody who can connect can read, and usually change, every index.",
  docker: "Anybody who can connect can start a container that mounts the disk of the host, which is control of the host.",
};
const FIX: Record<Hello, string> = {
  redis: "Bind Redis to the address the application uses and not to every interface, set `requirepass` or an ACL user, and close the port in the firewall.",
  memcached: "Bind Memcached to the address the application uses (`-l 127.0.0.1`), or close the port in the firewall. Memcached has no password by default.",
  elasticsearch: "Switch the security features of Elasticsearch on, so that a request needs a user, and close the port in the firewall.",
  docker: "Do not serve the Docker API over plain TCP. Use the local socket, or TLS with client certificates on port 2376, and close port 2375.",
};

export interface NetworkContext {
  /** The ports the application itself is served on: those are expected. */
  ownPorts: number[];
  /** True when the host is this machine: then nothing here shows what the internet can reach. */
  local: boolean;
}

function evidenceOf(host: string, fact: PortFact): string {
  const lines = [`${host}:${fact.port} took a TCP connection.`];
  if (fact.banner) lines.push(`It said, before anything was sent: ${fact.banner}`);
  else lines.push("It said nothing before anything was sent.");
  if (fact.hello) lines.push(`Sent: ${SENT[fact.hello.kind]}`, `Answer: ${fact.hello.answer || "(none)"}`);
  return lines.join("\n");
}

const VANTAGE_LOCAL = "The scan ran on the same machine as the target, so this shows what that machine can reach, and not what the internet can.";
const VANTAGE_NETWORK = "The target is on the computer that ran the scan. The port also answered on that computer's network address, so another machine on the network reaches it unless a firewall stops it.";
const VANTAGE_HERE = "It listens on this computer only: the computer's network address refused the connection, so no other machine reaches it. The scan reached it because it ran on the same computer.";
const VANTAGE = "It was reached from where the scan ran. Whether the internet reaches it depends on the firewall in front of the host.";

/** OpenSSH older than this is no longer repaired by its project. A distribution may still repair its own package. */
const OPENSSH_OLD = 8;

export function normaliseNetwork(facts: PortsFacts, context: NetworkContext): ObservationDraft[] {
  const drafts: ObservationDraft[] = [];
  for (const fact of facts.open) {
    if (context.ownPorts.includes(fact.port)) continue;
    // Where the reach was told apart, it decides. Where it was not, a target on this machine stays as uncertain as it is.
    const here = fact.reach === "this-computer";
    const local = fact.reach ? here : context.local;
    const vantage = fact.reach === "network" ? VANTAGE_NETWORK : here ? VANTAGE_HERE : context.local ? VANTAGE_LOCAL : VANTAGE;
    const self = named(fact.banner);
    const usual = USUAL[fact.port];
    const service = self ?? usual ?? null;
    const what = self ? self.name : usual ? `usually ${usual.name}` : "a service that did not name itself";
    const where = `${facts.host}:${fact.port}`;
    const base = { tool: TOOL, toolSeverity: null, category: "network" as const, location: { kind: "host" as const, value: facts.host, port: fact.port, protocol: "tcp" }, references: [], evidence: { kind: "text" as const, text: evidenceOf(facts.host, fact) } };
    const print = (rule: string) => fingerprint({ kind: "host", category: "network", ruleFamily: rule, host: facts.host, port: fact.port, protocol: "tcp" });

    // Seen: it serves anybody.
    if (fact.hello && servesAnybody(fact.hello.kind, fact.hello.answer)) {
      const kind = fact.hello.kind;
      const severity: Severity = here ? (kind === "docker" ? "medium" : "low") : kind === "docker" ? "critical" : "high";
      drafts.push({
        ...base,
        ruleId: `network:no-password:${kind}`,
        fingerprint: print(`network:no-password:${kind}`),
        title: `${WORD[kind]} on port ${fact.port} answers without a password${here ? ", on this computer only" : ""}`,
        cwe: "CWE-306",
        severity,
        severityReasons: [`${WORD[kind]} answered a request that only reads, from a client that gave no password.`, here ? "Only a program or a person on this computer can use that." : GAIN[kind], vantage],
        confidence: "high",
        description: `${where} took a connection, and ${WORD[kind]} answered \`${SENT[kind]}\` without asking who was there. ${here ? `Today only what runs on this computer reaches it. The same settings on a server that listens on its network address would mean: ${GAIN[kind]}` : GAIN[kind]} Only that one line was sent: nothing was read out and nothing was changed.`,
        remediation: FIX[kind],
      });
      continue;
    }

    // Seen in what it said: a protocol that sends everything in the clear.
    const sshOne = /^SSH-1\./.test(fact.banner);
    if (sshOne || service?.kind === "plain") {
      const name = sshOne ? "SSH protocol 1" : (service?.name ?? "a plain-text service");
      const sure = sshOne || self !== null;
      drafts.push({
        ...base,
        ruleId: `network:plain-protocol`,
        fingerprint: print("network:plain-protocol"),
        title: sure ? `${name} is offered on port ${fact.port}` : `Port ${fact.port} is open, where ${name} usually listens`,
        cwe: "CWE-319",
        severity: here ? "info" : local ? "low" : sshOne ? "high" : "medium",
        severityReasons: [sshOne ? "SSH protocol 1 is broken: its sessions can be read and changed on the way." : `${name} sends the password and everything after it in the clear, so whoever sits on the way reads them.`, ...(sure ? [] : ["The service did not name itself: this rests on the port number."]), vantage],
        confidence: sure ? "high" : "low",
        description: `${where} took a connection. ${sure ? `The service named itself as ${name}.` : `The service did not name itself, and ${name} is what usually listens on this port.`} ${sshOne ? "Protocol 1 of SSH has been broken for many years." : `${name} has no encryption of its own.`}`,
        remediation: sshOne ? "Allow protocol 2 only." : `Switch ${name} off, or replace it with its encrypted form (SFTP, SSH, or the same protocol over TLS), and close the port in the firewall.`,
      });
      continue;
    }

    // Read from the version it names.
    const openssh = /^OpenSSH_(\d+)\.(\d+)/.exec(self?.version ?? "");
    if (openssh && Number(openssh[1]) < OPENSSH_OLD) {
      drafts.push({
        ...base,
        ruleId: "network:old-ssh",
        fingerprint: print("network:old-ssh"),
        title: `The SSH server on port ${fact.port} names an old version (OpenSSH ${openssh[1]}.${openssh[2]})`,
        cwe: "CWE-1104",
        severity: here ? "info" : local ? "low" : "medium",
        severityReasons: [`The server names itself OpenSSH ${openssh[1]}.${openssh[2]}, which its project no longer repairs.`, "This rests on the version number only: a distribution can repair its package without changing the number, so look at the installed package before acting.", vantage],
        confidence: "low",
        restsOn: "version",
        description: `${where} took a connection and the server said \`${fact.banner}\`. OpenSSH ${openssh[1]}.${openssh[2]} is older than version ${OPENSSH_OLD}, and weaknesses found since then are repaired only in newer versions or by the distribution.`,
        remediation: "Update the SSH server with the updates of the operating system, or move to a release of the system that is still supported. Allow sign-in from the addresses that need it only.",
      });
      continue;
    }

    // Seen: the port is open, and it is not the application's.
    const kind = service?.kind ?? "other";
    const severity: Severity = local ? "info" : kind === "data" ? "medium" : kind === "admin" ? "low" : "info";
    const refused = fact.hello && fact.hello.answer ? ` It answered \`${SENT[fact.hello.kind]}\` with \`${fact.hello.answer.slice(0, 80)}\`, so it does ask who is there.` : "";
    drafts.push({
      ...base,
      ruleId: "network:open-port",
      fingerprint: print("network:open-port"),
      title: here ? `Port ${fact.port} listens on this computer only (${what})` : `Port ${fact.port} is open beside the application (${what})`,
      cwe: "CWE-668",
      severity,
      severityReasons: [
        kind === "data" ? "A database, a cache or a queue is meant for the application, and every other client that reaches it can try passwords and known weaknesses on it." : kind === "admin" ? "A port for managing the host is a way in for whoever has, or guesses, a sign-in." : "An open port that the application does not need is one more thing to keep repaired.",
        ...(self ? [] : usual ? ["The service did not name itself: what it is rests on the port number."] : []),
        vantage,
      ],
      confidence: "high",
      description: `${where} took a connection, and it is not a port the application is registered on. What listens there: ${what}.${refused} That the port is open was seen. Nothing was sent that signs in or guesses a password.`,
      remediation: here ? "Nothing to do for this computer. On a server, keep it bound to the local address." : "If the application or its operators need this port, allow only their addresses in the firewall. If nothing needs it, stop the service or bind it to the local address.",
    });
  }
  return drafts;
}

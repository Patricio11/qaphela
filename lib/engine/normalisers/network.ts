import type { Hello } from "@/scanner-images/egress-proxy/hellos";
import type { PortFact, PortsFacts } from "@/scanner-images/egress-proxy/ports";
import { fingerprint } from "../fingerprint";
import type { ObservationDraft, Severity } from "../types";

/**
 * What listens beside the web application, to observations (ROADMAP.md, Phase 8). Pure.
 *
 * Three things are told apart, because they are not equally certain. That a port takes a connection
 * was seen. That a service answers without a password was seen too, with one question that only reads
 * (`scanner-images/egress-proxy/hellos.ts` asks it and reads the answer).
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
  5005, 3310, 6379, 6443, 6556, 7001, 8000, 8008, 8080, 8081, 8088, 8200, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9200, 9300, 9418, 10250, 11211, 11300, 15672, 20880, 25565, 27017, 50000,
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
  3310: { name: "the ClamAV virus scanner", kind: "admin" },
  4369: { name: "the Erlang port mapper", kind: "admin" },
  5005: { name: "the Java debugger", kind: "admin" },
  5432: { name: "PostgreSQL", kind: "data" },
  5601: { name: "Kibana", kind: "admin" },
  5672: { name: "RabbitMQ", kind: "data" },
  5900: { name: "VNC", kind: "admin" },
  5984: { name: "CouchDB", kind: "data" },
  6379: { name: "Redis", kind: "data" },
  6443: { name: "the Kubernetes API", kind: "admin" },
  6556: { name: "the Checkmk agent", kind: "admin" },
  9042: { name: "Cassandra", kind: "data" },
  9092: { name: "Kafka", kind: "data" },
  9200: { name: "Elasticsearch", kind: "data" },
  9300: { name: "Elasticsearch, between nodes", kind: "data" },
  10250: { name: "the Kubernetes kubelet", kind: "admin" },
  11211: { name: "Memcached", kind: "data" },
  11300: { name: "the Beanstalk queue", kind: "data" },
  15672: { name: "the RabbitMQ management screen", kind: "admin" },
  20880: { name: "Apache Dubbo", kind: "admin" },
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
  if (/^@RSYNCD: \d/.test(banner)) return { name: "rsync", kind: "data", version: null };
  if (/is not allowed to connect to this (MySQL|MariaDB) server|mysql_native_password|caching_sha2_password|MariaDB/.test(banner)) return { name: "MySQL or MariaDB", kind: "data", version: null };
  if (/^RFB \d{3}\.\d{3}/.test(banner)) return { name: "VNC", kind: "admin", version: null };
  if (/^HTTP\/\d/.test(banner)) return { name: "a web server", kind: "other", version: null };
  return null;
}

interface Known {
  name: string;
  kind: Kind;
  /** What was sent, as a person reads it. */
  sent: string;
  /** What it means that it serves whoever connects. */
  open: {
    rule: string;
    /** After the name and the port. */
    title: string;
    cwe: string;
    severity: Severity;
    /** Where only this computer reaches it. */
    here: Severity;
    /** What was seen, as the first reason. */
    seen: string;
    gain: string;
    fix: string;
  };
}

const noPassword = (kind: Hello, name: string, of: Pick<Known["open"], "severity" | "here" | "gain" | "fix">): Known["open"] => ({
  rule: `network:no-password:${kind}`,
  title: "answers without a password",
  cwe: "CWE-306",
  seen: `${name} answered a request that only reads, from a client that gave no password.`,
  ...of,
});

/** The services that are asked a question, and what an open one means. */
const KNOWN: Record<Hello, Known> = {
  redis: {
    name: "Redis", kind: "data", sent: "PING",
    open: noPassword("redis", "Redis", {
      severity: "high", here: "low",
      gain: "Anybody who can connect can read and change every key, and on many installations write files as the user Redis runs as.",
      fix: "Bind Redis to the address the application uses and not to every interface, set `requirepass` or an ACL user, and close the port in the firewall.",
    }),
  },
  memcached: {
    name: "Memcached", kind: "data", sent: "version",
    open: noPassword("memcached", "Memcached", {
      severity: "high", here: "low",
      gain: "Anybody who can connect can read and change everything that is cached, which often includes sessions.",
      fix: "Bind Memcached to the address the application uses (`-l 127.0.0.1`), or close the port in the firewall. Memcached has no password by default.",
    }),
  },
  elasticsearch: {
    name: "Elasticsearch", kind: "data", sent: "GET /",
    open: noPassword("elasticsearch", "Elasticsearch", {
      severity: "high", here: "low",
      gain: "Anybody who can connect can read, and usually change, every index.",
      fix: "Switch the security features of Elasticsearch on, so that a request needs a user, and close the port in the firewall.",
    }),
  },
  docker: {
    name: "the Docker API", kind: "admin", sent: "GET /version",
    open: noPassword("docker", "The Docker API", {
      severity: "critical", here: "medium",
      gain: "Anybody who can connect can start a container that mounts the disk of the host, which is control of the host.",
      fix: "Do not serve the Docker API over plain TCP. Use the local socket, or TLS with client certificates on port 2376, and close port 2375.",
    }),
  },
  mongodb: {
    name: "MongoDB", kind: "data", sent: "getLog for the start-up warnings",
    open: noPassword("mongodb", "MongoDB", {
      severity: "high", here: "low",
      gain: "It answered a command that is kept for administrators, so access control is off: anybody who can connect can read, change and delete every database.",
      fix: "Create an administrator, set `security.authorization: enabled` in `mongod.conf`, bind MongoDB to the address the application uses (`net.bindIp`), and close the port in the firewall.",
    }),
  },
  zookeeper: {
    name: "ZooKeeper", kind: "data", sent: "envi",
    open: noPassword("zookeeper", "ZooKeeper", {
      severity: "high", here: "low",
      gain: "It shows its settings, paths and versions to anybody. ZooKeeper has no sign-in of its own by default, so whoever connects can usually read and change what the systems behind it are configured with, too. That part was not tried.",
      fix: "Take `envi` out of `4lw.commands.whitelist` in `zoo.cfg`, bind the client port to the address the systems behind it use (`clientPortAddress`), close it in the firewall, and require SASL.",
    }),
  },
  kafka: {
    name: "Kafka", kind: "data", sent: "a request for the names of the topics",
    open: noPassword("kafka", "Kafka", {
      severity: "high", here: "low",
      gain: "Whoever connects sees every topic that is named, and unless access rules say otherwise reads its messages and writes new ones. That part was not tried.",
      fix: "Give the listener a sign-in (`SASL_SSL` in place of `PLAINTEXT`), switch an authorizer on, and allow only the addresses of the applications in the firewall.",
    }),
  },
  jdwp: {
    name: "the Java debugger", kind: "admin", sent: "JDWP-Handshake",
    open: {
      ...noPassword("jdwp", "The Java debugger", {
        severity: "critical", here: "medium",
        gain: "A debugger can run any code inside the application, with its rights and its data. The protocol has no password.",
        fix: "Take `-agentlib:jdwp` (or `-Xrunjdwp`) out of the start command and restart the application. Where debugging is needed, listen on 127.0.0.1 only and reach it through an SSH tunnel.",
      }),
      title: "takes anybody as the debugger",
      seen: "The Java debugger completed its handshake with a client that gave no password.",
    },
  },
  rsync: {
    name: "rsync", kind: "data", sent: "a request for the names of the shared folders",
    open: {
      ...noPassword("rsync", "rsync", {
        severity: "medium", here: "info",
        gain: "Whoever connects learns which folders are shared, and can read or fill each one that has no user set. Whether these have was not tried.",
        fix: "Set `auth users`, `secrets file`, `hosts allow` and `list = no` for each folder in `rsyncd.conf`, or stop the daemon and use rsync over SSH, and close the port in the firewall.",
      }),
      title: "names its shared folders to anybody",
      cwe: "CWE-200",
      seen: "rsync named its shared folders to a client that gave no password.",
    },
  },
  clamav: {
    name: "the ClamAV virus scanner", kind: "admin", sent: "SCAN of a path that does not exist",
    open: noPassword("clamav", "The ClamAV virus scanner", {
      severity: "medium", here: "info",
      gain: "Its protocol has no password. Whoever connects can learn which files exist on the server, and can stop the scanner, after which uploads may go unchecked.",
      fix: "Use `LocalSocket` in place of `TCPSocket` in `clamd.conf`, or bind it to the address the application uses (`TCPAddr`), and close the port in the firewall.",
    }),
  },
  beanstalkd: {
    name: "the Beanstalk queue", kind: "data", sent: "stats",
    open: noPassword("beanstalkd", "The Beanstalk queue", {
      severity: "high", here: "low",
      gain: "Its protocol has no password. Whoever connects can read and delete the jobs that wait, and add jobs that the application will run.",
      fix: "Bind beanstalkd to the address the application uses (`-l 127.0.0.1`), and close the port in the firewall.",
    }),
  },
  dubbo: {
    name: "Apache Dubbo", kind: "admin", sent: "help",
    open: {
      ...noPassword("dubbo", "Apache Dubbo", {
        severity: "high", here: "low",
        gain: "The console lists the services of the application, and on many versions calls them, for whoever connects.",
        fix: "Take the `telnet` setting out of the protocol of Dubbo, update Dubbo, and allow only the other services of the application to reach the port.",
      }),
      title: "opens its console without a password",
    },
  },
  checkmk: {
    name: "the Checkmk agent", kind: "admin", sent: "an empty line",
    open: {
      ...noPassword("checkmk", "The Checkmk agent", {
        severity: "medium", here: "info",
        gain: "The report holds the programs that run, the software, the disks and the network of the server, which tells an attacker where to begin.",
        fix: "Allow only the address of the monitoring server (`only_from`, or the firewall), and register the agent so that it speaks TLS.",
      }),
      title: "describes the server to anybody",
      cwe: "CWE-200",
      seen: "The Checkmk agent gave its report to a client that gave no password.",
    },
  },
  epmd: {
    name: "the Erlang port mapper", kind: "admin", sent: "a request for the names of the programs",
    open: {
      ...noPassword("epmd", "The Erlang port mapper", {
        severity: "low", here: "info",
        gain: "It names the Erlang programs of the server, such as RabbitMQ or CouchDB, and the port on which each takes commands from whoever knows its shared secret.",
        fix: "Bind it to the local address (`ERL_EPMD_ADDRESS=127.0.0.1`) unless the server is part of a cluster, and close 4369 and the ports it names in the firewall.",
      }),
      title: "names the programs of the server to anybody",
      cwe: "CWE-200",
      seen: "The Erlang port mapper named its programs to a client that gave no password.",
    },
  },
  smtp: {
    name: "SMTP", kind: "other", sent: "EHLO x",
    open: {
      rule: "network:mail-without-tls",
      title: "offers no encryption",
      cwe: "CWE-319",
      severity: "low", here: "info",
      seen: "The mail server listed what it offers, and STARTTLS is not among it.",
      gain: "Mail that is handed to it, and a password if it takes one, crosses the network in the clear, so whoever sits on the way reads it.",
      fix: "Give the mail server a certificate and switch STARTTLS on (in Postfix: `smtpd_tls_security_level = may`, and `smtpd_tls_auth_only = yes`).",
    },
  },
  postgres: {
    name: "PostgreSQL", kind: "data", sent: "a connection as the user postgres, without a password",
    open: noPassword("postgres", "PostgreSQL", {
      severity: "high", here: "low",
      gain: "It let the user postgres in, who is the administrator on most installations: whoever connects can read, change and delete every database, and often run programs on the server.",
      fix: "Replace `trust` with `scram-sha-256` in `pg_hba.conf`, set a password for the user, reload PostgreSQL, set `listen_addresses` to the address the application uses, and close the port in the firewall.",
    }),
  },
  mqtt: {
    name: "the MQTT broker", kind: "data", sent: "a connection without a name and a password",
    open: noPassword("mqtt", "The MQTT broker", {
      severity: "high", here: "low",
      gain: "Whoever connects can listen to messages and send their own, as far as the access rules of the broker allow. Which topics those are was not tried.",
      fix: "Switch anonymous access off (in Mosquitto: `allow_anonymous false` with a `password_file`), and use TLS on port 8883.",
    }),
  },
};
const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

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
  if (fact.hello) lines.push(`Sent: ${KNOWN[fact.hello.kind].sent}`, `Answer: ${fact.hello.answer || "(none)"}`);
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
    // A web server on the port of a database answers the question as a web server does, and is then no database.
    const self = named(fact.banner) ?? (fact.hello && !fact.hello.is ? named(fact.hello.answer) : null);
    const usual = USUAL[fact.port];
    // An answer in its own protocol names a service as surely as a greeting does.
    const proved = fact.hello?.is ? KNOWN[fact.hello.kind] : null;
    const service = self ?? proved ?? usual ?? null;
    const what = self || proved ? (service?.name ?? "") : usual ? `usually ${usual.name}` : "a service that did not name itself";
    const where = `${facts.host}:${fact.port}`;
    const base = { tool: TOOL, toolSeverity: null, category: "network" as const, location: { kind: "host" as const, value: facts.host, port: fact.port, protocol: "tcp" }, references: [], evidence: { kind: "text" as const, text: evidenceOf(facts.host, fact) } };
    const print = (rule: string) => fingerprint({ kind: "host", category: "network", ruleFamily: rule, host: facts.host, port: fact.port, protocol: "tcp" });

    // Seen: it serves anybody.
    if (proved && fact.hello?.open) {
      const { rule, title, cwe, gain, fix, seen } = proved.open;
      const name = capital(proved.name);
      drafts.push({
        ...base,
        ruleId: rule,
        fingerprint: print(rule),
        title: `${name} on port ${fact.port} ${title}${here ? ", on this computer only" : ""}`,
        cwe,
        severity: here ? proved.open.here : proved.open.severity,
        severityReasons: [seen, here ? "Only a program or a person on this computer can use that." : gain, vantage],
        confidence: "high",
        description: `${where} took a connection. Sent: ${proved.sent}. Answer: ${fact.hello.answer}. ${here ? `Today only what runs on this computer reaches it. The same settings on a server that listens on its network address would mean: ${gain}` : gain} Only that was sent: no password was tried, nothing was read out and nothing was changed.`,
        remediation: fix,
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
    const answer = proved && fact.hello ? ` Sent: ${proved.sent}. Answer: ${fact.hello.answer.replace(/\.$/, "")}.${fact.hello.open === false && fact.hello.kind !== "smtp" ? " So it does ask who is there." : ""}` : "";
    drafts.push({
      ...base,
      ruleId: "network:open-port",
      fingerprint: print("network:open-port"),
      title: here ? `Port ${fact.port} listens on this computer only (${what})` : `Port ${fact.port} is open beside the application (${what})`,
      cwe: "CWE-668",
      severity,
      severityReasons: [
        kind === "data" ? "A database, a cache or a queue is meant for the application, and every other client that reaches it can try passwords and known weaknesses on it." : kind === "admin" ? "A port for managing the host is a way in for whoever has, or guesses, a sign-in." : "An open port that the application does not need is one more thing to keep repaired.",
        ...(self || proved ? [] : usual ? ["The service did not name itself: what it is rests on the port number."] : []),
        vantage,
      ],
      confidence: "high",
      description: `${where} took a connection, and it is not a port the application is registered on. What listens there: ${what}.${answer} That the port is open was seen. No password was sent.`,
      remediation: here ? "Nothing to do for this computer. On a server, keep it bound to the local address." : "If the application or its operators need this port, allow only their addresses in the firewall. If nothing needs it, stop the service or bind it to the local address.",
    });
  }
  return drafts;
}

/**
 * What TShark read of a packet, to what may leave this container. Pure.
 *
 * TShark prints values: a password, a query with a name in it, a token in an address. None of them
 * goes further than this file. A fact says that a password was seen, where it went and under which
 * name it was sent, and never what it was.
 */

/** The fields asked of TShark, in this order. */
export const FIELDS = [
  "frame.protocols",
  "ip.src",
  "ip.dst",
  "ipv6.src",
  "ipv6.dst",
  "tcp.dstport",
  "tcp.flags.syn",
  "tcp.flags.ack",
  "udp.srcport",
  "tcp.srcport",
  "dns.flags.response",
  "dns.qry.name",
  "dns.a",
  "dns.aaaa",
  "http.request.method",
  "http.request.uri",
  "http.request.line",
  "urlencoded-form.key",
  "json.key",
  "pgsql.type",
  "pgsql.password",
  "resp.array.length",
  "resp.bulk_string.value",
  "mysql.user",
  "mysql.query",
  "mysql.auth_plugin",
  "mongo.opcode",
  "memcache.command",
  "tds.query",
  "ftp.request.command",
  "pop.request.command",
  "imap.request.password",
  "smtp.auth.password",
  "smtp.auth.username_password",
  "ldap.simple",
] as const;
type Field = (typeof FIELDS)[number];

/** Only these are read. Every other dissector of TShark is off: what the target sends is not trusted. */
export const PROTOCOLS = ["sll", "eth", "ethertype", "ip", "ipv6", "tcp", "udp", "dns", "tls", "http", "urlencoded-form", "json", "pgsql", "resp", "mysql", "mongo", "memcache", "tds", "ftp", "pop", "imap", "smtp", "ldap", "ber"];

/** Between two values of one field. No text of a protocol holds it. */
export const BETWEEN = "\u001f";

export type Password = "clear" | "digest" | "none";
export type Engine = "PostgreSQL" | "Redis" | "MySQL or MariaDB" | "MongoDB" | "Memcached" | "Microsoft SQL Server";

export type Fact =
  /** A name was looked up. `answers`: the addresses it got. Empty: there was none. */
  | { event: "name"; name: string; answers: string[] }
  /** A connection was opened. */
  | { event: "connect"; to: string; port: number }
  /** A database was spoken to without encryption. */
  | { event: "database"; to: string; port: number; engine: Engine; password: Password }
  /** Something that signs in was sent without encryption. `sent`: under which names, never the values. */
  | { event: "secret"; to: string; port: number; protocol: string; sent: string[]; request?: string };

/** One line of TShark by the names of its fields. Null: not a line of fields. */
export function fieldsOf(line: string): Record<Field, string> | null {
  const values = line.split("\t");
  if (values.length !== FIELDS.length) return null;
  return Object.fromEntries(FIELDS.map((name, at) => [name, values[at] ?? ""])) as Record<Field, string>;
}

const many = (value: string): string[] => (value === "" ? [] : value.split(BETWEEN));
const yes = (value: string) => /^(1|true)$/i.test(many(value)[0] ?? "");

/** A name under which something is sent that signs in. "author", "passenger" and "max_tokens" are none. */
const SECRET = /passw(?:or)?d|passphrase|(?:^|[-_.])pass$|pwd$|secret|token$|api[-_]?key|access[-_]?key|private[-_]?key|credential|signature$|(?:^|[-_.])auth(?:orization)?(?:$|[-_.])/i;
export const isSecret = (name: string): boolean => SECRET.test(name);

/** A name is chosen by the target too: only what a name is made of is kept, and not much of it. */
const plain = (text: string, most = 60) => text.replace(/[^\w.:-]/g, "?").slice(0, most);

/** Part of an address or of a name that reads like a key, a number of a person or an identifier. */
const looksPrivate = (part: string) => part.includes("@") || part.includes("%40") || part.length > 40 || (part.length >= 12 && /\d/.test(part)) || /^\d{6,}$/.test(part);

/** The path of a request without its query, with what may be private in it covered. */
export const pathOf = (uri: string): string =>
  (uri.replace(/^https?:\/\/[^/]*/i, "").split(/[?#]/)[0] || "/")
    .split("/")
    .map((part) => (looksPrivate(part) ? "****" : part.replace(/[^\w.~%-]/g, "?")))
    .join("/")
    .slice(0, 200);

/** A name that was looked up. A label can carry data out, or name a customer. */
export const nameOf = (name: string): string =>
  plain(name, 253)
    .toLowerCase()
    .replace(/\.$/, "")
    .split(".")
    .map((label) => (looksPrivate(label) ? "****" : label))
    .join(".");

/** The commands of Redis in one packet: the length of each, and all their words after each other, in hexadecimal. */
function redisSignsIn(lengths: string[], words: string[]): boolean {
  const read = words.map((word) => (/^([0-9a-f]{2})+$/i.test(word) ? Buffer.from(word, "hex").toString("latin1") : word).toUpperCase());
  let at = 0;
  for (const length of lengths.length > 0 ? lengths.map(Number) : [read.length]) {
    const command = read.slice(at, at + length);
    if (command[0] === "AUTH" && command.length > 1) return true;
    if (command[0] === "HELLO" && command.includes("AUTH")) return true;
    at += length;
  }
  return false;
}

/** How the password of PostgreSQL was sent. A digest begins with "md5" or is an exchange of SCRAM. */
const pgPassword = (types: string[], value: string): Password => (value !== "" ? (/^md5[0-9a-f]{32}$/i.test(value) ? "digest" : "clear") : types.some((type) => /sasl/i.test(type)) ? "digest" : "none");

/**
 * What one packet says. `own`: the addresses of the container of the target. Only what it sends is
 * told, and nothing that it sends to itself.
 */
export function factsOf(line: string, own: ReadonlySet<string>): Fact[] {
  const at = fieldsOf(line);
  if (!at) return [];
  const [from, to] = [at["ip.src"] || at["ipv6.src"], at["ip.dst"] || at["ipv6.dst"]].map((one) => many(one)[0] ?? "") as [string, string];

  // The name server of Docker stands in the container itself, on a port that differs: its answers are read, which repeat the question.
  if (yes(at["dns.flags.response"]) && (at["udp.srcport"] === "53" || at["tcp.srcport"] === "53")) {
    const name = nameOf(many(at["dns.qry.name"])[0] ?? "");
    return name === "" ? [] : [{ event: "name", name, answers: [...many(at["dns.a"]), ...many(at["dns.aaaa"])].slice(0, 8) }];
  }
  if (!own.has(from) || own.has(to) || to === "") return [];
  const port = Number(at["tcp.dstport"]);
  if (!Number.isInteger(port) || port < 1) return [];
  const facts: Fact[] = [];
  if (yes(at["tcp.flags.syn"]) && !yes(at["tcp.flags.ack"])) facts.push({ event: "connect", to, port });

  const database = (engine: Engine, password: Password) => facts.push({ event: "database", to, port, engine, password });
  const secret = (protocol: string, sent: string[], request?: string) => facts.push({ event: "secret", to, port, protocol, sent: [...new Set(sent.map((one) => plain(one)))].slice(0, 10), ...(request ? { request } : {}) });

  // A client that asks for encryption first has said nothing yet: only what follows in the clear counts.
  const types = many(at["pgsql.type"]);
  if (types.some((type) => !/^(ssl|gssenc) request$/i.test(type))) database("PostgreSQL", pgPassword(types, many(at["pgsql.password"])[0] ?? ""));
  if (at["resp.bulk_string.value"] !== "") database("Redis", redisSignsIn(many(at["resp.array.length"]), many(at["resp.bulk_string.value"])) ? "clear" : "none");
  if (at["mysql.user"] !== "" || at["mysql.query"] !== "") database("MySQL or MariaDB", at["mysql.user"] === "" ? "none" : many(at["mysql.auth_plugin"]).includes("mysql_clear_password") ? "clear" : "digest");
  if (at["mongo.opcode"] !== "") database("MongoDB", "none");
  if (at["memcache.command"] !== "") database("Memcached", "none");
  if (at["tds.query"] !== "") database("Microsoft SQL Server", "none");

  if (many(at["ftp.request.command"]).some((one) => /^PASS$/i.test(one))) secret("FTP", ["PASS"]);
  if (many(at["pop.request.command"]).some((one) => /^PASS$/i.test(one))) secret("POP3", ["PASS"]);
  if (at["imap.request.password"] !== "") secret("IMAP", ["LOGIN"]);
  if (at["smtp.auth.password"] !== "" || at["smtp.auth.username_password"] !== "") secret("SMTP", ["AUTH"]);
  if (at["ldap.simple"] !== "") secret("LDAP", ["simple bind"]);
  if (at["http.request.method"] !== "") {
    const uri = many(at["http.request.uri"])[0] ?? "/";
    const names = [
      ...many(at["http.request.line"]).map((one) => one.split(":")[0]?.trim() ?? "").filter(isSecret).map((name) => `header ${name}`),
      ...(uri.split("?")[1] ?? "").split("&").map((pair) => pair.split("=")[0] ?? "").filter((name) => isSecret(name) || name === "key").map((name) => `query ${name}`),
      ...[...many(at["urlencoded-form.key"]), ...many(at["json.key"])].filter(isSecret).map((name) => `field ${name}`),
    ];
    if (names.length > 0) facts.push({ event: "secret", to, port, protocol: "HTTP", sent: [...new Set(names.map((one) => one.replace(/[^\w.: -]/g, "?").slice(0, 60)))].slice(0, 10), request: `${plain(many(at["http.request.method"])[0] ?? "", 10)} ${pathOf(uri)}` });
  }
  return facts;
}

/** The same thing said again. */
export const keyOf = (fact: Fact): string => JSON.stringify(fact.event === "name" ? [fact.event, fact.name, fact.answers.length > 0] : fact);

/** No more different things than this are told, and none more often than this. */
export const MOST_FACTS = 2000;
export const MOST_TIMES = 50;
const AGAIN_MS = 5_000;

/**
 * Tells a thing when it is first seen, and again at most every few seconds, so that the scan can say
 * during which of its steps it happened. `full`: something new was seen and not told.
 */
export function teller(most = MOST_FACTS) {
  const told = new Map<string, { times: number; at: number }>();
  let full = false;
  return {
    get full() {
      return full;
    },
    tell(fact: Fact, now: number): boolean {
      const key = keyOf(fact);
      const before = told.get(key);
      if (!before) {
        if (told.size >= most) {
          full = true;
          return false;
        }
        told.set(key, { times: 1, at: now });
        return true;
      }
      if (now - before.at < AGAIN_MS || before.times >= MOST_TIMES) return false;
      told.set(key, { times: before.times + 1, at: now });
      return true;
    },
  };
}

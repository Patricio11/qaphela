/**
 * The one question the port check asks a service, and how its answer is read (ROADMAP.md, Phase 8). Pure.
 *
 * Which questions these are was reviewed by a person: docs/NUCLEI_NETWORK_TEMPLATES.md. Each only reads. None
 * sends a password, not even an empty one. A new one needs that review, a planted service that is open, and a
 * twin that is not.
 *
 * An answer counts only when it is in the service's own protocol, because anything may listen on a port. What a
 * service answered can hold names, paths and settings of the server, so what leaves here is one line that was made
 * from it, and never the answer itself where it holds more than the finding needs.
 */

export type Hello =
  | "redis"
  | "memcached"
  | "elasticsearch"
  | "docker"
  | "mongodb"
  | "zookeeper"
  | "kafka"
  | "jdwp"
  | "rsync"
  | "clamav"
  | "beanstalkd"
  | "dubbo"
  | "checkmk"
  | "epmd"
  | "smtp"
  | "postgres"
  | "mqtt";

export interface Reading {
  /** The answer is in the protocol of this service: it is what it was taken for. */
  is: boolean;
  /** True: it serves whoever connects. False: it asks who is there, or refuses. Null: the answer does not tell. */
  open: boolean | null;
  /** One line for the evidence, in printable ASCII. */
  said: string;
}

export interface HelloSpec {
  kind: Hello;
  /** What is sent, each character one byte. */
  send: string;
  /** Sent the moment the connection opens, for a service that hangs up on a client that is slow to begin. */
  atOnce?: true;
  /**
   * For an answer that is the same as the question: one byte more, which this service does not answer. Where it
   * comes back, something is repeating whatever it is sent, and it is not this service.
   */
  echo?: string;
  /** For a service that speaks first: sent only after this greeting. Without it, only to a service that was silent. */
  after?: RegExp;
  /** A last word, so that the service is left in order. */
  bye?: string;
  /** True when no more has to be waited for. Without it, a line and a moment more is enough. */
  whole?: (text: string) => boolean;
  read: (text: string) => Reading;
}

const hex = (digits: string) => Buffer.from(digits, "hex").toString("latin1");
const bytesOf = (text: string) => Buffer.from(text, "latin1");
const plain = (text: string, most = 160) => text.replace(/[^\x20-\x7e]/g, ".").slice(0, most);
const not = (text: string): Reading => ({ is: false, open: null, said: plain(text.replace(/\r?\n/g, " ")) });
const status = (text: string) => /^HTTP\/\d\.\d (\d{3})\b/.exec(text)?.[1] ?? null;
/** An HTTP service that asks for a user, or refuses. */
const refused = (code: string | null) => code === "401" || code === "403";

/** Metadata of version 4: every topic, and none is made by asking. Named after the protocol of Kafka 0.11 and later. */
const KAFKA_ID = 0x51617068;
const KAFKA_ASK = (() => {
  const client = "qaphela";
  const body = Buffer.concat([Buffer.from([0, 3, 0, 4]), Buffer.from(KAFKA_ID.toString(16), "hex"), Buffer.from([0, client.length]), Buffer.from(client), Buffer.from([0xff, 0xff, 0xff, 0xff, 0])]);
  const size = Buffer.alloc(4);
  size.writeInt32BE(body.length);
  return Buffer.concat([size, body]).toString("latin1");
})();

/** Topics and brokers of an answer to KAFKA_ASK. Null: it is no such answer. */
export function kafkaMetadata(text: string): { brokers: number; topics: string[] } | null {
  const bytes = bytesOf(text);
  let at = 0;
  const int = (size: 1 | 2 | 4) => {
    const value = bytes.readIntBE(at, size);
    at += size;
    return value;
  };
  const word = () => {
    const length = int(2);
    if (length < 0) return "";
    if (at + length > bytes.length) throw new RangeError("cut");
    const value = bytes.toString("latin1", at, at + length);
    at += length;
    return value;
  };
  const many = () => {
    const count = int(4);
    if (count < 0 || count > 100_000) throw new RangeError("no count");
    return count;
  };
  let brokers = 0;
  const topics: string[] = [];
  try {
    const size = int(4);
    if (size < 12 || int(4) !== KAFKA_ID) return null;
    int(4);
    brokers = many();
    for (let one = 0; one < brokers; one++) {
      int(4);
      word();
      int(4);
      word();
    }
    word();
    int(4);
    const count = many();
    for (let one = 0; one < count && topics.length < 100; one++) {
      const error = int(2);
      const name = word();
      int(1);
      for (let part = many(); part > 0; part--) {
        int(2);
        int(4);
        int(4);
        for (let lists = 0; lists < 2; lists++) for (let ids = many(); ids > 0; ids--) int(4);
      }
      if (error === 0) topics.push(name);
    }
  } catch {
    // The answer was longer than what is read. What was understood until there holds.
    if (brokers === 0) return null;
  }
  return { brokers, topics };
}

/** PostgreSQL, protocol 3.0: "I am postgres". No password goes with it, and nothing is asked afterwards. */
const POSTGRES_ASK = (() => {
  const words = Buffer.from("user\0postgres\0database\0postgres\0application_name\0qaphela\0\0", "latin1");
  const head = Buffer.alloc(8);
  head.writeInt32BE(words.length + 8, 0);
  head.writeInt32BE(196608, 4);
  return Buffer.concat([head, words]).toString("latin1");
})();

/** `getLog: "startupWarnings"` on `admin`, as one OP_MSG. */
const MONGO_ASK = hex("450000000100000000000000dd070000000000000030000000026765744c6f670010000000737461727475705761726e696e67730002246462000600000061646d696e0000");

export const HELLOS: Record<number, HelloSpec> = {};
const on = (ports: number[], spec: HelloSpec) => {
  for (const port of ports) HELLOS[port] = spec;
};

on([6379], {
  kind: "redis",
  send: "PING\r\n",
  read: (text) => {
    if (/^\+PONG\r?\n/.test(text)) return { is: true, open: true, said: "+PONG" };
    return /^-(NOAUTH|DENIED|WRONGPASS|NOPERM)\b/.test(text) ? { is: true, open: false, said: plain(text.split(/\r?\n/)[0] ?? "") } : not(text);
  },
});
on([11211], {
  kind: "memcached",
  send: "version\r\n",
  read: (text) => (/^VERSION \S/.test(text) ? { is: true, open: true, said: plain(text.split(/\r?\n/)[0] ?? "") } : not(text)),
});
on([9200], {
  kind: "elasticsearch",
  send: "GET / HTTP/1.0\r\n\r\n",
  whole: (text) => text.includes("\r\n\r\n") && text.trimEnd().endsWith("}"),
  read: (text) => {
    const is = /^x-elastic-product:|"cluster_name"\s*:|"tagline"\s*:|realm="?security|"security_exception"/im.test(text);
    const code = status(text);
    if (!is || code === null) return not(text);
    return { is, open: code === "200" ? true : refused(code) ? false : null, said: `HTTP status ${code}, as Elasticsearch or OpenSearch answers` };
  },
});
on([2375], {
  kind: "docker",
  send: "GET /version HTTP/1.0\r\n\r\n",
  whole: (text) => text.includes("\r\n\r\n") && text.trimEnd().endsWith("}"),
  read: (text) => {
    const code = status(text);
    // Any web server answers 200 on some page. Only the API names its version.
    const is = /^(api-version:|server: ?docker)/im.test(text) || /"ApiVersion"\s*:/.test(text);
    if (!is || code === null) return not(text);
    const version = /"ApiVersion"\s*:\s*"([\d.]{1,8})"/.exec(text)?.[1];
    return { is, open: code === "200" && version !== undefined ? true : refused(code) ? false : null, said: `HTTP status ${code}${version ? `, ApiVersion ${version}` : ""}` };
  },
});
on([27017], {
  kind: "mongodb",
  send: MONGO_ASK,
  whole: (text) => text.length >= 4 && text.length >= bytesOf(text).readInt32LE(0),
  read: (text) => {
    const bytes = bytesOf(text);
    if (bytes.length < 21 || bytes.readInt32LE(12) !== 2013 || bytes.readInt32LE(8) !== 1) return not(text);
    if (text.includes("totalLinesWritten")) return { is: true, open: true, said: "getLog was answered, with the start-up warnings of the server" };
    const refusal = /requires authentication|not authorized|Unauthorized/i.test(text);
    return { is: true, open: refusal ? false : null, said: refusal ? "getLog was refused: it requires authentication" : "getLog was answered with an error" };
  },
});
on([2181], {
  kind: "zookeeper",
  send: "envi",
  read: (text) => {
    if (/^Environment:\r?\n/.test(text)) return { is: true, open: true, said: `Environment: zookeeper.version=${plain(/zookeeper\.version=([\w.-]{1,40})/.exec(text)?.[1] ?? "not named")}, and the settings of the server after it` };
    return /^envi is not executed because it is not in the whitelist/.test(text) ? { is: true, open: null, said: "envi is not executed because it is not in the whitelist." } : not(text);
  },
});
on([9092], {
  kind: "kafka",
  send: KAFKA_ASK,
  whole: (text) => text.length >= 4 && text.length >= bytesOf(text).readInt32BE(0) + 4,
  read: (text) => {
    const found = kafkaMetadata(text);
    if (!found) return not(text);
    const { brokers, topics } = found;
    // No topic: there is none, or this client may not see any. The answer does not say which.
    if (topics.length === 0) return { is: true, open: null, said: `${brokers} broker(s) described, and no topic named` };
    return { is: true, open: true, said: `${brokers} broker(s) and ${topics.length === 100 ? "100 or more" : topics.length} topic(s) named, such as ${plain(topics.slice(0, 3).join(", "), 100)}` };
  },
});
on([5005], {
  kind: "jdwp",
  // A JVM waits about 200 ms for the handshake (seen with Java 21), and then hangs up.
  send: "JDWP-Handshake",
  atOnce: true,
  // The first byte of a command that is never finished, so the JVM does nothing with it.
  echo: "\0",
  whole: (text) => text.length >= 14,
  read: (text) => (text === "JDWP-Handshake" ? { is: true, open: true, said: "JDWP-Handshake" } : not(text)),
});
on([873], {
  kind: "rsync",
  after: /^@RSYNCD: \d/,
  send: "@RSYNCD: 31.0\n\n",
  whole: (text) => /^@(RSYNCD: EXIT|ERROR)/m.test(text),
  read: (text) => {
    if (!/^@(RSYNCD: EXIT|ERROR)/m.test(text)) return not(text);
    const names = [...text.matchAll(/^([^\s@][^\t\n]*?)[ ]*\t/gm)].map((one) => one[1] ?? "");
    if (names.length === 0) return { is: true, open: null, said: "the list of shared folders was empty or refused" };
    return { is: true, open: true, said: `${names.length} shared folder(s) named, such as ${plain(names.slice(0, 3).join(", "), 100)}` };
  },
});
on([3310], {
  kind: "clamav",
  send: "SCAN /nonexistent/qaphela\n",
  read: (text) => (/^\/nonexistent\/qaphela: .*(No such file|lstat\(\) failed)|^\/nonexistent\/qaphela: .* ERROR/.test(text) ? { is: true, open: true, said: plain(text.split(/\r?\n/)[0] ?? "") } : not(text)),
});
on([11300], {
  kind: "beanstalkd",
  send: "stats\r\n",
  whole: (text) => text.includes("cmd-peek"),
  bye: "quit\r\n",
  read: (text) => (/^OK \d+\r\n---\n/.test(text) && text.includes("current-jobs-ready") ? { is: true, open: true, said: `OK, with the numbers of the queue: current-jobs-ready ${/current-jobs-ready: (\d+)/.exec(text)?.[1] ?? "not named"}` } : not(text)),
});
on([20880], {
  kind: "dubbo",
  send: "help\r\n",
  whole: (text) => /dubbo>\s*$/.test(text),
  read: (text) => (/trace \[service\] \[method\] \[times\]/.test(text) ? { is: true, open: true, said: "the list of commands of the console, such as trace [service] [method] [times]" } : not(text)),
});
on([6556], {
  kind: "checkmk",
  send: "\n",
  read: (text) => (/^<<<check_mk>>>\r?\n/.test(text) ? { is: true, open: true, said: "<<<check_mk>>>, and the report of the server after it" } : not(text)),
});
on([4369], {
  kind: "epmd",
  send: hex("00016e"),
  read: (text) => {
    // It names its own port first, as four bytes.
    if (!text.startsWith(hex("00001111"))) return not(text);
    const names = [...text.slice(4).matchAll(/^name (\S{1,60}) at port (\d{1,5})$/gm)].map((one) => `${one[1]} at port ${one[2]}`);
    return names.length > 0 ? { is: true, open: true, said: plain(names.slice(0, 5).join(", ")) } : { is: true, open: null, said: "no program is named" };
  },
});
on([25, 587], {
  kind: "smtp",
  after: /^220[ -]/,
  send: "EHLO x\r\n",
  whole: (text) => /^[245]\d\d .*\r?\n/m.test(text),
  bye: "QUIT\r\n",
  read: (text) => {
    if (!/^250[ -]/.test(text) || !/^250 .*\r?\n/m.test(text)) return not(text);
    const tls = /^250[ -]STARTTLS\s*$/im.test(text);
    const auth = /^250[ -]AUTH\b/im.test(text);
    // Open means here: what it is told crosses the network in the clear.
    return { is: true, open: !tls, said: `STARTTLS is ${tls ? "" : "not "}offered, and a sign-in is ${auth ? "" : "not "}offered before it` };
  },
});
on([5432], {
  kind: "postgres",
  send: POSTGRES_ASK,
  whole: (text) => text.length >= 9,
  bye: hex("5800000004"),
  read: (text) => {
    const bytes = bytesOf(text);
    if (bytes.length >= 9 && text[0] === "R" && bytes.readInt32BE(1) >= 8 && bytes.readInt32BE(1) < 2000) {
      return bytes.readInt32BE(5) === 0 ? { is: true, open: true, said: "AuthenticationOk for the user postgres, without a password" } : { is: true, open: false, said: "it asks for a password" };
    }
    if (bytes.length >= 9 && text[0] === "E" && bytes.readInt32BE(1) < 5000 && /^S[A-Z]+\0/.test(text.slice(5))) return { is: true, open: false, said: "it refused the user postgres from this address" };
    return not(text);
  },
});
on([1883], {
  kind: "mqtt",
  send: hex("100c00044d5154540402003c0000"),
  whole: (text) => text.length >= 4,
  bye: hex("e000"),
  read: (text) => {
    if (text.length < 4 || !text.startsWith(hex("2002"))) return not(text);
    const code = text.charCodeAt(3);
    if (code === 0) return { is: true, open: true, said: "the connection was accepted, without a name or a password" };
    return { is: true, open: code === 4 || code === 5 ? false : null, said: `the connection was refused, with code ${code}` };
  },
});

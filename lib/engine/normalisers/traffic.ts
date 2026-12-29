import type { Engine, Fact, Password } from "@/scanner-images/capture/facts";
import { fingerprint } from "../fingerprint";
import type { ObservationDraft } from "../types";

/**
 * What the container of a target sent, to observations (ROADMAP.md, Phase 8). Pure.
 *
 * It was seen on an internal network of Docker, where only the containers beside it can listen. So a
 * password in the clear is low here, and the finding says what the same settings mean where the two
 * ends are on different machines. A name that was looked up is information: whether the application is
 * meant to ask for it is for a person to say.
 */

const TOOL = "traffic";

/** One fact, and the steps of the scan that ran when it was heard. */
export interface Heard {
  fact: Fact;
  steps: { title: string; madeUp: boolean }[];
}

export interface TrafficHeard {
  facts: Heard[];
  packets: number;
  /** More different things were seen than are told. */
  full: boolean;
  /** Why it stopped before the end. Null: it read to the end. */
  failed: string | null;
}

export interface TrafficContext {
  /** The host of the target, as it is registered. */
  target: string;
  /** Every name on the networks of the target, with its address. */
  names: Readonly<Record<string, string>>;
}

export interface TrafficRead {
  drafts: ObservationDraft[];
  /** Names without a dot that nothing answered to: a service that is not running, most likely. */
  unanswered: string[];
  /** Everything it opened a connection to, by name. */
  connections: string[];
  /** Names outside its networks that have no finding of their own, because there were too many. */
  more: number;
}

const MOST_NAMES = 40;
/** What a resolver tries by itself, or asks for an address. Nobody chose to ask for it. */
const NOISE = /(?:^|\.)(?:arpa|localdomain|localhost)$/;

const list = (words: string[]): string => (words.length <= 1 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);
const during = (steps: Heard["steps"]) => `During: ${steps.slice(0, 4).map((one) => one.title).join("; ")}${steps.length > 4 ? `; and ${steps.length - 4} more step${steps.length === 5 ? "" : "s"}` : ""}.`;
const WHERE = "It was seen on an internal network of Docker, where only the containers beside it could listen. Where the two ends are on different machines, everything between them can read it.";
const WORTH: Record<Password, number> = { none: 0, digest: 1, clear: 2 };

export function normaliseTraffic(heard: Pick<TrafficHeard, "facts">, context: TrafficContext): TrafficRead {
  // What the application asked for is the name it knows the other by. The names that Docker gives come second.
  const called = new Map<string, string>();
  for (const { fact } of heard.facts) if (fact.event === "name") for (const ip of fact.answers) if (!called.has(ip)) called.set(ip, fact.name);
  for (const [name, ip] of Object.entries(context.names)) if (!called.has(ip) && !/^[0-9a-f]{12}$/.test(name)) called.set(ip, name);
  const nameOf = (ip: string) => called.get(ip) ?? ip;
  const inside = new Set(Object.keys(context.names));
  const addresses = new Set(Object.values(context.names));

  const drafts: ObservationDraft[] = [];
  const base = { tool: TOOL, toolSeverity: null, references: [] };
  const at = (host: string, port: number, protocol: string) => ({ kind: "host" as const, value: host, port, protocol });
  const steps = (all: Heard[]) => {
    const seen = new Map(all.flatMap((one) => one.steps).map((one) => [one.title, one]));
    return [...seen.values()];
  };
  const by = (kind: Fact["event"], key: (fact: Fact) => string) => {
    const groups = new Map<string, Heard[]>();
    for (const one of heard.facts) if (one.fact.event === kind) groups.set(key(one.fact), [...(groups.get(key(one.fact)) ?? []), one]);
    return [...groups.values()];
  };

  for (const group of by("database", (fact) => (fact.event === "database" ? `${nameOf(fact.to)} ${fact.port} ${fact.engine}` : ""))) {
    const facts = group.flatMap(({ fact }) => (fact.event === "database" ? [fact] : []));
    const [first] = facts;
    if (!first) continue;
    const engine: Engine = first.engine;
    const host = nameOf(first.to);
    const where = `${host}:${first.port}`;
    const password = facts.reduce<Password>((most, one) => (WORTH[one.password] > WORTH[most] ? one.password : most), "none");
    const clear = password === "clear";
    drafts.push({
      ...base,
      category: "tls",
      ruleId: "traffic:plain-database",
      fingerprint: fingerprint({ kind: "host", category: "tls", ruleFamily: "traffic:plain-database", host, port: first.port, protocol: "tcp" }),
      title: `The application speaks to ${engine} at ${where} without encryption${clear ? ", and sends its password in the clear" : ""}`,
      cwe: "CWE-319",
      severity: clear ? "low" : "info",
      severityReasons: [clear ? "The password itself was on the wire, so whoever reads the connection can sign in to the database." : password === "digest" ? "The password was sent as a digest and not in the clear. What is asked and answered can be read." : "What is asked and answered can be read. No password was seen in the clear.", WHERE],
      confidence: "high",
      location: at(host, first.port, "tcp"),
      description: `While the scan ran, ${context.target} opened a connection to ${where} and spoke ${engine} on it without TLS.${clear ? " It signed in with a password that was readable on the way." : ""} What it asked and what was answered was readable too.`,
      remediation: `Switch TLS on in ${engine} and require it in the connection settings of the application, with the certificate of the server checked. If both always run on one machine and one internal network, a person can accept this as it is.`,
      evidence: { kind: "text", text: [`${context.target} -> ${where}`, `Protocol: ${engine}, without TLS`, `Password: ${clear ? "seen in the clear (not kept)" : password === "digest" ? "sent as a digest" : "none seen"}`, during(steps(group))].join("\n") },
    });
  }

  for (const group of by("secret", (fact) => (fact.event === "secret" ? `${nameOf(fact.to)} ${fact.port} ${fact.protocol}` : ""))) {
    const facts = group.flatMap(({ fact }) => (fact.event === "secret" ? [fact] : []));
    const [first] = facts;
    if (!first) continue;
    const host = nameOf(first.to);
    const where = `${host}:${first.port}`;
    const sent = [...new Set(facts.flatMap((one) => one.sent))].sort();
    const requests = [...new Set(facts.flatMap((one) => (one.request ? [one.request] : [])))].sort();
    drafts.push({
      ...base,
      category: "tls",
      ruleId: "traffic:plain-credentials",
      fingerprint: fingerprint({ kind: "host", category: "tls", ruleFamily: `traffic:plain-credentials:${first.protocol}`, host, port: first.port, protocol: "tcp" }),
      title: `The application signs in to ${where} over plain ${first.protocol}`,
      cwe: "CWE-319",
      severity: "low",
      severityReasons: ["What signs in was on the wire as it is, so whoever reads the connection can use it.", WHERE],
      confidence: "high",
      location: at(host, first.port, "tcp"),
      description: `While the scan ran, ${context.target} sent ${list(sent.map((one) => `\`${one}\``))} to ${where} over ${first.protocol} without encryption. By its name that is something that signs in. Its value was not kept.`,
      remediation: `Use the encrypted form of ${first.protocol} for this connection, with the certificate checked, and change the password or key once it is in use: it has been sent in the clear until now.`,
      evidence: { kind: "text", text: [`${context.target} -> ${where}`, `Protocol: ${first.protocol}, without TLS`, `Sent, by name: ${sent.join(", ")} (values not kept)`, ...requests.slice(0, 5).map((one) => `Request: ${one}`), during(steps(group))].join("\n") },
    });
  }

  const unanswered = new Set<string>();
  const outside: { name: string; group: Heard[]; answers: string[] }[] = [];
  for (const group of by("name", (fact) => (fact.event === "name" ? fact.name : ""))) {
    const facts = group.flatMap(({ fact }) => (fact.event === "name" ? [fact] : []));
    const name = facts[0]?.name ?? "";
    const answers = [...new Set(facts.flatMap((one) => one.answers))].sort();
    if (name === "" || NOISE.test(name) || inside.has(name) || answers.some((ip) => addresses.has(ip))) continue;
    if (!name.includes(".")) {
      if (answers.length === 0) unanswered.add(name);
      continue;
    }
    outside.push({ name, group, answers });
  }
  outside.sort((a, b) => (a.name < b.name ? -1 : 1));
  for (const { name, group, answers } of outside.slice(0, MOST_NAMES)) {
    const all = steps(group);
    // Heard only while a scanner sent requests of its own invention: one of them may have named it.
    const provoked = all.length > 0 && all.every((one) => one.madeUp);
    drafts.push({
      ...base,
      category: "other",
      ruleId: "traffic:outside-name",
      cwe: null,
      fingerprint: fingerprint({ kind: "host", category: "other", ruleFamily: "traffic:outside-name", host: name, port: 53, protocol: "dns" }),
      title: `The application looks up ${name}, which is outside its networks`,
      severity: provoked ? "low" : "info",
      severityReasons: [
        provoked ? "It was asked for only while a step of the scan sent requests of its own invention. If one of those named it, a visitor can make the server contact an address of their choosing." : "It was asked for while the scan only read pages, so the application does this by itself. Whether it should is for a person to say.",
        "A name that was looked up is no proof that something was sent: these networks have no way out, so nothing could be.",
      ],
      confidence: provoked ? "low" : "high",
      location: at(name, 53, "dns"),
      description: `While the scan ran, ${context.target} asked its name server for ${name}. No container on its networks has that name. An application asks for a name because it is about to connect to it: for statistics, updates, mail, a payment, or something that nobody put there on purpose.`,
      remediation: "Find what in the application or its packages asks for this name. If it is meant to, keep it, and allow only such names out of the production network. If nobody knows it, treat the package that asks for it as suspect.",
      evidence: { kind: "text", text: [`${context.target} asked for: ${name}`, `Answer: ${answers.length > 0 ? answers.join(", ") : "none"}`, during(all)].join("\n") },
    });
  }
  const connections = [...new Set(heard.facts.flatMap(({ fact }) => (fact.event === "connect" ? [`${nameOf(fact.to)}:${fact.port}`] : [])))].sort();
  return { drafts, unanswered: [...unanswered].sort(), connections, more: Math.max(0, outside.length - MOST_NAMES) };
}

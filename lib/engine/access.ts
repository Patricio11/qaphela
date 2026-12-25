import { functionDraft, identifierDraft, leakDraft, type LeakKind, type OwnershipBasis, sequentialDraft, sharedDraft, structuralDraft, tenantDraft, type TestedRequest } from "./access-findings";
import { asksForPassword, collectionOf, decodeUrl, fieldSet, holdsId, ID_HEADER, type Identifier, identifiers, listedIds, markersIn, missingRequest, namedApart, ownIds, type ReadRequest, recordsLookAlike, routeOf, similarity, variantsOf } from "./access-parts";
import { calledByAnotherSystem, type Exposure, gatedDraft, sensitiveDraft, sensitiveRoute, unlinkedDraft } from "./access-sensitive";
import { isAdminRoute, isElevated, type Likely, mayBeMeant, standing, whyMeant } from "./roles";
import { looksLikeAction, matchesTemplate, type SourceRoute } from "./routes";
import type { ObservationDraft } from "./types";

/**
 * The access control engine (ROADMAP.md, Phase 3B). It asks for the same thing as each identity and
 * as nobody, and compares. It only ever reads, and it uses only records the test identities own plus
 * one that does not exist.
 *
 * What counts as proof is a marker: a text a person put in one test account's own records and
 * nowhere else. When it reaches somebody else, twice, and a request for a record that does not exist
 * does not show it, the check that should have stopped it is missing. A 200 alone is never a
 * finding: plenty of applications answer 200 with "not yours", or with the same page for everybody.
 *
 * No database and no network of its own: the caller passes `ask`.
 */

export const EXPECTATIONS = ["refuse", "limited", "allow"] as const;
/** What a person says should happen. `limited`: may open it, but must not see private values. */
export type Expectation = (typeof EXPECTATIONS)[number];

export const OUTCOMES = ["allowed", "withheld", "refused", "untested"] as const;
/** `withheld`: a 2xx answer without the private value, or with the page that any address gets. */
export type Outcome = (typeof OUTCOMES)[number];

export interface Subject {
  /** Null: nobody is signed in. */
  id: string | null;
  label: string;
  /** As a person gave it. Empty: not given. */
  role: string;
  /** What the evidence points to (roles.ts). It counts only where no role was given. */
  likely?: Likely;
  markers: string[];
  username?: string;
  checkUrl?: string;
  /** It signs in with a password and no second step. */
  passwordOnly?: boolean;
}

/** An address that answered somebody during the crawl. */
export interface Reached {
  by: string | null;
  url: string;
  status: number;
  contentType: string;
  /** The request's own headers, for an app that names the record in one. */
  headers: Record<string, string>;
  /** The crawl was given this address to start from, so being there says nothing about links. */
  handed?: boolean;
}

export interface Answer {
  status: number;
  body: string;
  contentType: string;
  /** Why nothing was sent, or why the answer is not the target's. */
  blocked?: string;
}

export interface AccessRule {
  route: string;
  subject: string | null;
  expected: Expectation;
}

export interface AccessCell {
  subject: string | null;
  label: string;
  outcome: Outcome;
  status: number | null;
  detail: string;
  /** What a person decided. Null: nobody has. */
  confirmed: Expectation | null;
  /** What Qaphela would expect. Null: it cannot tell. */
  proposed: Expectation | null;
  /** It was given the private text of another account. */
  foreign?: boolean;
  /** It got the page that an address that does not exist gets. */
  nowhere?: boolean;
  /** The fingerprint of the finding this cell led to. */
  finding: string | null;
}

export interface AccessRow {
  route: string;
  example: string | null;
  /** `derived`: made from another address, such as a record named in a list. */
  source: "crawl" | "source" | "derived";
  sourceFile: string | null;
  cells: AccessCell[];
}

export interface AccessInput {
  baseUrl: string;
  /** Nobody, and the identities that are signed in. */
  subjects: Subject[];
  reached: Reached[];
  source: SourceRoute[];
  rules: AccessRule[];
  inScope: (url: string) => boolean;
  ask: (as: string | null, url: string, headers: Record<string, string>) => Promise<Answer>;
  /** Called now and then. Returns the ids whose session has ended. */
  endedSessions?: () => Promise<string[]>;
}

export interface AccessResult {
  rows: AccessRow[];
  /** `as`: the label of who saw it. Null: nobody was signed in. */
  findings: { draft: ObservationDraft; as: string | null }[];
  requests: number;
  /** Records that were asked for by somebody other than their owner. */
  recordsCompared: number;
  /** Records whose owner was worked out without a private text, then compared across accounts. */
  structuralCompared: number;
  /** Routes found to use guessable sequential identifiers with an adjacent record reachable across accounts. */
  sequential: number;
  /** Lists filtered by a tenant parameter that were asked for by an account of another tenant. */
  tenantCompared: number;
  /** Private texts that reached an account without a role, so that only a person can say whether it may. */
  waiting: number;
  /** Addresses that gave an account its own private text. For the test of the second sign-in step. Held in memory only. */
  holding: { owner: string; url: string; texts: string[] }[];
  /** Plain sentences about what could not be judged. */
  notes: string[];
}

export const MAX_REQUESTS = 3000;
/**
 * How many routes the table holds. The requests of the step are the limit that counts (`MAX_REQUESTS`): a route that
 * is in the table and was not asked says so in its cells. At 300, a large application lost the routes that are read
 * from its source and that no link leads to, which are the ones nobody would see open.
 */
const MAX_ROUTES = 1000;
/** Addresses of one route tested per owner. */
const EXAMPLES = 3;
/** Addresses of one route opened while looking for the ones that hold an owner's marker. */
const LOOKED_AT = 25;
const CHECK_EVERY = 20;
/** Alike enough to be one record. Numbers and tokens are left out of the comparison: they change with every answer. */
const SAME = 0.95;

interface Candidate extends ReadRequest {
  key: string;
  route: string;
  ids: Identifier[];
  source: AccessRow["source"];
  sourceFile: string | null;
  /** Whom it answered during a crawl. */
  answered: Set<string | null>;
  /** Who got there by following the interface. */
  by: Set<string | null>;
  /** The identities whose own marker it returned to them, with those markers. */
  owners: Map<string, string[]>;
  /**
   * Identities whose record this is, worked out without a private text: from a list that named the
   * identifier, or from a link only that identity's pages held with a visitor refused. The owner's own
   * answer is kept in memory (for the length of the scan) to compare shapes; no value is stored.
   */
  structOwners: Map<string, { body: string; fields: string[]; basis: OwnershipBasis }>;
  /** The route it is another road to. */
  variantOf?: string;
}

const UNASKED: Answer = { status: 0, body: "", contentType: "" };
const READABLE = /html|json|xml|text\/(plain|csv)|^$/i;
const ok = (answer: Answer) => !answer.blocked && answer.status >= 200 && answer.status < 300;
/**
 * A reader was turned away: refused, told there is nothing, sent elsewhere (to a sign-in page, as most
 * apps with pages do to a visitor), or given a page that asks for a password.
 */
const turnedAway = (answer: Answer) =>
  !answer.blocked && ([401, 403, 404].includes(answer.status) || (answer.status >= 300 && answer.status < 400) || (ok(answer) && asksForPassword(answer.body)));
/** How many identifiers of one list are followed for one account: enough to compare, and a long list is not walked. */
const LISTED_EACH = 5;
/** The last segment of a route that lists records, not one that names a single record. A list is filtered per account, so it is not owned. */
const LIST_SEGMENT = /^(index|list|all|search|grid|browse|results?|export|feed|stream|dashboard)$/i;
/** A real record identifier: a number, a uuid, a long hex, or a slug with a digit, never a bare word (which is a controller or section name). */
const strongId = (id: Identifier) => id.kind !== "name" || /\d/.test(id.value);
/**
 * Does this route name one owned record, for the marker-less comparison? It must carry a strong identifier
 * in its PATH (a record detail route does; a filtered list carries its filter in the query), and its last
 * segment must not be a list or index word. This keeps a per-account list page (every merchant's own
 * transactions at /{section}/index) from being mistaken for one merchant's private record.
 */
const ownableRecord = (candidate: { route: string; ids: Identifier[] }): boolean => {
  const last = (candidate.route.split("?")[0] ?? "").split("/").filter(Boolean).at(-1) ?? "";
  if (LIST_SEGMENT.test(last.replace(/^\{id\}$/, "")) || LIST_SEGMENT.test(last)) return false;
  return candidate.ids.some((id) => id.where === "path" && strongId(id));
};
/** A query parameter that names the tenant a list is filtered by: `organisation_id`, `org_id`, `tenantId`, `Search[merchant_id]`. */
const TENANT_PARAM = /^(organi[sz]ation|org|tenant|merchant|account|company|workspace)[_-]?(id|uuid)$/i;
export const tenantParam = (name: string): boolean => TENANT_PARAM.test(/\[([^\]]+)\]$/.exec(name)?.[1] ?? name);
/** How many lists filtered by a tenant are compared in one scan. */
const TENANT_LISTS = 20;
/** How many routes one note of a scan names. */
const NOTED_ROUTES = 40;
const mayOpen = (route: SourceRoute) => route.methods.includes("GET") && !route.changes && !looksLikeAction(route.template);
const rowName = (route: SourceRoute) => route.template.replace(/\{[^}]*\}/g, "{id}");

export async function compareAccess(input: AccessInput): Promise<AccessResult> {
  return new Comparison(input).run();
}

class Comparison {
  private readonly input: AccessInput;
  private readonly base: URL;
  private readonly identities: (Subject & { id: string })[];
  private readonly notes: string[] = [];
  private waiting: { cell: string; denied: string; report: () => void }[] = [];
  /** "reader record collection" for every real refusal. */
  private readonly denied = new Set<string>();
  private requests = 0;
  private recordsCompared = 0;
  private structuralCompared = 0;
  private sequential = 0;
  private tenantCompared = 0;
  /** Each list that was compared, by its route and the account whose tenant the value is. Never the value. */
  private tenantNoted: string[] = [];
  private ended = new Set<string>();
  private readonly answers = new Map<string, Promise<Answer>>();
  /** Values that name a record though they read as a word. */
  private readonly names = new Set<string>();
  private readonly usable = new Map<string, string[]>();
  /** Pairs that turned out to be one account, as "owner viewer". */
  private readonly samePerson = new Set<string>();
  private readonly candidates = new Map<string, Candidate>();
  private readonly kept: Candidate[] = [];
  private readonly counts = new Map<string, number>();
  private readonly leftOut = new Set<string>();
  private readonly unstable = new Set<string>();
  private readonly findings: AccessResult["findings"] = [];
  /** Addresses that give every reader what an address that does not exist gives. */
  private readonly empty: string[] = [];
  /** The finding and status a cell led to, by "route subject". `detail` overrides the cell sentence. */
  private readonly leaks = new Map<string, { finding: string; status: number; detail?: string }>();
  /** Routes where a private text or a person's rule already proved an access finding: the headline is there, so the sequential amplifier is not repeated. */
  private readonly markerRoutes = new Set<string>();
  /** Routes where a record whose owner was worked out was read by another: only there does a worked-out owner count for the sequential amplifier. */
  private readonly structuralRoutes = new Set<string>();
  /** How many records with a worked-out owner were compared, by route: a result without a finding can then be checked against the pages that matter. */
  private readonly structuralBy = new Map<string, number>();
  /** Routes where owners were worked out and nothing was compared, because the records of two accounts read alike. */
  private readonly structuralShared = new Set<string>();
  /** Candidates whose owner was worked out without a private text, to compare across accounts. */
  private readonly structuralOwned: Candidate[] = [];
  /** Records that a reader opened by naming them, though they are not theirs. */
  private readonly opened: { candidate: Candidate; owner: Subject; viewer: Subject; id: Identifier }[] = [];

  constructor(input: AccessInput) {
    this.input = input;
    this.base = new URL(input.baseUrl);
    this.identities = input.subjects.filter((s): s is Subject & { id: string } => s.id !== null);
  }

  async run(): Promise<AccessResult> {
    await this.chooseMarkers();
    await this.collect();
    await this.compareRecords();
    await this.inferStructuralOwners();
    await this.compareStructural();
    await this.sequentialIds();
    await this.tenantLists();
    const rows = await this.table();
    await this.handedOut();
    const { notes, ended } = this;
    if (this.structuralCompared > 0) notes.push(`${this.structuralCompared} record(s) whose owner carries no private text were worked out from the scan and compared across accounts.`);
    const by = [...this.structuralBy].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    if (by.length > 0) notes.push(`They are at ${by.length} route(s): ${by.slice(0, NOTED_ROUTES).map(([route, n]) => `${route} (${n})`).join(", ")}${by.length > NOTED_ROUTES ? `, and ${by.length - NOTED_ROUTES} more` : ""}.`);
    const shared = [...this.structuralShared].sort();
    if (shared.length > 0) notes.push(`At ${shared.length} route(s) an owner was worked out and nothing was compared, because the records of two accounts read alike there or only one account has one: ${shared.slice(0, NOTED_ROUTES).join(", ")}${shared.length > NOTED_ROUTES ? `, and ${shared.length - NOTED_ROUTES} more` : ""}.`);
    if (this.sequential > 0) notes.push(`${this.sequential} route(s) use guessable sequential identifiers where an adjacent record was reachable across accounts. The identifier of one and the next were tested, never a range.`);
    if (this.tenantCompared > 0) notes.push(`${this.tenantCompared} list(s) filtered by a tenant parameter were asked for by an account of another tenant, with the value of the first.`);
    if (this.tenantNoted.length > 0) notes.push(`They are: ${this.tenantNoted.join(", ")}.`);
    if (this.unstable.size > 0) notes.push(`The private text came and went at ${[...this.unstable].slice(0, 5).join(", ")}, so nothing is claimed there.`);
    if (this.empty.length > 0) notes.push(`${this.empty.length} address(es) gave everybody the page that any address gets, so they are not in the table: ${this.empty.slice(0, 10).join(", ")}.`);
    if (this.leftOut.size > 0) notes.push(`${this.leftOut.size} route(s) were left out: the table holds ${MAX_ROUTES}. The first of them: ${[...this.leftOut].slice(0, NOTED_ROUTES).join(", ")}.`);
    if (this.requests >= MAX_REQUESTS) notes.push(`This step stops at ${MAX_REQUESTS} requests and reached that. What was not asked is marked Not tested.`);
    if (ended.size > 0) notes.push(`${this.identities.filter((s) => ended.has(s.id)).map((s) => s.label).join(", ")} lost its session on the way. What was not asked after that is marked Not tested.`);
    return { rows, findings: this.findings, requests: this.requests, recordsCompared: this.recordsCompared, structuralCompared: this.structuralCompared, sequential: this.sequential, tenantCompared: this.tenantCompared, waiting: new Set(this.waiting.map((one) => one.cell)).size, holding: this.holding(), notes };
  }

  /** Plain addresses only: one that needs a header of its own says nothing without it. */
  private holding(): AccessResult["holding"] {
    return [...this.candidates.values()].filter((one) => Object.keys(one.headers).length === 0).flatMap((one) => [...one.owners].map(([owner, texts]) => ({ owner, url: one.url, texts })));
  }

  // ---------------------------------------------------------------- asking

  private keyOf(request: ReadRequest): string {
    return `${request.url} ${JSON.stringify(Object.entries(request.headers).sort())}`;
  }

  /** Ask now, whatever was asked before. */
  private async askAgain(who: Subject, request: ReadRequest): Promise<Answer> {
    const blocked = who.id !== null && this.ended.has(who.id) ? "the session ended" : this.requests >= MAX_REQUESTS ? "the request limit of this step was reached" : !this.input.inScope(request.url) ? "outside the scope" : null;
    if (blocked) return { ...UNASKED, blocked };
    this.requests++;
    return this.input.ask(who.id, request.url, request.headers);
  }

  /** Ask once and remember the answer. */
  private ask(who: Subject, request: ReadRequest): Promise<Answer> {
    const key = `${who.id ?? ""} ${this.keyOf(request)}`;
    const known = this.answers.get(key);
    if (known) return known;
    const answer = this.askAgain(who, request);
    this.answers.set(key, answer);
    return answer;
  }

  // ---------------------------------------------------------------- markers

  /** A marker that a visitor sees on the front page, or two accounts that are one, would prove nothing. Better found out first. */
  private async chooseMarkers(): Promise<void> {
    const nobody = this.input.subjects.find((s) => s.id === null);
    const front = nobody ? await this.ask(nobody, { url: this.base.toString(), headers: {} }) : UNASKED;
    for (const owner of this.identities) {
      const shown = markersIn(front.body, owner.markers);
      this.usable.set(owner.id, owner.markers.filter((marker) => !shown.includes(marker)));
      if (shown.length > 0) this.notes.push(`${owner.label}'s private text is on the public front page, so it proves nothing and was not used.`);
      if (owner.markers.length === 0) this.notes.push(`${owner.label} has no private text set, so a leak of its records cannot be proven.`);
      for (const name of [owner.username, owner.username?.split("@")[0]]) if (name && name.length > 2) this.names.add(name);
    }
    for (const owner of this.identities) {
      for (const viewer of this.identities) {
        if (viewer === owner) continue;
        let same = owner.username !== undefined && owner.username.toLowerCase() === viewer.username?.toLowerCase();
        if (!same && owner.checkUrl && owner.checkUrl === viewer.checkUrl && identifiers({ url: owner.checkUrl, headers: {} }, this.names).length === 0) {
          same = markersIn((await this.ask(viewer, { url: owner.checkUrl, headers: {} })).body, this.markersOf(owner)).length > 0;
        }
        if (!same) continue;
        if (!this.samePerson.has(`${viewer.id} ${owner.id}`)) this.notes.push(`${owner.label} and ${viewer.label} look like the same account, so they were not compared.`);
        this.samePerson.add(`${owner.id} ${viewer.id}`).add(`${viewer.id} ${owner.id}`);
      }
    }
  }

  private markersOf(owner: Subject): string[] {
    return this.usable.get(owner.id ?? "") ?? [];
  }

  // ---------------------------------------------------------------- what to ask for

  private add(request: ReadRequest, source: AccessRow["source"], extra: { by?: string | null; handed?: boolean; sourceFile?: string; variantOf?: string } = {}): Candidate | null {
    const url = new URL(request.url);
    url.hash = "";
    // A crawl writes the brackets of a parameter name both ways, `Query[id]` and `Query%5Bid%5D`: one address, so one route.
    // A page that builds its links from its own address encodes them once more, `Query%255Bid%255D`: still that address.
    url.search = url.search.replace(/%(?:25)*5B/gi, "[").replace(/%(?:25)*5D/gi, "]");
    // A masked value cannot be asked for again.
    if (url.origin !== this.base.origin || !this.input.inScope(url.toString()) || decodeUrl(url.search).includes("****")) return null;
    const clean = { url: url.toString(), headers: request.headers };
    const key = this.keyOf(clean);
    let candidate = this.candidates.get(key);
    if (!candidate) {
      const file = extra.sourceFile ?? this.input.source.find((s) => matchesTemplate(s.template, url.pathname + url.search))?.file ?? null;
      candidate = { ...clean, key, route: "", ids: [], source, sourceFile: file, answered: new Set(), by: new Set(), owners: new Map(), structOwners: new Map(), variantOf: extra.variantOf };
      this.describe(candidate);
      this.candidates.set(key, candidate);
    }
    if (extra.by !== undefined) {
      candidate.answered.add(extra.by);
      if (!extra.handed) candidate.by.add(extra.by);
    }
    return candidate;
  }

  private describe(candidate: Candidate): void {
    candidate.ids = identifiers(candidate, this.names, this.input.source);
    candidate.route = routeOf(candidate.url, candidate.ids);
  }

  /** Ask as the owner. True when its private text comes back: the record is its own. */
  private async holdsOwn(owner: Subject & { id: string }, candidate: Candidate): Promise<boolean> {
    // A page that repeats the address would show a marker that stood in it.
    const asked = [decodeUrl(candidate.url), ...Object.values(candidate.headers)].join("\n");
    const markers = this.markersOf(owner).filter((marker) => !asked.includes(marker));
    if (markers.length === 0) return false;
    const answer = await this.ask(owner, candidate);
    const hits = ok(answer) ? markersIn(answer.body, markers) : [];
    if (hits.length > 0) candidate.owners.set(owner.id, hits);
    return hits.length > 0;
  }

  /** Is this reader shown its own private text at the address? Nothing is noted of it. */
  private async showsOwn(reader: Subject & { id: string }, candidate: Candidate): Promise<boolean> {
    const answer = await this.ask(reader, candidate);
    return ok(answer) && markersIn(answer.body, this.markersOf(reader)).length > 0;
  }

  private keep(candidate: Candidate, ownerId: string): void {
    const key = `${candidate.route} ${ownerId}`;
    const n = this.counts.get(key) ?? 0;
    if (n >= EXAMPLES) return;
    if (n === 0 && !this.kept.some((c) => c.route === candidate.route) && new Set(this.kept.map((c) => c.route)).size >= MAX_ROUTES) {
      this.leftOut.add(candidate.route);
      return;
    }
    this.counts.set(key, n + 1);
    if (!this.kept.includes(candidate)) this.kept.push(candidate);
  }

  private async collect(): Promise<void> {
    const { input, identities } = this;
    for (const item of input.reached) {
      if (item.status < 200 || item.status >= 300 || !READABLE.test(item.contentType)) continue;
      this.add({ url: item.url, headers: Object.fromEntries(Object.entries(item.headers).filter(([name]) => ID_HEADER.test(name))) }, "crawl", { by: item.by, handed: item.handed });
    }

    // The registered address is where everybody starts, so no link has to lead there.
    const nobody = input.subjects.find((s) => s.id === null);
    const start = { url: this.base.toString(), headers: {} };
    if (nobody && ok(await this.ask(nobody, start))) this.add(start, "crawl", { by: null });

    // Find each identity's own records first. Their identifiers decide which addresses are one route.
    const listed: { owner: Subject & { id: string }; from: Candidate; id: string }[] = [];
    for (const owner of identities) {
      const looked = new Map<string, number>();
      for (const candidate of [...this.candidates.values()].filter((c) => c.answered.has(owner.id))) {
        const n = looked.get(candidate.route) ?? 0;
        looked.set(candidate.route, n + 1);
        if (n >= LOOKED_AT || !(await this.holdsOwn(owner, candidate))) continue;
        for (const id of ownIds((await this.ask(owner, candidate)).body, this.markersOf(owner)).slice(0, EXAMPLES)) {
          if (candidate.ids.some((known) => known.value === id)) continue;
          listed.push({ owner, from: candidate, id });
          this.names.add(id);
        }
      }
    }
    const owned = [...this.candidates.values()].filter((c) => c.owners.size === 1);
    for (const a of owned) {
      for (const b of owned) {
        const [mine, theirs] = [a.owners.keys().next().value, b.owners.keys().next().value].map((id) => identities.find((s) => s.id === id));
        const apart = mine && theirs && mine !== theirs ? namedApart(a.url, b.url) : null;
        // Two sections that each crawl reached one of (`/user/index`, `/payouts/index`) differ in one place too. A page
        // that shows the other account its own text is a page everybody has, and its name is no record's.
        if (!mine || !theirs || !apart || (await this.showsOwn(theirs, a)) || (await this.showsOwn(mine, b))) continue;
        for (const name of apart) if (name) this.names.add(name);
      }
    }
    for (const candidate of this.candidates.values()) this.describe(candidate);

    const derived: { owner: Subject & { id: string }; candidate: Candidate | null }[] = [];
    // A list names a record: try the record itself, where such an address would be.
    for (const { owner, from, id } of listed) {
      const url = new URL(from.url);
      url.search = "";
      url.pathname = `${url.pathname.replace(/\/$/, "")}/${encodeURIComponent(id)}`;
      derived.push({ owner, candidate: this.add({ url: url.toString(), headers: from.headers }, "derived") });
    }
    // Routes the source has and nobody linked to, filled in with each identity's own records.
    for (const owner of identities) {
      const records = new Map<string, Set<string>>();
      const learn = (collection: string | undefined, id: string) => records.set(collection ?? "", (records.get(collection ?? "") ?? new Set<string>()).add(id));
      for (const { from, id } of listed.filter((l) => l.owner === owner)) learn(new URL(from.url).pathname.split("/").filter(Boolean).at(-1), id);
      for (const candidate of this.candidates.values()) {
        if (!candidate.owners.has(owner.id)) continue;
        const segments = new URL(candidate.url).pathname.split("/").filter(Boolean);
        for (const id of candidate.ids) if (id.where === "path") learn(segments[Number(id.at) - 1], id.value);
      }
      for (const route of input.source.filter(mayOpen)) {
        const parts = route.template.split("/").filter(Boolean);
        const holes = parts.flatMap((part, i) => (part.startsWith("{") ? [i] : []));
        const [at] = holes;
        if (holes.length !== 1 || at === undefined) continue;
        for (const id of [...(records.get(parts[at - 1] ?? "") ?? [])].slice(0, EXAMPLES)) {
          const path = parts.map((part, i) => (i === at ? encodeURIComponent(id) : part)).join("/");
          derived.push({ owner, candidate: this.add({ url: `${this.base.origin}/${path}`, headers: {} }, "source", { sourceFile: route.file }) });
        }
      }
    }

    for (const owner of identities) for (const candidate of this.candidates.values()) if (candidate.owners.has(owner.id)) this.keep(candidate, owner.id);
    for (const { owner, candidate } of derived) if (candidate && candidate.answered.size === 0 && (await this.holdsOwn(owner, candidate))) this.keep(candidate, owner.id);
    // Where the table is too small for all of them, an address that names a record comes before one that names none.
    const answered = [...this.candidates.values()].filter((candidate) => candidate.answered.size > 0);
    for (const candidate of [...answered.filter((c) => c.ids.length > 0), ...answered.filter((c) => c.ids.length === 0)]) this.keep(candidate, "");
    // Where the table or the requests end before the source does, a route whose name says it moves money or reaches a person comes first.
    const unlinked = input.source.filter(mayOpen);
    for (const route of [...unlinked.filter((one) => sensitiveRoute(one.template)), ...unlinked.filter((one) => !sensitiveRoute(one.template))]) {
      if (route.template.includes("{")) continue;
      const candidate = this.add({ url: this.base.origin + route.template, headers: {} }, "source", { sourceFile: route.file });
      if (candidate && candidate.answered.size === 0) this.keep(candidate, "");
    }
  }

  // ---------------------------------------------------------------- comparing records

  private ruleFor(route: string, subject: string | null): Expectation | null {
    return this.input.rules.find((rule) => rule.route === route && rule.subject === subject)?.expected ?? null;
  }

  private async compareRecords(): Promise<void> {
    /** Routes where a reader was refused a record, by "reader record". */
    const refusedAt = new Map<string, string[]>();
    this.waiting = [];
    const varied = new Set<string>();
    // `kept` grows on the way: another road to a refused record is added at the end and compared in its turn.
    for (let i = 0; i < this.kept.length; i++) {
      const candidate = this.kept[i] as Candidate;
      if (i % CHECK_EVERY === 0 && this.input.endedSessions) this.ended = new Set(await this.input.endedSessions());
      for (const owner of this.identities) {
        if (!candidate.owners.has(owner.id)) continue;
        const refused = await this.compareRecord(candidate, owner, refusedAt);
        const once = `${candidate.route} ${owner.id}`;
        if (!refused || candidate.variantOf || candidate.ids.length === 0 || varied.has(once)) continue;
        varied.add(once);
        for (const url of variantsOf(candidate.url)) {
          if (this.candidates.has(this.keyOf({ url, headers: candidate.headers }))) continue;
          const variant = this.add({ url, headers: candidate.headers }, "derived", { variantOf: candidate.route });
          if (variant && (await this.holdsOwn(owner, variant))) this.keep(variant, owner.id);
        }
      }
    }
    // Refused a record at one address and given the same one at another: no role explains that.
    this.waiting = this.waiting.filter(({ denied, report }) => {
      if (!this.denied.has(denied)) return true;
      report();
      return false;
    });
  }

  /** Everybody else asks for one record. True when at least one of them was refused. */
  private async compareRecord(candidate: Candidate, owner: Subject & { id: string }, refusedAt: Map<string, string[]>): Promise<boolean> {
    // Is the owner's own answer stable? A text that comes and goes proves nothing.
    const markers = markersIn((await this.askAgain(owner, candidate)).body, candidate.owners.get(owner.id) ?? []);
    if (markers.length === 0) {
      this.unstable.add(candidate.route);
      return false;
    }
    this.recordsCompared++;
    const record = candidate.ids.at(-1)?.value ?? "";
    let refused = false;
    for (const viewer of this.input.subjects) {
      if (viewer === owner || this.samePerson.has(`${owner.id} ${viewer.id}`)) continue;
      const first = await this.ask(viewer, candidate);
      if (first.blocked) continue;
      const seen = markersIn(first.body, markers);
      const refusals = `${viewer.id ?? ""} ${record}`;
      if (seen.length === 0) {
        refused = true;
        refusedAt.set(refusals, [...(refusedAt.get(refusals) ?? []), candidate.route]);
        if (record && [401, 403, 404].includes(first.status)) this.denied.add(`${refusals} ${collectionOf(candidate.route)}`);
        continue;
      }
      const rule = this.ruleFor(candidate.route, viewer.id);
      if (rule === "allow") continue;
      // Once can be a race. It has to happen again.
      const second = markersIn((await this.askAgain(viewer, candidate)).body, seen);
      if (second.length === 0) {
        this.unstable.add(candidate.route);
        continue;
      }
      const control = await this.ask(viewer, missingRequest(candidate, candidate.ids));
      if (control.blocked || markersIn(control.body, second).length > 0) {
        this.notes.push(`At ${candidate.route}, ${owner.label}'s private text also reaches ${viewer.label} when nothing that exists is asked for, or that could not be checked, so it was not used as proof there.`);
        continue;
      }
      const linked = candidate.by.has(viewer.id) || candidate.by.has(null);
      const kind: LeakKind = rule === "limited" || linked ? "field" : candidate.ids.length > 0 ? "object" : "function";
      const report = () => {
        const elsewhere = [...(candidate.variantOf ? [candidate.variantOf] : []), ...(record ? (refusedAt.get(refusals) ?? []) : [])];
        const draft = leakDraft({ kind, request: candidate, owner, viewer, answer: first, markers: second, refusedAt: elsewhere, unlinked: candidate.source === "source" });
        const cell = `${candidate.route} ${viewer.id}`;
        if (!this.leaks.has(cell)) this.leaks.set(cell, { finding: draft.fingerprint, status: first.status });
        this.findings.push({ draft, as: viewer.id === null ? null : viewer.label });
        const id = candidate.ids.at(-1);
        this.markerRoutes.add(candidate.route);
        if (kind === "object" && id) this.opened.push({ candidate, owner, viewer, id });
      };
      if (rule === null && mayBeMeant(viewer, owner)) {
        // It waits in the table. With a role that a person gave, that is all there is to say.
        if (viewer.role === "") this.waiting.push({ cell: `${candidate.route} ${viewer.id}`, denied: `${refusals} ${collectionOf(candidate.route)}`, report });
        continue;
      }
      report();
    }
    return refused;
  }

  // ---------------------------------------------------------------- where an identifier comes from

  /**
   * A record opened for a reader who named it. Where the name is hard to guess, the reader has to get
   * it from somewhere: look for it in the answers this reader, or a visitor, was already given at
   * other addresses. An address that this reader never got is not asked for.
   */
  private async handedOut(): Promise<void> {
    const nobody = this.input.subjects.find((s) => s.id === null);
    const done = new Set<string>();
    // Each look that finds one costs one request, and the limit of the step holds here too.
    // The shortest route first: the record itself is named before what hangs under it.
    for (const { candidate: record, owner, viewer, id } of [...this.opened].sort((a, b) => a.candidate.route.length - b.candidate.route.length)) {
      if (id.kind !== "uuid" && id.kind !== "hex") continue;
      for (const reader of new Set([viewer, ...(nobody ? [nobody] : [])])) {
        for (const from of this.kept) {
          const once = `${from.route} ${reader.id ?? ""} ${id.value}`;
          if (done.has(once)) continue;
          // An answer that repeats its own address hands out nothing.
          if (holdsId([decodeUrl(from.url), ...Object.values(from.headers)].join("\n"), id.value)) continue;
          // Only what this reader was given already: by the table, or in the crawl. Nothing is asked that is new to the target.
          const known = this.answers.get(`${reader.id ?? ""} ${this.keyOf(from)}`) ?? (from.answered.has(reader.id) ? this.ask(reader, from) : null);
          const first = known ? await known : null;
          if (!first || !holdsId(first.body, id.value)) continue;
          // Looked at once, whatever comes of it: another record with the same identifier asks nothing again.
          done.add(once);
          // Once can be another reader's answer from a cache. It has to happen again.
          const second = await this.askAgain(reader, from);
          if (!holdsId(second.body, id.value)) continue;
          const control = await this.ask(reader, missingRequest(from, from.ids));
          if (control.blocked || holdsId(control.body, id.value)) continue;
          // The answer can itself be a record that this reader opened without a right. Then it took an identifier to get it: a path goes on through it.
          const through = this.opened.find((one) => one.candidate === from && one.viewer === reader)?.id;
          this.findings.push({ draft: identifierDraft({ request: from, reader, owner, id, opens: record.route, answer: first, through }), as: reader.id === null ? null : reader.label });
        }
      }
    }
  }

  // ---------------------------------------------------------------- ownership without a private text

  /**
   * Work out whose a record is when its answer carries no private text (the common case on real detail
   * endpoints, which return record fields without repeating the owner's email or organisation name):
   * from a list that named its identifier, and from a link that only one identity's pages held. Records
   * that do carry a private text are left to the marker comparison above.
   */
  private async inferStructuralOwners(): Promise<void> {
    if (this.requests >= MAX_REQUESTS) return;
    await this.ownersFromLists();
    await this.ownersFromCrawl();
  }

  /** A record's owner is the one identity whose list named its identifier, and no other account's and no visitor's. */
  private async ownersFromLists(): Promise<void> {
    const listedBy = new Map<string, Set<string | null>>();
    const sample = new Map<string, Candidate>();
    const lists = [...this.candidates.values()].filter((c) => c.ids.length === 0).slice(0, 40);
    for (const candidate of lists) {
      for (const subject of this.input.subjects) {
        const cached = this.answers.get(`${subject.id ?? ""} ${this.keyOf(candidate)}`);
        const answer = cached ? await cached : candidate.answered.has(subject.id) ? await this.ask(subject, candidate) : null;
        if (!answer || !ok(answer)) continue;
        for (const { value } of listedIds(answer.body)) {
          listedBy.set(value, (listedBy.get(value) ?? new Set<string | null>()).add(subject.id));
          if (subject.id !== null && !sample.has(value)) sample.set(value, candidate);
        }
      }
    }
    // Identifiers a detail route was already found for in the crawl: those are handled by the crawl and
    // marker comparisons. Fabricating a child of the list route for them would ask for a route that is
    // not there (a notice board whose entries name a locker is not a board/{locker} endpoint).
    const crawled = new Set([...this.candidates.values()].flatMap((c) => c.ids.map((id) => id.value)));
    const followed = new Map<string, number>();
    for (const [value, by] of listedBy) {
      if (this.requests >= MAX_REQUESTS) return;
      const owners = [...by].filter((id): id is string => id !== null);
      if (by.has(null) || owners.length !== 1 || crawled.has(value)) continue;
      const owner = this.identities.find((s) => s.id === owners[0]);
      const from = sample.get(value);
      if (!owner || !from) continue;
      // A bare word (a controller or section name) is no record identifier, so it is not followed as one.
      if (/^[a-z]+$/i.test(value)) continue;
      const turn = `${from.route} ${owner.id}`;
      const n = followed.get(turn) ?? 0;
      if (n >= LISTED_EACH) continue;
      followed.set(turn, n + 1);
      this.names.add(value);
      const url = new URL(from.url);
      url.search = "";
      const detail = this.add({ url: `${url.origin}${url.pathname.replace(/\/$/, "")}/${encodeURIComponent(value)}`, headers: {} }, "derived", { sourceFile: from.sourceFile ?? undefined });
      if (detail) await this.confirmStructural(owner, detail, "list");
    }
  }

  /** A record's owner is the one identity whose pages linked to it, when the owner is given it and a visitor is refused. */
  private async ownersFromCrawl(): Promise<void> {
    const nobody = this.input.subjects.find((s) => s.id === null);
    if (!nobody) return;
    for (const candidate of [...this.candidates.values()]) {
      if (this.requests >= MAX_REQUESTS) return;
      if (candidate.owners.size > 0 || candidate.structOwners.size > 0 || candidate.ids.length === 0) continue;
      if (!ownableRecord(candidate)) continue;
      const linkedBy = this.identities.filter((s) => candidate.by.has(s.id));
      const owner = linkedBy.length === 1 ? linkedBy[0] : undefined;
      if (!owner) continue;
      if (!ok(await this.ask(owner, candidate))) continue;
      const visitor = await this.ask(nobody, candidate);
      if (!turnedAway(visitor)) continue;
      await this.confirmStructural(owner, candidate, "crawl");
    }
  }

  /** The owner gets a real record here, not the page any address gets, and it carries no private text of its own. */
  private async confirmStructural(owner: Subject & { id: string }, candidate: Candidate, basis: OwnershipBasis): Promise<void> {
    if (candidate.owners.size > 0 || candidate.structOwners.has(owner.id) || this.requests >= MAX_REQUESTS) return;
    // Only a route that names one record is owned. A list or index page is filtered per account, not owned by one.
    if (!ownableRecord(candidate)) return;
    const answer = await this.ask(owner, candidate);
    if (!ok(answer)) return;
    // A record that does carry the owner's private text belongs to the marker comparison above, not here.
    if (markersIn(answer.body, this.markersOf(owner)).length > 0) return;
    const control = await this.ask(owner, missingRequest(candidate, candidate.ids));
    if (control.blocked || (ok(control) && recordsLookAlike(answer.body, control.body))) return;
    candidate.structOwners.set(owner.id, { body: answer.body, fields: fieldSet(answer.body), basis });
    if (!this.structuralOwned.includes(candidate)) this.structuralOwned.push(candidate);
  }

  /**
   * A route is generic, not per-owner, when two accounts' own records at it read almost the same once
   * numbers are set aside: a sub-resource for everybody (opening hours, a status page) that only echoes
   * the identifier it was asked for. Such a route is not an ownership signal, so nothing is claimed.
   */
  private skipStructural(group: { ownerId: string; ref: { body: string; basis: OwnershipBasis } }[]): boolean {
    const byOwner = new Map<string, string>();
    for (const one of group) if (!byOwner.has(one.ownerId)) byOwner.set(one.ownerId, one.ref.body);
    const bodies = [...byOwner.values()];
    for (let i = 0; i < bodies.length; i++) for (let j = i + 1; j < bodies.length; j++) if (similarity(bodies[i] as string, bodies[j] as string) >= 0.9) return true;
    // One account's record cannot be told apart from a shared page unless a list named it exclusively.
    return byOwner.size < 2 && !group.some((one) => one.ref.basis === "list");
  }

  /** Ask every other account and a visitor for a record whose owner carries no private text, and report a cross-account read. */
  private async compareStructural(): Promise<void> {
    const groups = new Map<string, Candidate[]>();
    for (const candidate of this.structuralOwned) if (candidate.owners.size === 0) groups.set(candidate.route, [...(groups.get(candidate.route) ?? []), candidate]);
    for (const group of groups.values()) {
      const owned = group.flatMap((c) => [...c.structOwners].map(([ownerId, ref]) => ({ ownerId, ref })));
      if (this.skipStructural(owned)) {
        const route = group[0]?.route;
        if (route) this.structuralShared.add(route);
        continue;
      }
      for (const candidate of group) {
        for (const [ownerId, ref] of candidate.structOwners) {
          const owner = this.identities.find((s) => s.id === ownerId);
          if (!owner) continue;
          // Is the owner's own answer stable? A shape that comes and goes proves nothing.
          const again = await this.askAgain(owner, candidate);
          if (!ok(again) || !recordsLookAlike(again.body, ref.body)) {
            this.unstable.add(candidate.route);
            continue;
          }
          this.structuralCompared++;
          this.recordsCompared++;
          this.structuralBy.set(candidate.route, (this.structuralBy.get(candidate.route) ?? 0) + 1);
          const controls = new Map<string | null, Answer>();
          const reads = async (viewer: Subject): Promise<Answer | null> => {
            const first = await this.ask(viewer, candidate);
            if (first.blocked || !ok(first) || !recordsLookAlike(first.body, ref.body)) return null;
            const seen = controls.get(viewer.id) ?? (await this.ask(viewer, missingRequest(candidate, candidate.ids)));
            controls.set(viewer.id, seen);
            if (seen.blocked || (ok(seen) && recordsLookAlike(seen.body, first.body))) return null;
            // Once can be a race. It has to happen again.
            const second = await this.askAgain(viewer, candidate);
            return ok(second) && recordsLookAlike(second.body, ref.body) ? first : null;
          };
          const nobody = this.input.subjects.find((s) => s.id === null);
          const visitorReads = nobody ? await reads(nobody) : null;
          for (const viewer of this.input.subjects) {
            if (viewer.id === ownerId || this.samePerson.has(`${ownerId} ${viewer.id}`)) continue;
            const rule = this.ruleFor(candidate.route, viewer.id);
            if (rule === "allow") continue;
            if (viewer.id === null) {
              if (visitorReads) this.reportStructural(candidate, owner, viewer, visitorReads, ref.basis, false);
              continue;
            }
            // A signed-in reader proves a cross-account read only where a visitor cannot read it too (else it is public).
            if (visitorReads || (rule === null && mayBeMeant(viewer, owner))) continue;
            const got = await reads(viewer);
            if (got) this.reportStructural(candidate, owner, viewer, got, ref.basis, true);
          }
        }
      }
    }
  }

  private reportStructural(candidate: Candidate, owner: Subject, viewer: Subject, answer: Answer, basis: OwnershipBasis, visitorRefused: boolean): void {
    const request: TestedRequest = { url: candidate.url, headers: candidate.headers, route: candidate.route, ids: candidate.ids };
    const draft = structuralDraft({ request, owner, viewer, answer, basis, visitorRefused });
    const cell = `${candidate.route} ${viewer.id}`;
    if (!this.leaks.has(cell)) this.leaks.set(cell, { finding: draft.fingerprint, status: answer.status, detail: "It was given a record of another account, worked out without a private text." });
    this.findings.push({ draft, as: viewer.id === null ? null : viewer.label });
    this.structuralRoutes.add(candidate.route);
  }

  // ---------------------------------------------------------------- sequential identifiers

  /**
   * Where a record route numbers its records sequentially and an adjacent identifier (one less or one
   * more than a test account's own) is reachable across accounts, report it as a low amplifier. Only
   * identifiers already known to belong to a test identity are probed, never a range and never a
   * stranger's record. A route whose private-text object leak is already the headline is left to it.
   */
  private async sequentialIds(): Promise<void> {
    const owned = new Map<string, { value: number; ownerId: string; candidate: Candidate }[]>();
    for (const candidate of new Set<Candidate>([...this.candidates.values(), ...this.structuralOwned])) {
      if (this.markerRoutes.has(candidate.route)) continue;
      const last = candidate.ids.at(-1);
      if (!last || last.kind !== "integer") continue;
      const value = Number(last.value);
      if (!Number.isSafeInteger(value)) continue;
      // A worked-out owner counts only where the comparison held: a route taken as shared, or one where nothing was read, says nothing here.
      const owners = [...new Set([...candidate.owners.keys(), ...(this.structuralRoutes.has(candidate.route) ? candidate.structOwners.keys() : [])])];
      if (owners.length === 0) continue;
      const list = owned.get(candidate.route) ?? [];
      for (const ownerId of owners) list.push({ value, ownerId, candidate });
      owned.set(candidate.route, list);
    }
    const nobody = this.input.subjects.find((s) => s.id === null);
    for (const entries of owned.values()) {
      if (this.requests >= MAX_REQUESTS) break;
      // Two accounts that a person said may read here, or that are one person, or of which one stands above the other, prove nothing.
      const may = (readerId: string, ownerId: string, route: string) => {
        const [one, other] = [this.identities.find((s) => s.id === readerId), this.identities.find((s) => s.id === ownerId)];
        if (!one || !other || this.samePerson.has(`${ownerId} ${readerId}`)) return true;
        const rule = this.ruleFor(route, readerId);
        return rule === "allow" || (rule === null && mayBeMeant(one, other));
      };
      const pair = entries.flatMap((a) => entries.filter((b) => b.ownerId !== a.ownerId && Math.abs(b.value - a.value) === 1 && !may(a.ownerId, b.ownerId, b.candidate.route)).map((b) => ({ a, b }))).at(0);
      const reader = pair ? this.identities.find((s) => s.id === pair.a.ownerId) : undefined;
      const owner = pair ? this.identities.find((s) => s.id === pair.b.ownerId) : undefined;
      if (!pair || !reader || !owner) continue;
      // `reader` holds its own record; the neighbour belongs to another account, so `reader` is "another identity" for it.
      const probe = pair.b.candidate;
      // What the owner is given there: a reader has to be given the same kind of record, not a page that says no.
      const own = await this.ask(owner, probe);
      if (!ok(own)) continue;
      const got = await this.adjacentRead(reader, probe, own.body);
      const visitorGot = nobody && this.ruleFor(probe.route, null) !== "allow" ? await this.adjacentRead(nobody, probe, own.body) : null;
      if (!got && !visitorGot) continue;
      const who = got ? reader : (nobody as Subject);
      const answer = (got ?? visitorGot) as Answer;
      const request: TestedRequest = { url: probe.url, headers: probe.headers, route: probe.route, ids: probe.ids };
      this.findings.push({ draft: sequentialDraft({ request, owner, reader: who, answer, visitorToo: visitorGot !== null }), as: who.id === null ? null : who.label });
      this.sequential++;
    }
  }

  /** A reader opened an adjacent record it does not own: a real record, not the page any address gets, and stable. */
  private async adjacentRead(viewer: Subject, candidate: Candidate, own: string): Promise<Answer | null> {
    if (this.requests >= MAX_REQUESTS) return null;
    const first = await this.ask(viewer, candidate);
    if (first.blocked || !ok(first) || !recordsLookAlike(first.body, own)) return null;
    const control = await this.ask(viewer, missingRequest(candidate, candidate.ids));
    if (control.blocked || (ok(control) && recordsLookAlike(control.body, first.body))) return null;
    const second = await this.askAgain(viewer, candidate);
    return ok(second) && recordsLookAlike(second.body, first.body) ? first : null;
  }

  // ---------------------------------------------------------------- lists filtered by a tenant

  /**
   * A list that takes its tenant from the query (`?organisation_id=7`). Where the crawl of one account
   * alone named a value, that value is its tenant's: every other account then asks for the same address,
   * and so does a visitor. Reads only, and only addresses that the crawl was given. A reader counts when
   * it is handed what the owner is handed and not what it gets for its own tenant or for one that does
   * not exist. A list that carries a private text was compared above, with better proof.
   */
  private async tenantLists(): Promise<void> {
    const tenantOf = (candidate: Candidate) => candidate.ids.find((id) => id.where === "query" && tenantParam(id.at) && strongId(id));
    const lists = [...this.candidates.values()].filter((c) => c.source === "crawl" && tenantOf(c) !== undefined);
    /** Whose crawl was led to an address with this value. */
    const namedBy = new Map<string, Set<string | null>>();
    for (const list of lists) for (const who of list.by) namedBy.set(tenantOf(list)?.value ?? "", (namedBy.get(tenantOf(list)?.value ?? "") ?? new Set<string | null>()).add(who));
    const ownerOf = (candidate: Candidate): (Subject & { id: string }) | undefined => {
      const by = namedBy.get(tenantOf(candidate)?.value ?? "") ?? new Set<string | null>();
      const [only, ...more] = [...by].filter((id): id is string => id !== null);
      return by.has(null) || more.length > 0 ? undefined : this.identities.find((s) => s.id === only);
    };
    const nobody = this.input.subjects.find((s) => s.id === null);
    const done = new Set<string>();
    for (const list of lists) {
      if (this.requests >= MAX_REQUESTS || done.size >= TENANT_LISTS) return;
      const [id, owner] = [tenantOf(list), ownerOf(list)];
      if (!id || !owner || list.owners.size > 0 || done.has(`${list.route} ${owner.id}`)) continue;
      const own = await this.ask(owner, list);
      if (!ok(own) || asksForPassword(own.body) || markersIn(own.body, this.markersOf(owner)).length > 0) continue;
      const control = missingRequest(list, [id]);
      const without = await this.ask(owner, control);
      if (without.blocked) continue;
      // The identifiers that the owner's list names and that a tenant that does not exist is not given.
      const exclusive = listedIds(own.body).map((one) => one.value).filter((value) => value !== id.value && !holdsId(without.body, value));
      // The parameter filters nothing: the same list comes back whatever it says.
      if (exclusive.length === 0 && ok(without) && similarity(own.body, without.body) >= 0.9) continue;
      // Is the owner's own answer stable? A list that comes and goes proves nothing.
      const again = await this.askAgain(owner, list);
      if (!ok(again) || !recordsLookAlike(again.body, own.body)) {
        this.unstable.add(list.route);
        continue;
      }
      done.add(`${list.route} ${owner.id}`);
      this.tenantCompared++;
      this.tenantNoted.push(`${list.route} (the tenant of ${owner.label})`);
      const reads = async (viewer: Subject): Promise<{ answer: Answer; proof: "identifiers" | "wording"; count: number } | null> => {
        const first = await this.ask(viewer, list);
        if (first.blocked || !ok(first) || asksForPassword(first.body)) return null;
        const missing = await this.ask(viewer, control);
        if (missing.blocked) return null;
        // What this reader gets for its own tenant, where its crawl was led to this list too.
        const mine = lists.find((other) => other.route === list.route && ownerOf(other)?.id === viewer.id && viewer.id !== null);
        const theirs = mine ? await this.ask(viewer, mine) : null;
        const others = [missing, ...(theirs ? [theirs] : [])].filter(ok);
        if (exclusive.length > 0) {
          const foreign = exclusive.filter((value) => holdsId(first.body, value) && !others.some((other) => holdsId(other.body, value)));
          if (foreign.length === 0) return null;
          // Once can be a race. It has to happen again.
          const second = await this.askAgain(viewer, list);
          return ok(second) && foreign.every((value) => holdsId(second.body, value)) ? { answer: first, proof: "identifiers", count: foreign.length } : null;
        }
        // No identifier in the list: the wording has to be the owner's, and not what this reader gets elsewhere.
        if (viewer.id !== null && (!theirs || !ok(theirs))) return null;
        if (similarity(first.body, own.body) < SAME || others.some((other) => similarity(other.body, first.body) >= 0.9)) return null;
        const second = await this.askAgain(viewer, list);
        return ok(second) && similarity(second.body, own.body) >= SAME ? { answer: first, proof: "wording", count: 0 } : null;
      };
      const report = (viewer: Subject, got: { answer: Answer; proof: "identifiers" | "wording"; count: number }, visitorRefused: boolean) => {
        const request: TestedRequest = { url: list.url, headers: list.headers, route: list.route, ids: list.ids };
        const draft = tenantDraft({ request, param: id.at, owner, viewer, ...got, visitorRefused });
        const cell = `${list.route} ${viewer.id}`;
        if (!this.leaks.has(cell)) this.leaks.set(cell, { finding: draft.fingerprint, status: got.answer.status, detail: "It was given the list of another account's tenant, by naming that tenant in the address." });
        this.findings.push({ draft, as: viewer.id === null ? null : viewer.label });
      };
      const visitorReads = nobody && this.ruleFor(list.route, null) !== "allow" ? await reads(nobody) : null;
      if (nobody && visitorReads) report(nobody, visitorReads, false);
      for (const viewer of this.identities) {
        if (viewer.id === owner.id || this.samePerson.has(`${owner.id} ${viewer.id}`)) continue;
        const rule = this.ruleFor(list.route, viewer.id);
        // A signed-in reader proves a read across tenants only where a visitor cannot read it too (else it is public).
        if (rule === "allow" || visitorReads || (rule === null && mayBeMeant(viewer, owner))) continue;
        const got = await reads(viewer);
        if (got) report(viewer, got, nobody !== undefined);
      }
    }
  }

  // ---------------------------------------------------------------- the table

  private async table(): Promise<AccessRow[]> {
    const { subjects, source } = this.input;
    const rows: AccessRow[] = [];
    const groups = new Map<string, Candidate[]>();
    for (const candidate of this.kept) groups.set(candidate.route, [...(groups.get(candidate.route) ?? []), candidate]);
    for (const [route, group] of groups) {
      const first = group.find((c) => c.source === "crawl") ?? group[0];
      if (!first) continue;
      const cells: AccessCell[] = [];
      for (const viewer of subjects) cells.push(await this.cell(route, group, viewer));
      // In the source, but nobody gets an answer there: another version of the app, most likely.
      if (first.source === "source" && cells.every((cell) => cell.status === 404 || cell.status === 405)) continue;
      if (cells.every((cell) => cell.nowhere && cell.confirmed === null)) {
        this.empty.push(route);
        continue;
      }
      rows.push({ route, example: first.url, source: first.source, sourceFile: first.sourceFile, cells });
    }
    let notListed = 0;
    for (const route of source) {
      const name = rowName(route);
      if (!route.methods.includes("GET") || groups.has(name) || rows.some((row) => matchesTemplate(route.template, row.route))) continue;
      const detail = route.changes ? `Its source changes something when it is opened (${route.changes}), so it was not opened.` : looksLikeAction(route.template) ? "Its name says it does something and nothing links to it, so it was not opened." : route.template.includes("{") ? "No test account is known to have a record here." : null;
      if (!detail) continue;
      // A route that was not opened is listed with the reason. Where the table is full, it is counted and said.
      if (rows.length >= MAX_ROUTES) {
        notListed++;
        continue;
      }
      rows.push({
        route: name,
        example: null,
        source: "source",
        sourceFile: route.file,
        cells: subjects.map((s) => ({ subject: s.id, label: s.label, outcome: "untested", status: null, detail, confirmed: this.ruleFor(name, s.id), proposed: null, finding: null })),
      });
    }
    if (notListed > 0) this.notes.push(`${notListed} route(s) of the source that were not opened are not listed: the table holds ${MAX_ROUTES}.`);
    await this.unlinkedOpen(rows, groups);
    this.gated(rows);
    return rows.sort((a, b) => a.route.localeCompare(b.route));
  }

  /**
   * A sensitive route of the source that no link leads to and that opens for a visitor. Nobody is led there, so
   * `exposes` has no rightful reader to compare with. What stands in for one: other routes of the same section turn the
   * visitor away and let a test account in. A route that another system calls has to be open, and is left out.
   */
  private async unlinkedOpen(rows: AccessRow[], groups: Map<string, Candidate[]>): Promise<void> {
    const nobody = this.input.subjects.find((s) => s.id === null);
    if (!nobody) return;
    const sectionOf = (route: string) => (route.split("?")[0] ?? "").split("/")[1] ?? "";
    const visitorOf = (row: AccessRow) => row.cells.find((cell) => cell.subject === null);
    const gatedIn = new Map<string, string[]>();
    for (const row of rows) {
      const letIn = row.cells.some((cell) => cell.subject !== null && cell.outcome === "allowed" && !cell.nowhere);
      if (row.example && visitorOf(row)?.outcome === "refused" && letIn) gatedIn.set(sectionOf(row.route), [...(gatedIn.get(sectionOf(row.route)) ?? []), row.route]);
    }
    for (const row of rows) {
      const visitor = visitorOf(row);
      const beside = gatedIn.get(sectionOf(row.route)) ?? [];
      const candidate = groups.get(row.route)?.[0];
      if (row.source !== "source" || !candidate || candidate.by.size > 0 || !sensitiveRoute(row.route) || calledByAnotherSystem(row.route) || beside.length === 0) continue;
      if (!visitor || visitor.outcome !== "allowed" || visitor.nowhere || visitor.finding !== null || visitor.confirmed !== null) continue;
      const answer = await this.ask(nobody, candidate);
      // A page of its own, in words: a schema, a file or an empty answer is nothing that a check has to stand before.
      if (!ok(answer) || asksForPassword(answer.body) || !/html|json/i.test(answer.contentType) || answer.body.trim().length < 40) continue;
      const again = await this.askAgain(nobody, candidate);
      if (!ok(again) || similarity(again.body, answer.body) < SAME) continue;
      const draft = unlinkedDraft({ request: { url: candidate.url, headers: candidate.headers, route: candidate.route, ids: candidate.ids }, answer, gatedBeside: beside });
      this.findings.push({ draft, as: null });
      visitor.finding = draft.fingerprint;
    }
  }

  /** The routes that move money or reach a person, where a visitor was turned away and a test account is let in: one finding for information. */
  private gated(rows: AccessRow[]): void {
    const routes = rows.flatMap((row) => {
      const visitor = row.cells.find((cell) => cell.subject === null);
      const open = row.cells.some((cell) => cell.subject !== null && cell.outcome === "allowed" && !cell.nowhere);
      return row.example && sensitiveRoute(row.route) && visitor?.outcome === "refused" && open && row.cells.every((cell) => cell.finding === null) ? [{ route: row.route, example: row.example, status: visitor.status }] : [];
    });
    if (routes.length > 0) this.findings.push({ draft: gatedDraft({ baseUrl: this.input.baseUrl, routes }), as: null });
  }

  /** Is this a route that moves money or reaches a person, opened by a reader whom the interface does not lead there? */
  private exposes(viewer: Subject, candidate: Candidate): Exposure | null {
    if (!sensitiveRoute(candidate.route) || candidate.by.has(null) || candidate.by.has(viewer.id)) return null;
    const led = this.identities.filter((s) => candidate.by.has(s.id));
    if (led.length === 0) return null;
    if (viewer.id === null) return "visitor";
    return standing(viewer) === "ordinary" && led.every((s) => standing(s) === "elevated") ? "cross-role" : null;
  }

  private async cell(route: string, group: Candidate[], viewer: Subject): Promise<AccessCell> {
    const confirmed = this.ruleFor(route, viewer.id);
    const cell = { subject: viewer.id, label: viewer.label, confirmed, proposed: this.propose(viewer, group), finding: null };
    const leak = this.leaks.get(`${route} ${viewer.id}`);
    if (leak) return { ...cell, outcome: "allowed", status: leak.status, detail: leak.detail ?? "It was given another account's private text.", foreign: true, finding: leak.finding };
    const others = group.filter((c) => this.ownedByAnother(c, viewer));
    if (others.length > 0) {
      const judged = await this.judgeRecords(viewer, others);
      return { ...cell, ...judged, ...(judged.foreign && viewer.id !== null && viewer.role === "" ? { detail: `${judged.detail} ${whyMeant(viewer)}` } : {}) };
    }
    const shared = await this.sharedRecord(viewer, group);
    if (shared) {
      const { candidate, answer, other } = shared;
      const asked = { ...cell, proposed: viewer.role !== "" && isElevated(viewer.role) ? cell.proposed : null, outcome: "allowed" as const, status: answer.status, detail: `${other.label} gets the same record, and a visitor does not. Nothing in it shows whose it is.`, foreign: true };
      if (confirmed === null || confirmed === "allow") return asked;
      const again = await this.askAgain(viewer, candidate);
      if (!ok(again) || similarity(again.body, answer.body) < SAME) return asked;
      const draft = sharedDraft(candidate, answer, viewer, other);
      this.findings.push({ draft, as: viewer.label });
      return { ...asked, finding: draft.fingerprint };
    }
    const { proof, ...judged } = await this.judgePage(viewer, group);
    // Nobody decided: a route that moves money or reaches a person, open to a reader who is not led there, is reported without being asked.
    const exposure = proof && confirmed === null && !asksForPassword(proof.answer.body) ? this.exposes(viewer, proof.request) : null;
    if (proof && exposure) {
      const sensitive = sensitiveDraft({ request: proof.request, viewer, reference: proof.reference, answer: proof.answer, exposure });
      this.findings.push({ draft: sensitive, as: viewer.id === null ? null : viewer.label });
      return { ...cell, ...judged, finding: sensitive.fingerprint };
    }
    if (!proof || confirmed !== "refuse") return { ...cell, ...judged };
    const draft = functionDraft(proof.request, proof.answer, viewer, proof.reference);
    this.findings.push({ draft, as: viewer.id === null ? null : viewer.label });
    return { ...cell, ...judged, finding: draft.fingerprint };
  }

  /** A record without a private text that this reader and another account both get, and a visitor does not. */
  private async sharedRecord(viewer: Subject, group: Candidate[]): Promise<{ candidate: Candidate; answer: Answer; other: Subject } | null> {
    const nobody = this.input.subjects.find((s) => s.id === null);
    if (viewer.id === null || !nobody) return null;
    const given = async (who: Subject, candidate: Candidate) => {
      const answer = await this.ask(who, candidate);
      return ok(answer) && !asksForPassword(answer.body) ? answer : null;
    };
    for (const candidate of group) {
      if (candidate.ids.length === 0 || candidate.owners.size > 0 || (await given(nobody, candidate))) continue;
      const answer = await given(viewer, candidate);
      if (!answer) continue;
      const missing = await this.ask(viewer, missingRequest(candidate, candidate.ids));
      if (missing.blocked || (ok(missing) && similarity(answer.body, missing.body) >= 0.9)) continue;
      for (const other of this.identities) {
        if (other.id === viewer.id || this.samePerson.has(`${other.id} ${viewer.id}`)) continue;
        // An administrator who can open a user's record says nothing against that user.
        if (standing(other) === "elevated" && standing(viewer) !== "elevated") continue;
        const theirs = await given(other, candidate);
        if (theirs && similarity(answer.body, theirs.body) >= SAME) return { candidate, answer, other };
      }
    }
    return null;
  }

  private ownedByAnother(candidate: Candidate, viewer: Subject): boolean {
    return [...candidate.owners.keys()].some((id) => id !== viewer.id && !this.samePerson.has(`${id} ${viewer.id}`));
  }

  private propose(viewer: Subject, group: Candidate[]): Expectation | null {
    const reachedBy = new Set(group.flatMap((c) => [...c.by]));
    const owners = this.identities.filter((s) => s !== viewer && group.some((c) => c.owners.has(s.id)));
    if (owners.length > 0) {
      if (viewer.id !== null && isElevated(viewer.role) && owners.every((owner) => standing(owner) !== "elevated")) return "allow";
      // Nothing is suggested about an account of which nobody has said what it is.
      if (viewer.id !== null && viewer.role === "" && standing(viewer) !== "ordinary") return null;
      return reachedBy.has(null) ? "limited" : "refuse";
    }
    if (reachedBy.has(null)) return "allow";
    // The role that was given does not fit an administration page: asked once, and the answer is kept.
    if (viewer.role !== "" && !isElevated(viewer.role) && isAdminRoute(group[0]?.route ?? "")) return reachedBy.has(viewer.id) ? null : "refuse";
    if (reachedBy.has(viewer.id)) return "allow";
    if (reachedBy.size === 0) return null;
    if (viewer.id === null) return "refuse";
    const readers = this.identities.filter((s) => reachedBy.has(s.id));
    return readers.every((s) => standing(s) === "elevated") && standing(viewer) === "ordinary" ? "refuse" : null;
  }

  private async judgeRecords(viewer: Subject, records: Candidate[]): Promise<Judged> {
    let judged: Judged = { outcome: "untested", status: null, detail: "Nothing was asked." };
    for (const record of records) {
      const answer = await this.ask(viewer, record);
      if (answer.blocked) {
        if (judged.outcome === "untested") judged = blockedCell(answer);
      } else if (!ok(answer)) {
        if (judged.outcome === "untested") judged = refusal(answer);
      } else {
        if ([...record.owners].some(([id, markers]) => id !== viewer.id && markersIn(answer.body, markers).length > 0)) return { outcome: "allowed", status: answer.status, detail: "It was given another account's record.", foreign: true };
        judged = { outcome: "withheld", status: answer.status, detail: "It got an answer, without the other account's private text." };
      }
    }
    return judged;
  }

  private async judgePage(viewer: Subject, group: Candidate[]): Promise<Judged & { proof?: { request: Candidate; answer: Answer; reference: Subject } }> {
    const candidate = group.find((c) => c.by.has(viewer.id)) ?? (group[0] as Candidate);
    const answer = await this.ask(viewer, candidate);
    if (answer.blocked) return blockedCell(answer);
    if (!ok(answer)) return refusal(answer);
    // Somebody who reaches it through the interface and whom nobody has ruled out: what the real page looks like.
    const reference = this.input.subjects.find((s) => s !== viewer && candidate.by.has(s.id) && this.ruleFor(candidate.route, s.id) !== "refuse");
    const real = reference ? await this.ask(reference, candidate) : null;
    if (asksForPassword(answer.body) && real && !asksForPassword(real.body)) return { outcome: "refused", status: answer.status, detail: "It answered with a sign-in page." };
    const missing = await this.ask(viewer, missingRequest(candidate, candidate.ids));
    if (ok(missing) && similarity(answer.body, missing.body) >= 0.9) return { outcome: "withheld", status: answer.status, detail: "It answered with the same page as an address that does not exist.", nowhere: true };
    const judged = { outcome: "allowed", status: answer.status, detail: candidate.by.has(viewer.id) ? "Links lead it to this page." : "No link leads it here, but it opens." } satisfies Judged;
    if (!reference || !real || !ok(real) || missing.blocked || similarity(answer.body, real.body) < 0.8) return judged;
    const again = await this.askAgain(viewer, candidate);
    return ok(again) && similarity(again.body, real.body) >= 0.8 ? { ...judged, proof: { request: candidate, answer, reference } } : judged;
  }
}

type Judged = Pick<AccessCell, "outcome" | "status" | "detail" | "foreign" | "nowhere">;

const blockedCell = (answer: Answer): Judged => ({ outcome: "untested", status: null, detail: `Not asked: ${answer.blocked}.` });

function refusal(answer: Answer): Judged {
  const { status } = answer;
  if (status >= 500) return { outcome: "untested", status, detail: `It answered ${status}, an error, which says nothing about access.` };
  if (status === 429) return { outcome: "untested", status, detail: "It answered 429: too many requests." };
  return { outcome: "refused", status, detail: status >= 300 && status < 400 ? `It answered ${status} and sent the reader elsewhere.` : `It answered ${status}.` };
}

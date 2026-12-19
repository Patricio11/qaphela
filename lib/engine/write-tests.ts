import { type WriteAsk, WriteRefused, type WriteResult } from "@/scanner-images/egress-proxy/ledger";
import { idBody, type Lookup, noSuchId, recipeBody, recipeType, recordGone, recordPath, requestName, valueAt, viewPath, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import type { Answer, Subject } from "./access";
import { markersIn } from "./access-parts";
import { judgeRender } from "./render-check";
import { mayBeMeant, standing, whyMeant } from "./roles";
import type { ObservationDraft } from "./types";
import { changeDraft, readDraft, renderDraft } from "./write-findings";

/**
 * The canary write tests (ROADMAP.md, Phase 3D). One identity makes a record with a random marker in
 * it. Then everybody else tries to read it, change it and delete it, and the owner looks at what became
 * of it.
 *
 * What the owner reads back is the only proof. An application can answer 200 and refuse, or 403 and do
 * it all the same. And before anybody else tries, the owner does the same thing: where the owner's own
 * change does not work, a form token may be missing or the address may be broken, and then a refusal
 * says nothing about access control.
 *
 * No database and no network of its own. Every change goes through the proxy's ledger, which decides
 * for itself what may be sent.
 *
 * A recipe that names a page gets one more test (Phase 5): a record whose text holds a harmless mark for
 * a browser, and its owner loads the page in a browser. The proof there is what the browser made of it.
 */

/** `render`: how a page shows the text of a record to its owner. */
export type WriteAction = "read" | "update" | "delete" | "render";
/**
 * broken: shown twice that somebody else can. held: tried, and the owner's record was as before. ask:
 * an administrator can, and only a person knows whether that is meant. unclear: tried, and it says
 * nothing. untested: not tried.
 */
export type WriteOutcome = "broken" | "held" | "ask" | "unclear" | "untested";

/** One line of the result: who tried what with whose record. Kept with the scan, so without any value of a record. */
export interface WriteRow {
  recipe: string;
  action: WriteAction;
  request: string;
  owner: string;
  /** Null: nobody was signed in. */
  as: string | null;
  outcome: WriteOutcome;
  detail: string;
}

export interface MadeRecord {
  marker: string;
  id: string | null;
  /** Why there is no record to work with. */
  note: string | null;
}

export interface WriteInput {
  origin: string;
  recipes: WriteRecipe[];
  /** Nobody, and the identities that are signed in. */
  subjects: Subject[];
  /** Did a person decide, in the access table, that this reader may open this route? */
  mayRead: (route: string, subject: string | null) => boolean;
  /** `render`: the text is the marker with the mark for a browser after it. */
  create: (recipe: WriteRecipe, owner: { id: string; label: string }, render?: boolean) => Promise<MadeRecord>;
  /** Load one page in a browser as an identity, and give the page as the browser had it. `dom` null: it showed none. Absent: there is no browser here, and no page is tested. */
  browse?: (as: string, url: string) => Promise<{ dom: string | null; browser: string }>;
  /** The owner deletes it. `gone`: the owner looked, and it is not there. */
  remove: (marker: string) => Promise<{ gone: boolean; problem?: string }>;
  /** Through the ledger. Rejects with WriteRefused when it was not sent. */
  send: (ask: WriteAsk) => Promise<WriteResult>;
  /** One GET. */
  ask: (as: string | null, url: string) => Promise<Answer>;
  /** Is this identity signed in now? */
  alive: (id: string) => Promise<boolean>;
}

export interface WriteTestResult {
  rows: WriteRow[];
  findings: { draft: ObservationDraft; as: string | null }[];
  notes: string[];
}

type Identity = Subject & { id: string };
interface Canary {
  recipe: WriteRecipe;
  owner: Identity;
  marker: string;
  id: string;
}
/** What the owner finds where the record was. `text`: what the marker's field holds now. */
type Seen = { state: "there"; text: string; status: number } | { state: "gone"; status: number } | { state: "unclear"; why: string };
/** One way to read a record. */
interface Road {
  request: string;
  post: Lookup | null;
  lookup?: number;
}
type Tell = (viewer: Subject, outcome: WriteOutcome, detail: string) => void;

/** This test says nothing, and why. */
class Unclear extends Error {}
/** The ledger sends no more. */
class LimitReached extends Error {}

const LIMIT = /\bthe limit of\b/i;
const failed = (status: number) => status === 429 || status >= 500 || status === 0;
const label = (subject: Subject) => (subject.id === null ? null : subject.label);

const RANK = { ordinary: 0, unknown: 1, elevated: 2 } as const;

export async function testWrites(input: WriteInput): Promise<WriteTestResult> {
  return new WriteTests(input).run();
}

class WriteTests {
  private readonly input: WriteInput;
  private readonly identities: Identity[];
  private readonly rows: WriteRow[] = [];
  private readonly findings: WriteTestResult["findings"] = [];
  private readonly notes = new Set<string>();
  private readonly twins = new Map<string, Promise<"apart" | "same" | "unknown">>();
  private attempts = 0;

  constructor(input: WriteInput) {
    this.input = input;
    this.identities = input.subjects.filter((one): one is Identity => one.id !== null);
  }

  async run(): Promise<WriteTestResult> {
    for (const recipe of this.input.recipes) await this.testRecipe(recipe);
    return { rows: this.rows, findings: this.findings, notes: [...this.notes] };
  }

  // ---------------------------------------------------------------- one recipe

  private async testRecipe(recipe: WriteRecipe): Promise<void> {
    const { update, remove } = recipe;
    const plan: { action: WriteAction; request: string; run: (canary: Canary, viewers: Subject[], tell: Tell) => Promise<void> }[] = [];
    if (recipe.ownerOnly) for (const road of this.roads(recipe)) plan.push({ action: "read", request: road.request, run: (canary, viewers, tell) => this.testRead(canary, road, viewers, tell) });
    else this.notes.add(`"${recipe.name}": the recipe does not say that only the owner may read such a record, so reading it was not tested.`);
    if (update) plan.push({ action: "update", request: requestName(update.method, update.path, update.query), run: (canary, viewers, tell) => this.testUpdate(canary, viewers, tell) });
    if (remove) plan.push({ action: "delete", request: requestName(remove.method, remove.path, remove.body?.query), run: (canary, viewers, tell) => this.testDelete(canary, viewers, tell) });

    // An ordinary account's record is the one that has to be safe from others.
    const owners = [...this.identities].sort((a, b) => RANK[standing(a)] - RANK[standing(b)]);
    let canary: Canary | null = null;
    let why = "No identity is signed in.";
    for (const owner of owners) {
      const made = await this.make(recipe, owner);
      if (!("why" in made)) {
        canary = made;
        break;
      }
      why = `${owner.label} could not make a record. ${made.why}`;
      if (LIMIT.test(made.why)) break;
    }
    const owner = canary?.owner ?? owners[0];
    // An administrator last: what it deletes is then not missed by anybody after it.
    const others = this.input.subjects.filter((one) => one.id !== owner?.id).sort((a, b) => RANK[standing(a)] - RANK[standing(b)]);
    const viewers: Subject[] = [];
    const twins = new Map<Subject, string>();
    for (const viewer of canary ? others : []) {
      const apart = await this.apart((canary as Canary).owner, viewer);
      if (apart === "apart") viewers.push(viewer);
      else twins.set(viewer, apart === "same" ? `${viewer.label} and ${owner?.label} are the same account.` : `It could not be shown that ${viewer.label} and ${owner?.label} are two accounts. Give both a private text.`);
    }

    for (const { action, request, run } of plan) {
      const told = new Set<Subject>();
      const tell: Tell = (viewer, outcome, detail) => {
        told.add(viewer);
        this.rows.push({ recipe: recipe.name, action, request, owner: owner?.label ?? "", as: label(viewer), outcome, detail });
      };
      const rest = (outcome: WriteOutcome, detail: string) => {
        for (const viewer of others) if (!told.has(viewer)) tell(viewer, outcome, detail);
      };
      if (!canary) {
        rest("untested", why);
        continue;
      }
      for (const [viewer, detail] of twins) tell(viewer, "untested", detail);
      if (viewers.length === 0) continue;
      try {
        await run(canary, viewers, tell);
      } catch (error) {
        if (error instanceof LimitReached) {
          this.notes.add(`The limit of requests that change something, or that read by POST, was reached at "${recipe.name}". What came after it is marked Not tested.`);
          rest("untested", "The limit of requests in one scan was reached.");
        } else if (error instanceof Unclear) rest("unclear", error.message);
        else throw error;
      }
    }
    if (recipe.view) await this.testView(recipe, canary?.owner ?? null, why);
  }

  /**
   * How the page of a recipe shows the text of a record. A record of its own, made by the ledger like every
   * other and removed here again, whatever the browser showed. Nobody else is asked: the owner looks at its
   * own record, and that is enough to see whether a script in a text runs.
   */
  private async testView(recipe: WriteRecipe, owner: Identity | null, why: string): Promise<void> {
    const path = viewPath(recipe) ?? recipe.read.path;
    const tell = (outcome: WriteOutcome, detail: string) => void this.rows.push({ recipe: recipe.name, action: "render", request: requestName("GET", path), owner: owner?.label ?? "", as: owner?.label ?? null, outcome, detail });
    if (!owner) return tell("untested", why);
    const { browse } = this.input;
    if (!browse) return tell("untested", "There is no browser here to load the page in.");
    const made = await this.make(recipe, owner, true);
    if ("why" in made) {
      if (LIMIT.test(made.why)) this.notes.add(`The limit of requests that change something, or that read by POST, was reached at "${recipe.name}". What came after it is marked Not tested.`);
      return tell("untested", LIMIT.test(made.why) ? "The limit of requests in one scan was reached." : `${owner.label} could not make a record with the mark in it. ${made.why}`);
    }
    try {
      if (!(await this.input.alive(owner.id))) throw new Unclear(`${owner.label} is no longer signed in.`);
      const url = this.input.origin + recordPath(path, made.id);
      const answer = await this.input.ask(owner.id, url);
      if (answer.blocked) throw new Unclear(`Not asked: ${answer.blocked}.`);
      if (answer.status < 200 || answer.status >= 300) throw new Unclear(`The page answered ${answer.status} to ${owner.label}, so it did not show the record.`);
      const { dom, browser } = await browse(owner.id, url);
      const { shown, product } = judgeRender(made.marker, dom);
      if (shown === "none") throw new Unclear(`${browser} showed no page for the address.`);
      if (shown === "absent") throw new Unclear("The page did not show the text of the record, so it says nothing. Is it the page that shows this field?");
      if (shown === "blocked") throw new Unclear(`The text is in the page as HTML, not as text, and its script did not run in ${browser}. Something else stopped it, such as a Content-Security-Policy. Another browser can differ. Look at it by hand.`);
      if (shown === "cleaned") return tell("held", "The page shows the text as HTML, with the script taken out of it.");
      if (shown === "text") return tell("held", "The page shows the text as text. No element came of it, and nothing ran.");
      this.findings.push({ draft: renderDraft({ origin: this.input.origin, recipe, path, owner, marker: made.marker, id: made.id, answer, browser, product }), as: owner.label });
      tell("broken", `The page built the text into itself as HTML, and the script in it ran in ${browser}. It set a mark and did nothing else.`);
    } catch (error) {
      if (!(error instanceof Unclear)) throw error;
      tell("unclear", error.message);
    } finally {
      // Whatever was seen: this record holds a script, and it does not stay. What fails here is tried again when the step ends.
      const gone = await this.input.remove(made.marker).catch(() => ({ gone: false }));
      if (!gone.gone) this.notes.add(`"${recipe.name}": the record with the mark for a browser was not removed at once. It is tried again when the step ends, and listed if it stays.`);
    }
  }

  /** The ways to read a record. The first is the one the owner reads it back by. */
  private roads(recipe: WriteRecipe): [Road, ...Road[]] {
    const { read, lookups = [] } = recipe;
    return [{ request: requestName(read.post ? "POST" : "GET", read.path, read.post?.query), post: read.post ? { ...read.post, path: read.path } : null }, ...lookups.map((post, lookup) => ({ request: requestName("POST", post.path, post.query), post, lookup }))];
  }

  /** Two identities that are one account would look like a missing check. */
  private apart(owner: Identity, viewer: Subject): Promise<"apart" | "same" | "unknown"> {
    if (viewer.id === null) return Promise.resolve("apart");
    const key = `${owner.id} ${viewer.id}`;
    const known = this.twins.get(key);
    if (known) return known;
    const find = async () => {
      const [mine, theirs] = [owner.username, viewer.username].map((one) => one?.trim().toLowerCase() || null);
      if (mine && mine === theirs) return "same" as const;
      if (owner.checkUrl && owner.markers.length > 0) {
        const shown = markersIn((await this.input.ask(owner.id, owner.checkUrl)).body, owner.markers);
        const seen = shown.length > 0 ? await this.input.ask(viewer.id, owner.checkUrl) : null;
        if (seen && !seen.blocked) return markersIn(seen.body, shown).length > 0 ? ("same" as const) : ("apart" as const);
      }
      return mine && theirs ? ("apart" as const) : ("unknown" as const);
    };
    const found = find();
    this.twins.set(key, found);
    return found;
  }

  // ---------------------------------------------------------------- requests

  private async make(recipe: WriteRecipe, owner: Identity, render = false): Promise<Canary | { why: string }> {
    const made = await (render ? this.input.create(recipe, { id: owner.id, label: owner.label }, true) : this.input.create(recipe, { id: owner.id, label: owner.label }));
    return made.id === null ? { why: made.note ?? "The target did not say what it made." } : { recipe, owner, marker: made.marker, id: made.id };
  }

  /** One more record of the same kind. */
  private async another(canary: Canary): Promise<Canary> {
    const made = await this.make(canary.recipe, canary.owner);
    if (!("why" in made)) return made;
    if (LIMIT.test(made.why)) throw new LimitReached();
    throw new Unclear(`Another record could not be made. ${made.why}`);
  }

  private async send(ask: WriteAsk): Promise<WriteResult> {
    try {
      return await this.input.send(ask);
    } catch (error) {
      if (error instanceof WriteRefused && LIMIT.test(error.message)) throw new LimitReached();
      throw new Unclear(`${error instanceof WriteRefused ? "Not sent" : "No answer"}: ${error instanceof Error ? error.message : "the reason is not known"}.`);
    }
  }

  /** The record by one of its roads, as anybody. `missing`: one that does not exist. */
  private async open(canary: Canary, road: Road, as: string | null, missing = false): Promise<{ status: number; body: string; contentType: string }> {
    const { recipe, marker, id } = canary;
    if (!road.post) {
      const none = /^\d+$/.test(id) ? "2147480017" : "qaphela-no-such-record";
      const answer = await this.input.ask(as, this.input.origin + recordPath(recipe.read.path, missing ? none : id));
      if (answer.blocked) throw new Unclear(`Not asked: ${answer.blocked}.`);
      return answer;
    }
    const answer = await this.send({
      recipe: recipe.id,
      op: "read",
      marker,
      as,
      method: "POST",
      url: this.input.origin + road.post.path,
      headers: { "content-type": recipeType(road.post) },
      body: idBody(road.post, missing ? noSuchId(road.post) : id),
      ...(road.lookup === undefined ? {} : { lookup: road.lookup }),
      ...(missing ? { missing } : {}),
    });
    if (answer.problem) throw new Unclear(answer.problem);
    return { status: answer.status, body: answer.body, contentType: String(answer.headers["content-type"] ?? "") };
  }

  /** The owner looks at the record. */
  private async look(canary: Canary): Promise<Seen> {
    const road = this.roads(canary.recipe)[0];
    const answer = await this.open(canary, road, canary.owner.id);
    const { status } = answer;
    if (recordGone(canary.recipe, answer)) {
      // GraphQL can say "nothing" to somebody whose session has ended. So the session is looked at, and the record once more.
      if (!road.post?.query) return { state: "gone", status };
      if (!(await this.input.alive(canary.owner.id))) return { state: "unclear", why: `${canary.owner.label} is no longer signed in.` };
      if (recordGone(canary.recipe, await this.open(canary, road, canary.owner.id))) return { state: "gone", status };
      return { state: "unclear", why: "The record was gone once and then there again." };
    }
    let text: unknown;
    try {
      text = status >= 200 && status < 300 ? valueAt(JSON.parse(answer.body), canary.recipe.read.field) : undefined;
    } catch {
      // Not JSON, so it is not the record.
    }
    return typeof text === "string" ? { state: "there", text, status } : { state: "unclear", why: `When ${canary.owner.label} read the record back, the answer was ${status} and did not hold it.` };
  }

  private change(canary: Canary, as: string | null, text: string): Promise<WriteResult> {
    const { recipe, marker, id } = canary;
    const { update } = recipe;
    if (!update) throw new Unclear("The recipe has no update.");
    return this.send({ recipe: recipe.id, op: "update", marker, as, method: update.method, url: this.input.origin + recordPath(update.path, id), headers: { "content-type": recipeType(update) }, body: recipeBody(update, recipe.markerField, text, id) });
  }

  private destroy(canary: Canary, as: string | null): Promise<WriteResult> {
    const { recipe, marker, id } = canary;
    const { remove } = recipe;
    if (!remove) throw new Unclear("The recipe has no delete.");
    const ask = { recipe: recipe.id, op: "delete" as const, marker, as, method: remove.method, url: this.input.origin + recordPath(remove.path, id) };
    return this.send(remove.body ? { ...ask, headers: { "content-type": recipeType(remove.body) }, body: idBody(remove.body, id) } : { ...ask, headers: {} });
  }

  /** Run each reader's test. What it cannot find out costs that reader only. */
  private async each(viewers: Subject[], tell: Tell, run: (viewer: Subject) => Promise<void>): Promise<void> {
    for (const viewer of viewers) {
      try {
        // A refusal of somebody whose session has ended proves nothing.
        if (viewer.id !== null && !(await this.input.alive(viewer.id))) throw new Unclear(`${viewer.label} is no longer signed in.`);
        await run(viewer);
      } catch (error) {
        if (!(error instanceof Unclear)) throw error;
        tell(viewer, "unclear", error.message);
      }
    }
  }

  private report(draft: ObservationDraft, viewer: Subject): void {
    this.findings.push({ draft, as: label(viewer) });
  }

  // ---------------------------------------------------------------- the three tests

  private async testRead(canary: Canary, road: Road, viewers: Subject[], tell: Tell): Promise<void> {
    const { owner, marker, recipe } = canary;
    const holds = (answer: { body: string }) => markersIn(answer.body, [marker]).length > 0;
    const own = await this.open(canary, road, owner.id);
    if (!holds(own)) throw new Unclear(`${owner.label}'s own request answered ${own.status} without the record, so it says nothing when somebody else's does.`);
    await this.each(viewers, tell, async (viewer) => {
      const first = await this.open(canary, road, viewer.id);
      if (!holds(first)) return tell(viewer, failed(first.status) ? "unclear" : "held", `It answered ${first.status}, without the record.`);
      if (!holds(await this.open(canary, road, viewer.id))) throw new Unclear("The record came once and not the second time.");
      // The marker is not in the request, so nothing can have repeated it. This shows that the id is what brings the record.
      if (road.post?.idField !== null && holds(await this.open(canary, road, viewer.id, true))) throw new Unclear("The record also came when one that does not exist was asked for.");
      if (!road.post && this.input.mayRead(recipe.read.path, viewer.id)) return tell(viewer, "held", "It can read the record, and a person decided that it may.");
      if (mayBeMeant(viewer, owner)) return tell(viewer, "ask", `It can read ${owner.label}'s record. ${whyMeant(viewer)}`);
      this.report(readDraft({ origin: this.input.origin, recipe, post: road.post, owner, viewer, marker, id: canary.id, answer: first }), viewer);
      tell(viewer, "broken", `It can read ${owner.label}'s record.`);
    });
  }

  private async testUpdate(canary: Canary, viewers: Subject[], tell: Tell): Promise<void> {
    const { owner, marker, recipe } = canary;
    const write = async (as: Subject) => {
      const text = `${marker} test-${++this.attempts}`;
      const answer = await this.change(canary, as.id, text);
      const seen = await this.look(canary);
      return { text, answer, seen, shown: seen.state === "there" && seen.text === text };
    };
    const control = await write(owner);
    if (!control.shown) {
      throw new Unclear(`${owner.label}'s own change answered ${control.answer.status} and did not show when the record was read back. The recipe may lack something, such as a form token, so a refusal of somebody else says nothing.`);
    }
    /** What the owner read last. */
    let before = control.text;
    await this.each(viewers, tell, async (viewer) => {
      const first = await write(viewer);
      const was = before;
      if (first.seen.state === "there") before = first.seen.text;
      if (first.seen.state === "unclear") throw new Unclear(first.seen.why);
      if (first.seen.state === "gone") throw new Unclear(`After the attempt, ${owner.label} could not find the record any more.`);
      // Something happened to it, and not what was sent. Neither a proof nor a refusal.
      if (!first.shown && first.seen.text !== was) throw new Unclear(`It answered ${first.answer.status}, and the record then held something else than before, but not what was sent. Look at it by hand.`);
      if (!first.shown) return tell(viewer, first.answer.problem || failed(first.answer.status) ? "unclear" : "held", `It answered ${first.answer.status}, and the record was as before.`);
      // Nothing is claimed, so it is not done twice.
      if (mayBeMeant(viewer, owner)) return tell(viewer, "ask", `It can change ${owner.label}'s record. ${whyMeant(viewer)}`);
      const second = await write(viewer);
      if (second.seen.state === "there") before = second.seen.text;
      if (second.seen.state !== "there" || !second.shown) throw new Unclear("The change showed once and not the second time.");
      this.report(changeDraft({ origin: this.input.origin, action: "update", recipe, owner, viewer, id: canary.id, status: second.answer.status, sent: second.text, seen: second.seen }), viewer);
      tell(viewer, "broken", `It can change ${owner.label}'s record. ${owner.label} read the change back, twice.`);
    });
  }

  private async testDelete(given: Canary, viewers: Subject[], tell: Tell): Promise<void> {
    const { owner, recipe } = given;
    const control = await this.another(given);
    const own = await this.input.remove(control.marker);
    if (!own.gone) throw new Unclear(`${owner.label}'s own delete did not remove the record, so a refusal of somebody else says nothing.${own.problem ? ` ${own.problem}` : ""}`);
    /** The status the owner gets when the record is not there. Null: it is there. */
    const gone = async (canary: Canary): Promise<number | null> => {
      const seen = await this.look(canary);
      if (seen.state === "unclear") throw new Unclear(seen.why);
      return seen.state === "gone" ? seen.status : null;
    };
    /** Null once it is gone: the next reader gets a new one. */
    let left: Canary | null = given;
    await this.each(viewers, tell, async (viewer) => {
      const lost: Canary = left ?? (await this.another(given));
      left = lost;
      if ((await gone(lost)) !== null) throw new Unclear("The record was gone before anybody tried.");
      const first = await this.destroy(lost, viewer.id);
      if ((await gone(lost)) === null) return tell(viewer, first.problem || failed(first.status) ? "unclear" : "held", `It answered ${first.status}, and the record was still there.`);
      left = null;
      if (mayBeMeant(viewer, owner)) {
        await this.input.remove(lost.marker);
        return tell(viewer, "ask", `It can delete ${owner.label}'s record. ${whyMeant(viewer)}`);
      }
      // A new record that the owner can read while the first is gone: the owner is signed in, and the target answers.
      const victim = await this.another(given);
      if ((await gone(victim)) !== null || (await gone(lost)) === null) throw new Unclear("The record was gone once and then there again.");
      await this.input.remove(lost.marker);
      const second = await this.destroy(victim, viewer.id);
      const status = await gone(victim);
      if (status === null) throw new Unclear("The delete worked once and not the second time.");
      const { id } = victim;
      await this.input.remove(victim.marker);
      this.report(changeDraft({ origin: this.input.origin, action: "delete", recipe, owner, viewer, id, status: second.status, seen: { state: "gone", status } }), viewer);
      tell(viewer, "broken", `It can delete ${owner.label}'s record. ${owner.label} looked and it was gone, twice.`);
    });
  }
}

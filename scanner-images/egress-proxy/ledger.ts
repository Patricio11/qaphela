/**
 * The canary ledger (Phase 3D, Rule 7): the one place that decides whether a request that changes
 * something may leave the proxy.
 *
 * A canary is a record that Qaphela made in this scan, with a marker in it. The ledger only exists when
 * the scan was started for a disposable target at a local address, and only answers while the write step
 * is open. Then it lets through a create exactly as a person confirmed it, and a change or a delete only
 * of a record whose creation this proxy saw itself. Before each change the owner reads the record back:
 * a server can give the id of a deleted record to somebody else's new one.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import { type ChangeCheck, changeId } from "./hold.ts";
import { type FormToken, holdsMarker, idBody, isLocalHost, MARKER, markerIn, MOST_READS, MOST_READS_EACH, MOST_WRITES, MOST_WRITES_EACH, noSuchId, RECORD_ID, recipeBody, recipeProblem, recipeType, recordGone, recordPath, renderText, valueAt, type WriteRecipe } from "./recipes.ts";

export interface WriteConfig {
  recipes: WriteRecipe[];
  /** Requests that change something, for the whole scan. Never more than MOST_WRITES. */
  maxWrites: number;
  /** After a crash: nothing is created or changed, and a record is only deleted, once its marker was read back. */
  cleanupOnly?: boolean;
  /**
   * Level 3: a person declared the target a test system outside Docker, and approved these tests for this one
   * scan. Then the target need not be on this computer or a private network. Everything else holds as it did:
   * only the recipes, only the records this scan made, and no more changes than `maxWrites`.
   */
  outside?: true;
}

/** `read`: a POST that only reads, as a person confirmed it. It changes nothing, but nobody can see that from the request, so it is held to the ledger too. */
export type WriteOp = "create" | "update" | "delete" | "read";

/** One request of the write step, as the worker asks for it. Everything in it is checked, and nothing is taken on trust. */
export interface WriteAsk {
  recipe: string;
  op: WriteOp;
  marker: string;
  /** The identity it is sent as. Null: nobody is signed in. */
  as: string | null;
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  /** For a read: which of the recipe's `lookups`. Absent: the address where the owner reads the record. */
  lookup?: number;
  /** For a read: ask for a record that does not exist, as a control. */
  missing?: boolean;
  /** For a create: the text is the marker with the mark for a browser after it (`renderText`). Only a recipe that names a page has such a record. */
  render?: boolean;
}

/** What a change is about, for the proxy's log: the record's id, when there is one yet. */
export interface WriteNote {
  op: WriteOp;
  record?: string;
  /** It is a GraphQL mutation that the ledger judged. */
  mutation?: boolean;
  /** Its entry in the ledger of changes. Made up when absent. */
  id?: string;
  marker?: string;
  /** Part of removing a record of the scan. */
  cleanup?: boolean;
}

export interface Canary {
  marker: string;
  recipe: WriteRecipe;
  /** The identity that made it, and reads it back. */
  owner: string;
  id: string;
}

export interface LedgerAnswer {
  status: number;
  headers: Record<string, string | string[]>;
  body: string;
}

/** Thrown only when the request was not sent. */
export class WriteRefused extends Error {}

const OPEN_HEADERS = new Set(["content-type", "accept"]);

const parsed = (text: string): unknown => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

export class WriteLedger {
  private readonly recipes = new Map<string, WriteRecipe>();
  /** Recipes that gave the id of an earlier record again: they change a record instead of making one. */
  private readonly blocked = new Set<string>();
  private readonly canaries = new Map<string, Canary>();
  private readonly used = new Set<string>();
  readonly origin: string;
  private readonly max: number;
  private readonly cleanupOnly: boolean;
  private open = false;
  private sent = 0;
  private reads = 0;
  /** The same for each recipe. */
  private readonly sentFor = new Map<string, number>();
  private readonly readsFor = new Map<string, number>();

  /** Throws when write tests may not run here at all. `origin`: the one site a write goes to. `pinned`: hosts that are containers, at an address the worker had from Docker. */
  constructor(config: WriteConfig, allow: { host: string; port: number }[], origin: string, pinned: string[] = []) {
    const site = new URL(origin);
    if (allow.length === 0) throw new WriteRefused("Write tests run only on this computer and on private networks.");
    if (config.outside !== true && ![...allow.map((one) => one.host), site.hostname].every((host) => isLocalHost(host) || pinned.includes(host))) throw new WriteRefused("Write tests run only on this computer and on private networks, or on a target that a person declared a test system.");
    // Outside a container the writes go to the registered origin and to no other host of the scope.
    if (config.outside === true && !allow.some((one) => one.host.toLowerCase() === site.hostname.toLowerCase())) throw new WriteRefused("The address of the write tests is not in the scope of the scan.");
    for (const recipe of config.recipes) {
      const problem = recipeProblem(recipe);
      if (problem) throw new WriteRefused(`The recipe "${recipe.name}" cannot be used. ${problem}`);
      this.recipes.set(recipe.id, recipe);
    }
    this.origin = site.origin;
    this.max = Math.max(0, Math.min(MOST_WRITES, Math.floor(config.maxWrites) || 0));
    this.cleanupOnly = config.cleanupOnly === true;
  }

  setOpen(on: boolean): void {
    this.open = on;
  }

  /** Writes still allowed, with one delete kept back for every record that is there and can be deleted. */
  get left(): number {
    return this.max - this.sent - this.kept();
  }

  /** The deletes that are kept back: for every record, or for those of one recipe. */
  private kept(recipeId?: string): number {
    return [...this.canaries.values()].filter((canary) => canary.recipe.remove && (recipeId === undefined || canary.recipe.id === recipeId)).length;
  }

  /** Refuse when `needed` changes are more than the scan or this recipe has left. `own`: the owner's delete, which was kept back for this. */
  private room(recipe: WriteRecipe, needed: number, own = false): void {
    if ((own ? this.max - this.sent : this.left) < needed) throw new WriteRefused(`the limit of ${this.max} changes in one scan is reached`);
    const each = MOST_WRITES_EACH - (this.sentFor.get(recipe.id) ?? 0);
    if (each - (own ? 0 : this.kept(recipe.id)) < needed) throw new WriteRefused(`the limit of ${MOST_WRITES_EACH} changes for one recipe in one scan is reached`);
  }

  canary(marker: string): Canary | undefined {
    return this.canaries.get(marker);
  }

  /** Judge one request. Returns the canary it is about, or null for a create. Throws WriteRefused with the reason. */
  judge(ask: WriteAsk): Canary | null {
    const no = (reason: string): never => {
      throw new WriteRefused(reason);
    };
    if (!this.open) no("the write step is not open");
    const recipe = this.recipes.get(ask.recipe) ?? no("no such confirmed recipe");
    if (!MARKER.test(ask.marker)) no("the marker is not one of Qaphela's");
    const extra = Object.keys(ask.headers).find((name) => !OPEN_HEADERS.has(name.toLowerCase()));
    if (extra !== undefined) no(`a write does not set the header ${extra.slice(0, 60)}`);

    const canary = this.canaries.get(ask.marker) ?? null;
    if (ask.op !== "create" && ask.render !== undefined) no("only a create can write the mark for a browser");
    if (ask.op === "create") {
      if (this.cleanupOnly) no("only cleaning up is allowed now");
      if (this.blocked.has(recipe.id)) no("this recipe does not make a new record each time");
      if (ask.as === null) no("a record is created by a signed-in identity");
      if (this.used.has(ask.marker)) no("this marker was used before");
      this.exact(ask, recipe.create.method, recipe.create.path);
      if (ask.render !== undefined && ask.render !== true) no("the text of a record is its marker, or the mark for a browser");
      if (ask.render && recipe.view === undefined) no("this recipe names no page that shows the record");
      // The mark is made here from the marker. Nothing else can stand in the text.
      this.body(ask, recipeBody(recipe.create, recipe.markerField, ask.render ? renderText(ask.marker) : ask.marker), recipeType(recipe.create));
      // Its own delete is kept back too.
      this.room(recipe, recipe.remove ? 2 : 1);
      return null;
    }
    if (!canary || canary.recipe.id !== recipe.id) return no("not a record this scan created");
    if (ask.op === "update") {
      if (this.cleanupOnly) no("only cleaning up is allowed now");
      const update = recipe.update ?? no("this recipe has no update");
      this.exact(ask, update.method, recordPath(update.path, canary.id));
      const marked = this.marked(ask, recipe);
      if (markerIn(marked) !== ask.marker) no(`the field ${recipe.markerField} must keep the record's marker`);
      this.body(ask, recipeBody(update, recipe.markerField, marked, canary.id), recipeType(update));
    } else if (ask.op === "read") {
      if (this.cleanupOnly) no("only cleaning up is allowed now");
      const wanted = ask.lookup === undefined ? (recipe.read.post ? { ...recipe.read.post, path: recipe.read.path } : undefined) : recipe.lookups?.[ask.lookup];
      const read = wanted ?? no("this recipe has no such read");
      if (ask.missing && read.idField === null) no("this read names no record");
      this.exact(ask, "POST", read.path);
      this.body(ask, idBody(read, ask.missing ? noSuchId(read) : canary.id), recipeType(read));
      if ((this.readsFor.get(recipe.id) ?? 0) >= MOST_READS_EACH) no(`the limit of ${MOST_READS_EACH} reads by POST for one recipe in one scan is reached`);
      if (this.reads >= MOST_READS) no(`the limit of ${MOST_READS} reads by POST in one scan is reached`);
      return canary;
    } else if (ask.op === "delete") {
      const remove = recipe.remove ?? no("this recipe has no delete");
      this.exact(ask, remove.method, recordPath(remove.path, canary.id));
      if (remove.body) this.body(ask, idBody(remove.body, canary.id), recipeType(remove.body));
      else if (ask.body) no("a delete carries no body");
    } else no("no such kind of write");
    if (this.cleanupOnly && ask.as !== canary.owner) no("only the identity that made a record cleans it up");
    // The delete that is kept back belongs to the owner, who cleans up. Nobody else may use it.
    this.room(recipe, 1, ask.op === "delete" && ask.as === canary.owner);
    return canary;
  }

  /** Called just before a judged request is sent. From here on it counts, whatever comes back. */
  count(ask: WriteAsk): void {
    const counts = ask.op === "read" ? this.readsFor : this.sentFor;
    counts.set(ask.recipe, (counts.get(ask.recipe) ?? 0) + 1);
    if (ask.op === "read") this.reads++;
    else this.sent++;
    if (ask.op === "create") this.used.add(ask.marker);
  }

  /** The id the answer to a create names, or null. It is not a canary until `register` has seen its marker. */
  createdId(recipeId: string, answer: LedgerAnswer): string | null {
    const recipe = this.recipes.get(recipeId);
    if (!recipe || answer.status < 200 || answer.status >= 400) return null;
    if (recipe.idFrom.place === "json") {
      const value = answer.status < 300 ? valueAt(parsed(answer.body), recipe.idFrom.field) : undefined;
      const id = typeof value === "number" && Number.isSafeInteger(value) ? String(value) : value;
      return typeof id === "string" && RECORD_ID.test(id) ? id : null;
    }
    const location = answer.headers.location;
    if (typeof location !== "string" || !URL.canParse(location, this.origin)) return null;
    const url = new URL(location, this.origin);
    const [before = "", after = ""] = recipe.read.path.split("{id}");
    const at = url.pathname + url.search;
    if (url.origin !== this.origin || !at.startsWith(before) || !at.endsWith(after)) return null;
    const id = at.slice(before.length, at.length - after.length);
    return RECORD_ID.test(id) ? id : null;
  }

  /** Does the record, as its owner reads it, hold the marker in the place the recipe names? */
  holds(recipe: WriteRecipe, marker: string, answer: LedgerAnswer): boolean {
    return answer.status >= 200 && answer.status < 300 && holdsMarker(recipe, valueAt(parsed(answer.body), recipe.read.field), marker);
  }

  recipe(id: string): WriteRecipe | undefined {
    return this.recipes.get(id);
  }

  addressOf(canary: Pick<Canary, "recipe" | "id">): string {
    return this.origin + recordPath(canary.recipe.read.path, canary.id);
  }

  /** Enter a record whose marker was just read back. Returns why it is not entered, or null. */
  register(canary: Canary): string | null {
    const twin = [...this.canaries.values()].find((one) => one.recipe.id === canary.recipe.id && one.id === canary.id && one.marker !== canary.marker);
    if (twin) {
      // Two creates and one record. It may have been there before the first, so none of them is ours.
      this.blocked.add(canary.recipe.id);
      for (const [marker, one] of this.canaries) if (one.recipe.id === canary.recipe.id) this.canaries.delete(marker);
      return "the server gave the same record for two creates, so it is not known to be Qaphela's, and it will not be changed or deleted";
    }
    this.canaries.set(canary.marker, canary);
    return null;
  }

  get adopting(): boolean {
    return this.cleanupOnly && this.open;
  }

  /** The owner read it back and it is gone. */
  forget(marker: string): void {
    this.canaries.delete(marker);
  }

  private exact(ask: WriteAsk, method: string, path: string): void {
    if (ask.method !== method) throw new WriteRefused(`the recipe sends ${method}, not ${ask.method.slice(0, 20)}`);
    // Compared as text: whatever could be read in two ways is not equal.
    if (ask.url !== this.origin + path) throw new WriteRefused("the address is not the one of a record this scan created");
  }

  private body(ask: WriteAsk, expected: string, type: string): void {
    const given = Object.entries(ask.headers).find(([name]) => name.toLowerCase() === "content-type")?.[1];
    if (given !== type) throw new WriteRefused(`the recipe sends ${type}`);
    if (ask.body !== expected) throw new WriteRefused("the fields are not the ones that were confirmed");
  }

  private marked(ask: WriteAsk, recipe: WriteRecipe): string {
    const send = recipe.update;
    const value = send?.type === "form" ? new URLSearchParams(ask.body ?? "").get(recipe.markerField) : valueAt(parsed(ask.body ?? ""), send?.type === "graphql" ? `variables.${recipe.markerField}` : recipe.markerField);
    return typeof value === "string" ? value : "";
  }
}

/** The way out as one identity, or as nobody: a listener of the proxy, with every rule it holds a request to. */
export interface Door {
  /** `own`: it reads a test record back, and takes nothing from the scan's request budget. */
  ask(url: string, headers?: Record<string, string>, own?: boolean): Promise<LedgerAnswer>;
  /** `token`: fetch a fresh form token as the same one first, and put it in. Throws WriteRefused, with nothing changed, when the page has none. */
  change(method: string, url: string, headers: Record<string, string>, body: string | undefined, about: WriteNote, token?: FormToken): Promise<LedgerAnswer>;
  /** Is the identity behind this door signed in? Asked, and signed in once more when it was not. */
  alive(): Promise<boolean>;
}

export interface WriteResult extends LedgerAnswer {
  /** After a create: the id, once the owner read the record back with its marker. */
  canary?: string;
  /** After a delete by `remove`: the owner asked again and the record is not there. */
  gone?: boolean;
  /** What is not known or did not work, as a sentence. The record may exist. */
  problem?: string;
}

/**
 * The write step itself: one change at a time, each judged by the ledger, read back first, sent, and
 * then read back again where that is what proves it. `ledger` is null on a target that may not be
 * written to, and then everything here refuses.
 */
export class CanaryWriter {
  private readonly ledger: WriteLedger | null;
  private readonly why: string;
  private readonly door: (as: string | null) => Door | undefined;
  private readonly refused: (ask: { op: string; method: string; url: string; as: string | null }, reason: string) => void;
  /** Header the proxy puts on an answer of its own. */
  private readonly ownAnswer: string;
  /** Tells the ledger of changes what a second look showed. */
  private readonly checked: (id: string, check: ChangeCheck) => void;
  /** Between the first and the last request of a removal. One thing happens at a time, so this is never another request's. */
  private cleaning = false;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(options: { ledger: WriteLedger | null; why?: string; door: CanaryWriter["door"]; refused: CanaryWriter["refused"]; checked?: CanaryWriter["checked"]; ownAnswer: string }) {
    this.ledger = options.ledger;
    this.why = options.why ?? "this target is not marked disposable";
    this.door = options.door;
    this.refused = options.refused;
    this.ownAnswer = options.ownAnswer;
    this.checked = options.checked ?? (() => {});
  }

  setOpen(on: boolean): Promise<void> {
    return this.inTurn(async () => {
      if (!this.ledger && on) throw new WriteRefused(this.why);
      this.ledger?.setOpen(on);
    });
  }

  write(ask: WriteAsk): Promise<WriteResult> {
    return this.inTurn(() => this.send(ask));
  }

  /** The owner deletes the record and looks whether it is gone. */
  remove(marker: string): Promise<WriteResult> {
    return this.toCleanUp(async () => {
      const ledger = this.need();
      const canary = ledger.canary(marker);
      if (!canary) throw new WriteRefused("not a record this scan created");
      const { remove } = canary.recipe;
      if (!remove) return { status: 0, headers: {}, body: "", gone: false, problem: "The recipe has no way to delete a record." };
      // Somebody else's delete may have worked. Then there is nothing to send.
      const before = await this.readBack(canary);
      if (await this.isGone(canary, before)) {
        ledger.forget(marker);
        return { ...before, gone: true };
      }
      const url = ledger.origin + recordPath(remove.path, canary.id);
      const named: Pick<WriteAsk, "headers" | "body"> = remove.body ? { headers: { "content-type": recipeType(remove.body) }, body: idBody(remove.body, canary.id) } : { headers: {} };
      const answer = await this.send({ recipe: canary.recipe.id, op: "delete", marker, as: canary.owner, method: remove.method, url, ...named });
      const after = await this.readBack(canary);
      const gone = await this.isGone(canary, after);
      if (gone) ledger.forget(marker);
      return { ...answer, gone, ...(gone ? {} : { problem: `After the delete, which answered ${answer.status}, reading the record answered ${after.status} and ${canary.recipe.read.post?.query ? "did not say that it is gone" : "not 404"}.` }) };
    });
  }

  /** After a crash: take a record on again, to delete it. Only when its marker is read back where it belongs. False: it is not there any more. */
  adopt(given: { recipe: string; marker: string; id: string; owner: string }): Promise<boolean> {
    return this.toCleanUp(async () => {
      const ledger = this.need();
      const recipe = ledger.recipe(given.recipe);
      if (!ledger.adopting) throw new WriteRefused("a record can be taken on again only to clean up");
      if (!recipe || !MARKER.test(given.marker) || !RECORD_ID.test(given.id)) throw new WriteRefused("the record cannot be read back");
      const canary: Canary = { marker: given.marker, recipe, owner: given.owner, id: given.id };
      const answer = await this.readBack(canary);
      if (await this.isGone(canary, answer)) return false;
      if (!ledger.holds(recipe, given.marker, answer)) throw new WriteRefused("the record does not hold its marker, so it may be somebody else's");
      const problem = ledger.register(canary);
      if (problem) throw new WriteRefused(problem);
      return true;
    });
  }

  /** GraphQL can answer "nothing" to somebody who is no longer signed in, so there it is asked twice, with a look at the session in between. */
  private async isGone(canary: Canary, answer: LedgerAnswer): Promise<boolean> {
    if (!recordGone(canary.recipe, answer)) return false;
    if (!canary.recipe.read.post?.query) return true;
    return (await this.door(canary.owner)?.alive()) === true && recordGone(canary.recipe, await this.readBack(canary));
  }

  private need(): WriteLedger {
    if (!this.ledger) throw new WriteRefused(this.why);
    return this.ledger;
  }

  get busyCleaning(): boolean {
    return this.cleaning;
  }

  private toCleanUp<T>(run: () => Promise<T>): Promise<T> {
    return this.inTurn(async () => {
      this.cleaning = true;
      try {
        return await run();
      } finally {
        this.cleaning = false;
      }
    });
  }

  private inTurn<T>(run: () => Promise<T>): Promise<T> {
    const next = this.queue.then(run);
    this.queue = next.catch(() => {});
    return next;
  }

  /** Throws when the target itself did not answer: that says nothing about the record. */
  private async readBack(canary: Canary): Promise<LedgerAnswer> {
    const door = this.door(canary.owner);
    if (!door) throw new WriteRefused("the identity that made the record is not signed in");
    const { path, post } = canary.recipe.read;
    const answer = post
      ? await door.change("POST", this.need().origin + path, { accept: "application/json", "content-type": recipeType(post) }, idBody(post, canary.id), { op: "read", record: canary.id, marker: canary.marker, ...(this.cleaning ? { cleanup: true } : {}) }, canary.recipe.formToken)
      : await door.ask(this.need().addressOf(canary), { accept: "application/json" }, true);
    const own = answer.headers[this.ownAnswer];
    if (own === "denied") throw new WriteRefused(answer.body.slice(0, 200));
    if (own !== undefined) throw new Error("the target did not answer when the record was read back");
    return answer;
  }

  /**
   * After a change or a delete, its answer lost or not: the owner reads the record, and only that says
   * what happened. What is not seen after a lost answer can still come, so that stays open.
   */
  private async look(id: string, ask: WriteAsk, canary: Canary, before: LedgerAnswer | null, lost: boolean): Promise<void> {
    try {
      const after = await this.readBack(canary);
      const text = (answer: LedgerAnswer | null) => (answer && answer.status >= 200 && answer.status < 300 ? valueAt(parsed(answer.body), canary.recipe.read.field) : undefined);
      const [was, is] = [text(before), text(after)];
      if (await this.isGone(canary, after)) return this.checked(id, ask.op === "delete" ? { effect: "seen", detail: "The owner asked for the record again and it is gone." } : { effect: "unclear", detail: "The record was gone when its owner read it back." });
      if (typeof is !== "string") return this.checked(id, { effect: "unclear", detail: `When its owner read the record back, the answer was ${after.status} and did not hold it.` });
      if (is !== was) return this.checked(id, ask.op === "update" && (ask.body ?? "").includes(is) ? { effect: "seen", detail: "The owner read the new text back." } : { effect: "unclear", detail: "The owner read another text back than was sent." });
      if (lost) return this.checked(id, { effect: "unclear", detail: "There was no answer. The owner read the record back unchanged, but the change can still arrive." });
      this.checked(id, { effect: "not_seen", detail: "The owner read the record back unchanged." });
    } catch {
      this.checked(id, { effect: "unclear", detail: "The record could not be read back." });
    }
  }

  private async send(ask: WriteAsk): Promise<WriteResult> {
    try {
      const ledger = this.need();
      const canary = ledger.judge(ask);
      const door = this.door(ask.as);
      if (!door) throw new WriteRefused("that identity is not signed in");
      // The owner's own look at the record is the read-back, so it needs none before it.
      const looking = ask.op === "read" && ask.lookup === undefined && !ask.missing && ask.as === canary?.owner;
      const now = canary && !looking
        ? await this.readBack(canary).catch((error: unknown) => {
            throw error instanceof WriteRefused ? error : new WriteRefused(error instanceof Error ? error.message : "no answer");
          })
        : null;
      if (canary && now && !ledger.holds(canary.recipe, canary.marker, now)) throw new WriteRefused("the record no longer holds its marker, so it may be somebody else's");
      ledger.count(ask);
      const id = changeId();
      const answer = await door.change(ask.method, ask.url, ask.headers, ask.body, { id, op: ask.op, marker: ask.marker, ...(this.cleaning ? { cleanup: true } : {}), ...(ask.op !== "read" && ledger.recipe(ask.recipe)?.create.type === "graphql" ? { mutation: true } : {}), ...(canary ? { record: ask.missing ? "none" : canary.id } : {}) }, ledger.recipe(ask.recipe)?.formToken);
      const own = answer.headers[this.ownAnswer];
      if (own === "denied") throw new WriteRefused(answer.body.slice(0, 200));
      if (canary && (ask.op === "update" || ask.op === "delete")) await this.look(id, ask, canary, now, own !== undefined);
      if (own !== undefined) return { ...answer, problem: `The target did not answer${ask.op === "read" ? "." : ", so it is not known whether the change was made."}` };
      if (ask.op !== "create") return answer;

      const recipe = ledger.recipe(ask.recipe);
      const unclear = (problem: string): WriteResult => {
        this.checked(id, { effect: "unclear", detail: problem });
        return { ...answer, problem };
      };
      const record = ledger.createdId(ask.recipe, answer);
      if (!recipe || record === null || ask.as === null) {
        const problem = `The create answered ${answer.status} and did not say which record it made.`;
        // Refused by the target: its answer stands for itself, and no record is looked for.
        return answer.status >= 400 && answer.status < 500 ? { ...answer, problem } : unclear(problem);
      }
      const made: Canary = { marker: ask.marker, recipe, owner: ask.as, id: record };
      // From here on it was sent, so nothing below may look like a refusal.
      const seen = await this.readBack(made).catch(() => null);
      if (!seen || !ledger.holds(recipe, ask.marker, seen)) return unclear(`The create answered ${answer.status} and named record ${record}, but reading that record back did not show the marker. It will not be changed.`);
      const problem = ledger.register(made);
      if (problem) return unclear(`For record ${record}, ${problem}.`);
      this.checked(id, { effect: "seen", detail: `Its owner read record ${record} back with the marker.` });
      return { ...answer, canary: record };
    } catch (error) {
      if (error instanceof WriteRefused) this.refused(ask, error.message);
      throw error;
    }
  }
}

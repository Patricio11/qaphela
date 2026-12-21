/**
 * The change gate (Phase 3F): nothing that can change the target leaves the proxy before the worker
 * says that its entry in the ledger is saved.
 *
 * The proxy describes the request, holds it, and waits. Only a "yes" for that one request, in time,
 * lets it go. No answer, a "no", a worker that went silent and a proxy without a gate all end the
 * same way: it is not sent. What became of a request is told afterwards, once.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import { createHash, randomUUID } from "node:crypto";

/** One request that can change the target, as the ledger keeps it. Holds no secret: whoever makes it strikes them out. */
export interface HeldChange {
  id: string;
  /** `write`: of the write tests, on a record of their own. `recovery`: of the account recovery check, for a throwaway account. `payment`: of the payment checks, to the target or to the page of the stand-in provider. `login`: signs an identity in or out. `scan`: of a scanner, which made it up. `template`: of one nuclei template that was approved for this scan, its GETs included. */
  kind: "write" | "recovery" | "payment" | "login" | "scan" | "template";
  /** `order`, `ask-to-pay`, `pay`, `webhook`: of the payment checks. `pay` goes to the stand-in provider, with a published test card. `webhook` is a forged provider's message, sent to the target to test how it checks one. `refund`, `cancel`, `voucher`, `return`: of the payment checks too, on an order or a voucher of the test. `return` is the page the provider sends a payer back to, which is a GET that a weak target changes an order on. */
  op: "create" | "update" | "delete" | "read" | "reset-request" | "reset" | "sign-in" | "sign-out" | "probe" | "order" | "ask-to-pay" | "pay" | "webhook" | "refund" | "cancel" | "voucher" | "return";
  method: string;
  url: string;
  /** Who it is sent as. Absent: nobody. */
  identity?: string;
  /** Of `template` only: which one, and the hash of the file that was approved. */
  template?: { id: string; sha256: string };
  /** The marker of the record it is about. */
  marker?: string;
  record?: string;
  /** Part of removing what a scan made, the sign-in for it included. A cancelled scan may still send it. */
  cleanup?: boolean;
  /** The start of the body, without secrets. */
  excerpt?: string;
  /** Of the body without its secrets, so it gives nothing away about them. */
  bodySha256?: string;
  bodyBytes?: number;
}

/** What became of a held request. `lost`: it may have arrived, and nobody knows. `not_sent`: the target cannot have received it. */
export type ChangeEnd = { outcome: "answered"; status: number } | { outcome: "lost"; reason: string } | { outcome: "not_sent"; reason: string };

/** What a second, independent request showed. `unclear`: it could not be established. */
export interface ChangeCheck {
  effect: "seen" | "not_seen" | "unclear";
  detail: string;
}

export type ChangeEvent = { event: "change"; change: HeldChange } | { event: "change-end"; id: string; end: ChangeEnd } | { event: "change-checked"; id: string; check: ChangeCheck };

/** Thrown when a request was held back. It was not sent. */
export class HeldBack extends Error {}

const EXCERPT = 600;

export function describeBody(body: string | undefined): Pick<HeldChange, "excerpt" | "bodySha256" | "bodyBytes"> {
  if (body === undefined || body === "") return {};
  // Postgres keeps no text with a zero byte, and a scanner sends those on purpose.
  return { excerpt: body.slice(0, EXCERPT).replaceAll("\0", "\uFFFD"), bodySha256: createHash("sha256").update(body).digest("hex"), bodyBytes: Buffer.byteLength(body) };
}

/** A body with its field names, and only the values that `keep` names. For a request whose values are secrets. */
export function namesOnly(body: string | undefined, contentType: string, keep: string[]): string | undefined {
  if (body === undefined) return undefined;
  const shown = (value: unknown) => (typeof value === "string" && keep.includes(value) ? value : "****");
  if (/json/i.test(contentType)) {
    try {
      const value = JSON.parse(body) as unknown;
      if (value && typeof value === "object" && !Array.isArray(value)) return JSON.stringify(Object.fromEntries(Object.entries(value).map(([name, one]) => [name, shown(one)])));
    } catch {
      // Not shown at all, below.
    }
    return "****";
  }
  return [...new URLSearchParams(body)].map(([name, value]) => `${name}=${shown(value)}`).join("&");
}

/** How long the worker may take to save an entry. */
export const SAVE_MS = 15_000;
/** The worker says that it is there more often than this. Silent for longer, it is gone. */
export const SILENT_MS = 20_000;

export class ChangeGate {
  private readonly tell: (event: ChangeEvent) => void;
  private readonly nowMs: () => number;
  private readonly saveMs: number;
  private readonly silentMs: number;
  private readonly waiting = new Map<string, (no: string | null) => void>();
  /** Sent, or about to be, and not told about yet. */
  private readonly going = new Set<string>();
  private heardAt: number;
  private closed: string | null = null;

  constructor(options: { tell: (event: ChangeEvent) => void; nowMs?: () => number; saveMs?: number; silentMs?: number }) {
    this.tell = options.tell;
    this.nowMs = options.nowMs ?? (() => performance.now());
    this.saveMs = options.saveMs ?? SAVE_MS;
    this.silentMs = options.silentMs ?? SILENT_MS;
    this.heardAt = this.nowMs();
  }

  /** The worker said something, so it is there. */
  heard(): void {
    this.heardAt = this.nowMs();
  }

  /** For good. What waits is not sent. */
  close(reason: string): void {
    this.closed ??= reason;
    for (const answer of [...this.waiting.values()]) answer(this.closed);
  }

  /** The worker's answer for one request. One that nobody waits for any more changes nothing. */
  answer(id: string, ok: boolean, reason?: string): void {
    this.waiting.get(id)?.(ok ? null : (reason ?? "the ledger did not take it"));
  }

  /** Resolves once the entry is saved. Rejects with HeldBack, and then the request must not be sent. */
  async hold(change: HeldChange): Promise<void> {
    if (this.closed === null && this.nowMs() - this.heardAt > this.silentMs) this.close("the worker is gone, so no change can be written down");
    if (this.closed !== null) throw new HeldBack(this.closed);
    const no = await new Promise<string | null>((resolve) => {
      const timer = setTimeout(() => done("the ledger did not confirm it in time"), this.saveMs);
      const done = (answer: string | null) => {
        clearTimeout(timer);
        this.waiting.delete(change.id);
        resolve(answer);
      };
      this.waiting.set(change.id, done);
      this.tell({ event: "change", change });
    });
    this.going.add(change.id);
    if (no !== null) {
      // It may have been saved all the same. Then the entry must say that it never left.
      this.ended(change.id, { outcome: "not_sent", reason: no });
      throw new HeldBack(no);
    }
  }

  /** Told once for each request. Whatever comes later is ignored. */
  ended(id: string, end: ChangeEnd): void {
    if (this.going.delete(id)) this.tell({ event: "change-end", id, end });
  }

  checked(id: string, check: ChangeCheck): void {
    this.tell({ event: "change-checked", id, check });
  }
}

export const changeId = (): string => randomUUID();

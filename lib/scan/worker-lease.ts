import { randomUUID } from "node:crypto";
import { Client } from "pg";

/**
 * One worker at a time, and the one started last is it.
 *
 * Two workers on one queue do harm: one left over from before an update takes new scans, and a worker
 * that starts clears away what it takes for the debris of a dead one. So a worker holds a Postgres
 * advisory lock for as long as it lives. Postgres frees it when the connection ends, also after a
 * crash. A worker that starts and finds it taken asks the holder to step down, and waits: the holder
 * takes no new job, finishes the one it has, and lets go.
 *
 * "Last" is told by the database's clock, so it holds between machines too.
 */

const LOCK = [0x71617068, 1] as const;
const CHANNEL = "qaphela_worker";
const RETRY_MS = 1000;

interface Claim {
  id: string;
  /** When this worker first connected, in milliseconds, by the database's clock. */
  at: number;
}

/** True when `other` started after `mine`. The id settles a tie, the same way for both. */
export function startedLater(other: Claim, mine: Claim): boolean {
  return other.at === mine.at ? other.id > mine.id : other.at > mine.at;
}

/** A claim as another worker announced it, or null when it is not one. */
export function readClaim(payload: string | undefined): Claim | null {
  try {
    const { id, at } = JSON.parse(payload ?? "") as Partial<Claim>;
    return typeof id === "string" && typeof at === "number" && Number.isFinite(at) ? { id, at } : null;
  } catch {
    return null;
  }
}

export interface LeaseOptions {
  connectionString: string;
  log: (message: string) => void;
  /** A worker that was started later wants to take over. Called once. */
  onSuperseded: () => void;
}

export class WorkerLease {
  private readonly options: LeaseOptions;
  private readonly id = randomUUID();
  private me: Claim | null = null;
  private client: Client | null = null;
  private held = false;
  private superseded = false;
  private closed = false;
  private regaining: Promise<boolean> | null = null;

  constructor(options: LeaseOptions) {
    this.options = options;
  }

  /** Waits for the lock. False: a worker that was started later is taking over, so this one must not start. */
  async acquire(): Promise<boolean> {
    let told = false;
    while (!this.superseded && !this.closed) {
      try {
        const client = this.client ?? (await this.connect());
        const { rows } = await client.query<{ ok: boolean }>("select pg_try_advisory_lock($1, $2) as ok", [...LOCK]);
        if (rows[0]?.ok) {
          this.held = true;
          return true;
        }
        await this.announce();
        if (!told) this.options.log("Another worker is running. Asked it to step down, and waiting for it to finish its job.");
        told = true;
      } catch (error) {
        // Never connected: say so and stop. Connected before: the database is away for a moment.
        if (!this.me) throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, RETRY_MS));
    }
    return false;
  }

  /** May this worker take a job now? Waits while a lost connection is made again. */
  async confirm(): Promise<boolean> {
    if (!this.held && this.regaining) await this.regaining;
    return this.held && !this.superseded;
  }

  async release(): Promise<void> {
    this.closed = true;
    this.held = false;
    const client = this.client;
    this.client = null;
    await client?.end().catch(() => {});
  }

  private async connect(): Promise<Client> {
    const client = new Client({ connectionString: this.options.connectionString, keepAlive: true, application_name: "qaphela-worker" });
    client.on("error", () => this.lost(client));
    client.on("end", () => this.lost(client));
    client.on("notification", (message) => this.heard(message.payload));
    try {
      await client.connect();
      const { rows } = await client.query<{ at: number }>("select (extract(epoch from clock_timestamp()) * 1000)::float8 as at");
      this.me ??= { id: this.id, at: rows[0]?.at ?? 0 };
      await client.query(`listen ${CHANNEL}`);
    } catch (error) {
      await client.end().catch(() => {});
      throw error;
    }
    this.client = client;
    return client;
  }

  private lost(client: Client): void {
    if (this.client !== client) return;
    this.client = null;
    const had = this.held;
    this.held = false;
    if (this.closed || this.superseded || !had) return;
    this.options.log("Lost the database connection that marks this worker as the active one. Taking no new job until it is back.");
    this.regaining = this.acquire().finally(() => (this.regaining = null));
  }

  private async announce(): Promise<void> {
    await this.client?.query("select pg_notify($1, $2)", [CHANNEL, JSON.stringify(this.me)]);
  }

  private heard(payload: string | undefined): void {
    const other = readClaim(payload);
    if (!other || !this.me || other.id === this.me.id || this.superseded || this.closed) return;
    if (startedLater(other, this.me)) {
      this.superseded = true;
      this.options.onSuperseded();
    } else {
      // An older worker is waiting for the lock. Answer, so it knows that it is not its turn.
      void this.announce().catch(() => {});
    }
  }
}

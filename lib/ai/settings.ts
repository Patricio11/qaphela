import { eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { platformSettings } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { decryptSecret, encryptSecret } from "@/lib/vault";
import { claudeModel } from "./claude";
import { type AiModel, MODELS, type Provider, PROVIDERS } from "./model";
import { openaiModel } from "./openai";

/**
 * The settings of the AI layer: one provider, one model, one key, and a switch that is off until a person
 * turns it on (ROADMAP.md, Phase 7; Rule 9). The key is encrypted with the vault before it is stored and
 * is never handed to a page: `aiSettings` says only that there is one.
 */

const KEY = "ai";
/** What the key is bound to. Copied under another setting it no longer decrypts. */
const context = (provider: Provider) => `platform|ai|${provider}`;

interface Stored {
  provider: Provider;
  model: string;
  enabled: boolean;
  /** `v1:` and the ciphertext. Null: no key. */
  secret: string | null;
  keySavedAt: string | null;
}

export interface AiSettings {
  provider: Provider;
  model: string;
  enabled: boolean;
  hasKey: boolean;
  keySavedAt: string | null;
}

const DEFAULT: Stored = { provider: "claude", model: MODELS.claude[0]!.id, enabled: false, secret: null, keySavedAt: null };

async function stored(db: Db): Promise<Stored> {
  const [row] = await db.select({ value: platformSettings.value }).from(platformSettings).where(eq(platformSettings.key, KEY)).limit(1);
  const value = row?.value as Partial<Stored> | undefined;
  if (!value || !PROVIDERS.includes(value.provider as Provider)) return DEFAULT;
  return { ...DEFAULT, ...value } as Stored;
}

async function save(db: Db, clock: Clock, value: Stored, userId: string): Promise<void> {
  const values = { value, updatedBy: userId, updatedAt: clock.now() };
  await db.insert(platformSettings).values({ key: KEY, ...values }).onConflictDoUpdate({ target: platformSettings.key, set: values });
}

export async function aiSettings(db: Db): Promise<AiSettings> {
  const { provider, model, enabled, secret, keySavedAt } = await stored(db);
  return { provider, model, enabled: enabled && secret !== null, hasKey: secret !== null, keySavedAt };
}

export type Outcome = { ok: true } | { ok: false; error: string };

/** A new key, or a new model with the key that is there. Saving a key switches nothing on. */
export async function saveAi(db: Db, clock: Clock, input: { provider: string; model: string; key?: string; userId: string }): Promise<Outcome> {
  const provider = PROVIDERS.find((one) => one === input.provider);
  if (!provider) return { ok: false, error: "This provider is not built." };
  if (!MODELS[provider].some((one) => one.id === input.model)) return { ok: false, error: "Pick one of the listed models." };
  const before = await stored(db);
  const key = input.key?.trim();
  if (!key && (before.secret === null || before.provider !== provider)) return { ok: false, error: "Enter the key." };
  if (key && (key.length < 20 || key.length > 400 || /\s/.test(key))) return { ok: false, error: "This does not look like a key." };
  const next: Stored = { provider, model: input.model, enabled: key ? false : before.enabled, secret: key ? encryptSecret(key, context(provider)) : before.secret, keySavedAt: key ? clock.now().toISOString() : before.keySavedAt };
  await save(db, clock, next, input.userId);
  // Never the key, and never a part of it.
  await logAction(db, clock, { action: key ? "ai.key_saved" : "ai.model_changed", subjectType: "platform", userId: input.userId, detail: { provider, model: input.model, modelBefore: before.model } });
  return { ok: true };
}

export async function setAiEnabled(db: Db, clock: Clock, input: { on: boolean; userId: string }): Promise<Outcome> {
  const before = await stored(db);
  if (input.on && before.secret === null) return { ok: false, error: "Save a key first." };
  await save(db, clock, { ...before, enabled: input.on }, input.userId);
  await logAction(db, clock, { action: input.on ? "ai.switched_on" : "ai.switched_off", subjectType: "platform", userId: input.userId, detail: { provider: before.provider, model: before.model } });
  return { ok: true };
}

export async function removeAiKey(db: Db, clock: Clock, input: { userId: string }): Promise<Outcome> {
  const before = await stored(db);
  await save(db, clock, { ...before, enabled: false, secret: null, keySavedAt: null }, input.userId);
  await logAction(db, clock, { action: "ai.key_removed", subjectType: "platform", userId: input.userId, detail: { provider: before.provider } });
  return { ok: true };
}

/** The model as it is set, with its key. `needOn`: null unless a person switched the AI layer on. Server only: never hand this to a page. */
export async function aiModel(db: Db, options: { needOn: boolean }): Promise<AiModel | null> {
  const value = await stored(db);
  if (value.secret === null || (options.needOn && !value.enabled)) return null;
  const make = value.provider === "openai" ? openaiModel : claudeModel;
  return make(decryptSecret(value.secret, context(value.provider)), value.model);
}

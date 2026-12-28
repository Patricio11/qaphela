import type { z } from "zod";

/**
 * The one door to a language model (ROADMAP.md, Phase 7). A provider is one file that gives this. The
 * rest of the AI layer does not know which provider it talks to, and a test gives a stand-in.
 *
 * A model is asked one question with one answer in a fixed form. It is given no tool and no way to act.
 */

export interface Asked {
  /** The answer as the provider parsed it, to be checked by `acceptAnswer`. Null: there is none. */
  answer: unknown | null;
  /** Why there is no answer, in a sentence for a person. */
  problem?: string;
  /** The model that answered, as the provider names it. */
  model: string;
  usage: { input: number; output: number };
}

export interface AiModel {
  provider: string;
  model: string;
  /** `form`: the closed form the answer has to take. Left out: the form of one finding. */
  ask(system: string, user: string, form?: z.ZodType): Promise<Asked>;
  /** A real call that costs next to nothing, to see that the key and the model work. Returns what it found, in a sentence. */
  test(): Promise<{ ok: boolean; note: string }>;
}

export const PROVIDERS = ["claude", "openai"] as const;
export type Provider = (typeof PROVIDERS)[number];

/** The models a person can pick, by the provider's own ids. The first is the default: the least expensive one, on the owner's word. */
export const MODELS: Record<Provider, { id: string; label: string }[]> = {
  claude: [
    { id: "claude-haiku-5-5", label: "Claude Haiku 5.5 (least expensive)" },
    { id: "claude-sonnet-5-5", label: "Claude Sonnet 5.5" },
    { id: "claude-opus-5-5", label: "Claude Opus 5.5" },
    { id: "claude-fable-5-2", label: "Claude Fable 5.2 (most expensive)" },
  ],
  openai: [
    { id: "gpt-6-luna", label: "GPT-6 Luna (least expensive)" },
    { id: "gpt-6.2-sol", label: "GPT-6.2 Sol" },
    { id: "gpt-6.3-astra", label: "GPT-6.3 Astra (most expensive)" },
  ],
};

export const PROVIDER_WORD: Record<Provider, string> = { claude: "Claude (Anthropic)", openai: "OpenAI" };

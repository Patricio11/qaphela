import OpenAI from "openai";
import { zodTextFormat } from "openai/helpers/zod";
import { Answer } from "./answer";
import type { AiModel, Asked } from "./model";

/**
 * OpenAI, through its own SDK and the Responses API. One request, one answer in the form of `Answer`, no
 * tool. `store: false` asks the provider not to keep the response. An error text of the provider is never
 * passed on as it is: it can quote the request.
 */

function problemOf(error: unknown): string {
  if (error instanceof OpenAI.AuthenticationError) return "The provider did not accept the key. Enter it again on the Integrations screen.";
  if (error instanceof OpenAI.PermissionDeniedError) return "The key may not use this model. Pick another model, or check the key's project.";
  if (error instanceof OpenAI.NotFoundError) return "The provider does not know this model, or the key may not use it. Pick another one on the Integrations screen.";
  if (error instanceof OpenAI.RateLimitError) return "The provider says there were too many requests, or the account has no credit left. Try again in a while.";
  if (error instanceof OpenAI.BadRequestError) return "The provider refused the request as badly formed. Nothing was kept.";
  if (error instanceof OpenAI.APIConnectionError) return "The provider could not be reached from this computer.";
  if (error instanceof OpenAI.APIError) return `The provider answered with an error (${error.status ?? "no status"}). Nothing was kept.`;
  return "The request to the provider failed. Nothing was kept.";
}

/** `fetch`: for a test, which answers instead of the provider. */
export function openaiModel(apiKey: string, model: string, options: { fetch?: typeof fetch } = {}): AiModel {
  const client = new OpenAI({ apiKey, ...(options.fetch ? { fetch: options.fetch, maxRetries: 0 } : {}) });
  return {
    provider: "openai",
    model,
    async ask(system, user, form = Answer): Promise<Asked> {
      try {
        const response = await client.responses.parse({
          model,
          max_output_tokens: 16000,
          store: false,
          instructions: system,
          input: [{ role: "user", content: user }],
          text: { format: zodTextFormat(form, "answer") },
        });
        const usage = { input: response.usage?.input_tokens ?? 0, output: response.usage?.output_tokens ?? 0 };
        const refused = response.output.some((item) => item.type === "message" && item.content.some((part) => part.type === "refusal"));
        if (refused) return { answer: null, problem: "The model declined to answer about this finding. Nothing was kept.", model: response.model, usage };
        if (response.status === "incomplete") return { answer: null, problem: "The answer was cut off before its end, so nothing of it was kept.", model: response.model, usage };
        return { answer: response.output_parsed ?? null, ...(response.output_parsed ? {} : { problem: "The answer could not be read in the form that was asked for. Nothing was kept." }), model: response.model, usage };
      } catch (error) {
        return { answer: null, problem: problemOf(error), model, usage: { input: 0, output: 0 } };
      }
    },
    async test() {
      try {
        // The model's own entry: it proves the key and the model without a word being written.
        const found = await client.models.retrieve(model);
        return { ok: true, note: `The key works, and the provider knows ${found.id}.` };
      } catch (error) {
        return { ok: false, note: problemOf(error) };
      }
    },
  };
}

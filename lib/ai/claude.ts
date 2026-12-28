import Anthropic from "@anthropic-ai/sdk";
import { zodOutputFormat } from "@anthropic-ai/sdk/helpers/zod";
import { Answer } from "./answer";
import type { AiModel, Asked } from "./model";

/**
 * Claude, through Anthropic's own SDK. One request, one answer in the form of `Answer`, no tool.
 *
 * Where the model declines a request for safety reasons, the API may answer with another model
 * (`fallbacks: "default"`); `model` of the answer says which one answered. An error text of the provider
 * is never passed on as it is: it can quote the request.
 */

const FALLBACK_BETA = "server-side-fallback-2026-07-01";

function problemOf(error: unknown): string {
  if (error instanceof Anthropic.AuthenticationError) return "The provider did not accept the key. Enter it again on the Integrations screen.";
  if (error instanceof Anthropic.PermissionDeniedError) return "The key may not use this model. Pick another model, or check the key's workspace.";
  if (error instanceof Anthropic.NotFoundError) return "The provider does not know this model. Pick another one on the Integrations screen.";
  if (error instanceof Anthropic.RateLimitError) return "The provider says there were too many requests. Try again in a while.";
  if (error instanceof Anthropic.BadRequestError) return "The provider refused the request as badly formed. Nothing was kept.";
  if (error instanceof Anthropic.APIConnectionError) return "The provider could not be reached from this computer.";
  if (error instanceof Anthropic.APIError) return `The provider answered with an error (${error.status ?? "no status"}). Nothing was kept.`;
  return "The request to the provider failed. Nothing was kept.";
}

export function claudeModel(apiKey: string, model: string): AiModel {
  const client = new Anthropic({ apiKey });
  return {
    provider: "claude",
    model,
    async ask(system, user, form = Answer): Promise<Asked> {
      try {
        const response = await client.beta.messages.parse({
          model,
          max_tokens: 16000,
          betas: [FALLBACK_BETA],
          fallbacks: "default",
          system,
          messages: [{ role: "user", content: user }],
          output_config: { format: zodOutputFormat(form) },
        });
        const usage = { input: response.usage.input_tokens, output: response.usage.output_tokens };
        if (response.stop_reason === "refusal") return { answer: null, problem: "The model declined to answer about this finding. Nothing was kept.", model: response.model, usage };
        if (response.stop_reason === "max_tokens") return { answer: null, problem: "The answer was cut off before its end, so nothing of it was kept.", model: response.model, usage };
        return { answer: response.parsed_output ?? null, ...(response.parsed_output ? {} : { problem: "The answer could not be read in the form that was asked for. Nothing was kept." }), model: response.model, usage };
      } catch (error) {
        return { answer: null, problem: problemOf(error), model, usage: { input: 0, output: 0 } };
      }
    },
    async test() {
      try {
        // The model's own entry: it proves the key and the model without a word being written.
        const found = await client.models.retrieve(model);
        return { ok: true, note: `The key works, and the provider knows ${found.display_name}.` };
      } catch (error) {
        return { ok: false, note: problemOf(error) };
      }
    },
  };
}

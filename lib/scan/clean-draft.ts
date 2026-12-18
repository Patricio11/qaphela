import { redactSecrets } from "@/lib/engine/redact";
import { type Kind, maskSensitive } from "@/lib/engine/sensitive";
import type { ObservationDraft } from "@/lib/engine/types";
import { cleanUrl } from "@/lib/traffic/clean";

/** Rule 9: an address can carry a token in its query, and evidence quotes the address. */
export function cleanDraft(draft: ObservationDraft): ObservationDraft {
  const { location, evidence } = draft;
  if (location.kind !== "url" || evidence.kind !== "http") return draft;
  const [before, after] = [new URL(location.value), new URL(cleanUrl(location.value))];
  const request = redactSecrets(evidence.request.split(before.pathname + before.search).join(after.pathname + after.search));
  return { ...draft, location: { ...location, value: after.toString() }, evidence: { ...evidence, request } };
}

/**
 * An answer of the target that a finding quotes as its proof, without the personal and financial values in
 * it. For every tool: a scanner that reports an address quotes what the address answered, and that can be a
 * list of customers. The text that the finding points at is kept as it is, unless it is such a value itself.
 */
export function maskAnswer(draft: ObservationDraft): ObservationDraft {
  const { evidence } = draft;
  if (evidence.kind !== "http") return draft;
  const pointed = evidence.highlight;
  if (pointed === undefined) return { ...draft, evidence: { ...evidence, response: maskSensitive(evidence.response) } };
  const kept = maskSensitive(pointed) === pointed && pointed.length > 0;
  const response = kept ? evidence.response.split(pointed).map(maskSensitive).join(pointed) : maskSensitive(evidence.response);
  return { ...draft, evidence: { ...evidence, response, highlight: kept ? pointed : maskSensitive(pointed) } };
}

/** Tools of others, which quote what they found in their own words. Our own steps name an identity by its label, which can be an email address. */
const QUOTING = new Set(["zap", "nuclei"]);
/** Shorter than this, a value is too likely to be part of something else. */
const SHORTEST = 7;

/** One pattern for all the values that are taken out of a text, the longest first. Null: there is none. */
export function seenPattern(seen: ReadonlyMap<string, Kind>, withEmail: boolean): RegExp | null {
  const values = [...seen].filter(([value, kind]) => value.length >= SHORTEST && kind !== "internal" && (kind !== "email" || withEmail)).map(([value]) => value);
  if (values.length === 0) return null;
  values.sort((a, b) => b.length - a.length);
  const escaped = values.map((value) => `${/^\d/.test(value) ? "(?<!\\d)" : ""}${value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}${/\d$/.test(value) ? "(?!\\d)" : ""}`);
  return new RegExp(escaped.join("|"), "g");
}

/**
 * A finding without the sensitive values that this scan saw in the answers of the target, wherever the finding
 * writes them: a scanner that takes a bank account number for a timestamp quotes it in its own sentence, where
 * nothing says what it is. `seen` is held in memory for the length of the scan and never stored.
 *
 * Where a server stands is left: a finding about an inner address has to name it. An email address is taken
 * out of the findings of other tools only.
 */
export function maskSeen(draft: ObservationDraft, seen: ReadonlyMap<string, Kind>): ObservationDraft {
  const all = seenPattern(seen, QUOTING.has(draft.tool));
  if (!all) return draft;
  const clean = (text: string) => text.replace(all, "****");
  const { evidence } = draft;
  return {
    ...draft,
    title: clean(draft.title),
    description: clean(draft.description),
    severityReasons: draft.severityReasons.map(clean),
    evidence:
      evidence.kind === "http"
        ? { ...evidence, request: clean(evidence.request), response: clean(evidence.response), ...(evidence.highlight === undefined ? {} : { highlight: clean(evidence.highlight) }) }
        : evidence.kind === "text"
          ? { ...evidence, text: clean(evidence.text) }
          : evidence,
  };
}

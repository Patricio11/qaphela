import { redactSecrets } from "@/lib/engine/redact";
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

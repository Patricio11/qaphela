import { PROFILES, type Profile } from "@/lib/engine/types";
import { readBudget } from "@/lib/scan/budget";
import { inScope, type Scope, scopeFromBaseUrl } from "@/lib/scope";
import { isLocalTarget, NOT_LOCAL } from "@/lib/writes/permission";

/**
 * Turns what a person typed into the target form into a target, or into per-field messages.
 * Pure, so the scope a target ends up with is unit tested without a browser.
 */

export interface TargetInput {
  name: string;
  baseUrl: string;
  /** Path prefixes, separated by commas or new lines. Empty means the base URL's own path. */
  pathPrefixes: string;
  /** Headers and fields that decide a method, a path or a site in this application, one per line. */
  overrideNames?: string;
  profile: string;
  notes: string;
  /** Ticked on the form when the Deep profile is chosen: the person says the target is theirs to probe. */
  deepConfirmed?: boolean;
  /** Ticked on the form: this target holds only test data. Off unless it is exactly true, and nothing the profile decides. */
  disposable?: boolean;
  /** The base URL the box was ticked for. Another address needs another tick. */
  disposableFor?: string;
  /** The name of the Docker container that the target is. */
  containerName?: string;
  /** The most requests one scan may send. Empty: the limit of the profile. */
  requestBudget?: string;
}

export interface TargetValues {
  name: string;
  baseUrl: string;
  scope: Scope;
  profile: Profile;
  notes: string | null;
  disposable: boolean;
  containerName: string | null;
  requestBudget: number | null;
}

/** Profiles a target can be saved with today. */
export const AVAILABLE_PROFILES: Profile[] = ["recon", "standard", "deep"];

export const DEEP_CONFIRMATION = "I control this target, or I am authorised to test it, and I accept that Deep sends crafted requests to it.";

export const DISPOSABLE_CONFIRMATION = "This target holds only test data and can be reset. Qaphela may create, change and delete its own test records on it.";

const originOf = (url: string | undefined) => (url !== undefined && URL.canParse(url.trim()) ? new URL(url.trim()).origin : null);

export type TargetValidation = { ok: true; value: TargetValues } | { ok: false; fieldErrors: Record<string, string> };

/** `declaredFor`: the address for which a person declared the target a test system outside Docker (level 3), as the server knows it. Never taken from the form. */
export function validateTarget(input: TargetInput, declaredFor?: string): TargetValidation {
  const errors: Record<string, string> = {};
  const name = input.name.trim();
  if (name.length === 0) errors.name = "Give the target a name.";
  else if (name.length > 80) errors.name = "Keep the name under 80 characters.";

  let baseUrl = input.baseUrl.trim();
  let scope: Scope | null = null;
  let url: URL | null = null;
  try {
    url = new URL(baseUrl);
  } catch {
    errors.baseUrl = "Enter a full URL, for example http://localhost:3000.";
  }
  if (url) {
    if (url.protocol !== "http:" && url.protocol !== "https:") errors.baseUrl = "The URL must start with http:// or https://.";
    else if (url.username || url.password) errors.baseUrl = "Do not put a username or password in the URL. Save the target, then add an identity to it.";
    else if (url.search || url.hash) errors.baseUrl = "Leave out the query string and the fragment.";
    else {
      baseUrl = url.toString();
      scope = scopeFromBaseUrl(baseUrl);
    }
  }

  const typed = input.pathPrefixes
    .split(/[\n,]/)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (scope) {
    if (typed.length > 0) {
      const bad = typed.find((p) => !p.startsWith("/") || p.split("/").includes("..") || /[?#\s]/.test(p));
      if (bad) errors.pathPrefixes = `"${bad}" is not a path prefix. Each one starts with / and has no query string.`;
      else if (typed.length > 20) errors.pathPrefixes = "Use at most 20 path prefixes.";
      else scope = { origins: scope.origins, pathPrefixes: [...new Set(typed)] };
    }
    if (!errors.pathPrefixes && !inScope(scope, baseUrl).allowed) {
      errors.pathPrefixes = "The base URL itself must fall under one of the path prefixes.";
    }
  }

  const names = [...new Set((input.overrideNames ?? "").split(/[\n,]/).map((n) => n.trim()).filter((n) => n.length > 0))];
  const badName = names.find((n) => !/^[\w$.-]{2,80}$/.test(n));
  if (badName) errors.overrideNames = `"${badName.slice(0, 60)}" is not a name. Enter the name of a header or a field, without its value.`;
  else if (names.length > 20) errors.overrideNames = "Use at most 20 names.";
  // The connection itself rests on these, and every request carries them.
  else if (names.some((n) => /^(host|cookie|accept.*|user-agent|content-.*|connection)$/i.test(n))) errors.overrideNames = "Host and the other standard headers are checked already. Enter only names of your own.";
  else if (scope && names.length > 0) scope = { ...scope, overrideNames: names };

  const profile = input.profile as Profile;
  if (!PROFILES.includes(profile)) errors.profile = "Choose a profile.";
  else if (!AVAILABLE_PROFILES.includes(profile)) errors.profile = "That profile is not built yet.";
  // Rule 2: the intrusive profile is opt-in, and the opt-in is checked here, not only in the browser.
  else if (PROFILE_INFO[profile].intrusive && input.deepConfirmed !== true) errors.deepConfirmed = "Tick the box to confirm before saving a target on the Deep profile.";

  const containerName = (input.containerName ?? "").trim();
  if (containerName !== "" && !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(containerName)) errors.containerName = 'Enter the name of one container, as "docker ps" shows it.';

  const budget = readBudget(input.requestBudget);
  if ("error" in budget) errors.requestBudget = budget.error;

  const disposable = input.disposable === true;
  if (disposable && scope) {
    // Level 3: a target that a person declared a test system outside Docker, at this address, need not be on this computer.
    if (!isLocalTarget({ baseUrl, scope, containerName }) && (declaredFor === undefined || originOf(declaredFor) !== originOf(baseUrl))) errors.disposable = NOT_LOCAL;
    else if (originOf(input.disposableFor) !== originOf(baseUrl)) errors.disposable = "The base URL has changed since this was ticked. Clear the box and tick it again for the new address.";
  }

  const notes = input.notes.trim();
  if (notes.length > 2000) errors.notes = "Keep the notes under 2000 characters.";

  if (Object.keys(errors).length > 0 || !scope || "error" in budget) return { ok: false, fieldErrors: errors };
  return { ok: true, value: { name, baseUrl, scope, profile, notes: notes.length > 0 ? notes : null, disposable, containerName: containerName || null, requestBudget: budget.value } };
}

/** The scope in the words used on a target card: "localhost:3000, paths /". */
export function describeScope(scope: Scope): string {
  const hosts = scope.origins.map((o) => `${o.host.includes(":") ? `[${o.host}]` : o.host}:${o.port}`).join(", ");
  return `${hosts} under ${scope.pathPrefixes.join(", ")}`;
}

export const PROFILE_INFO: Record<Profile, { label: string; runs: string; intrusive: boolean }> = {
  recon: {
    label: "Recon",
    runs: "Fingerprints and maps the target: httpx, the katana crawl, the security headers, and testssl.sh when the target is HTTPS. Only reads.",
    intrusive: false,
  },
  standard: {
    label: "Standard",
    runs: "Recon, plus tests of which request headers the server believes, the ZAP passive scan, the nuclei templates that a person reviewed as only reading, and read-only API tests when the target has an OpenAPI specification. Only reads: GET, HEAD and OPTIONS. Expect several thousand requests over a few minutes.",
    intrusive: false,
  },
  deep: {
    label: "Deep",
    runs: "Standard, plus the ZAP active scan, the reviewed nuclei templates that Standard leaves out, and the out-of-band request forgery probe. Sends crafted requests, rate-limited. Never PUT, DELETE or PATCH. Expect tens of thousands of requests.",
    intrusive: true,
  },
};

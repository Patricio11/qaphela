/**
 * The out-of-band (OOB) check for server-side request forgery. Our own code: the listener and the
 * probe live in scanner-images/oob, this module decides what to probe and reads what came back.
 *
 * For every crawled GET URL with a parameter that looks like it takes a URL, the probe sends the
 * same request with that one parameter replaced by the listener's address and a random token. If
 * the target's server then calls the listener with that token, the server fetched a URL we chose.
 * The callback is the proof; no response is interpreted.
 *
 * It sends crafted requests, so it runs only on the Deep profile. It only sends GET.
 */
import type { SiteMapEntry } from "@/lib/engine/types";

/** Parameter names that commonly carry a URL the server will fetch. */
const URL_PARAM = /^(url|uri|link|href|src|source|dest|destination|redirect(_?(url|uri|to))?|return(_?(url|to))?|next|target|callback(_?url)?|webhook|feed|fetch|proxy|load|image(_?url)?|img|avatar(_?url)?|endpoint|site|domain|host|page|open|goto|continue|forward|remote|resource)$/i;

const looksLikeUrl = (value: string) => /^(https?:)?\/\//i.test(value);

export interface OobCandidate {
  url: string;
  param: string;
}

/** The (URL, parameter) pairs worth probing. One per route and parameter, capped. */
export function oobCandidates(entries: SiteMapEntry[], limit = 40): OobCandidate[] {
  const seen = new Set<string>();
  const out: OobCandidate[] = [];
  for (const entry of entries) {
    if (entry.method !== "GET") continue;
    let url: URL;
    try {
      url = new URL(entry.url);
    } catch {
      continue;
    }
    for (const param of entry.params) {
      const value = url.searchParams.get(param) ?? "";
      if (!URL_PARAM.test(param) && !looksLikeUrl(value)) continue;
      const key = `${url.pathname} ${param}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ url: entry.url, param });
      if (out.length >= limit) return out;
    }
  }
  return out;
}

export interface OobProbe {
  /** The random token. It is the path the listener will see. */
  id: string;
  url: string;
  candidate: OobCandidate;
  /** The listener address written into the parameter. */
  callback: string;
}

/**
 * One probe per candidate and listener address. The listener is reachable under more than one
 * name (the target may run on this machine directly, or in a container), so each is tried.
 */
export function oobProbes(candidates: OobCandidate[], callbackBases: string[], token: () => string): OobProbe[] {
  const probes: OobProbe[] = [];
  for (const candidate of candidates) {
    for (const base of callbackBases) {
      const id = token();
      const callback = `${base.replace(/\/$/, "")}/${id}`;
      const url = new URL(candidate.url);
      url.searchParams.set(candidate.param, callback);
      probes.push({ id, url: url.toString(), candidate, callback });
    }
  }
  return probes;
}

export interface OobCallback {
  at: string;
  method: string;
  path: string;
  remote: string;
  userAgent: string;
}

export function parseOobCallback(line: string): OobCallback | null {
  if (!line.startsWith("{")) return null;
  try {
    const row = JSON.parse(line) as Record<string, unknown>;
    if (row.event !== "callback") return null;
    return { at: String(row.at ?? ""), method: String(row.method ?? ""), path: String(row.path ?? ""), remote: String(row.remote ?? ""), userAgent: String(row.userAgent ?? "") };
  } catch {
    return null;
  }
}

export interface OobHit {
  probe: OobProbe;
  callback: OobCallback;
}

/** Match callbacks to probes by token. One hit per candidate: the first callback that arrived. */
export function matchOobCallbacks(probes: OobProbe[], callbacks: OobCallback[]): OobHit[] {
  const byId = new Map(probes.map((probe) => [probe.id, probe]));
  const hits = new Map<string, OobHit>();
  for (const callback of callbacks) {
    const id = callback.path.split(/[/?#]/).find((part) => part.length > 0) ?? "";
    const probe = byId.get(id);
    if (!probe) continue;
    const key = `${probe.candidate.url} ${probe.candidate.param}`;
    if (!hits.has(key)) hits.set(key, { probe, callback });
  }
  return [...hits.values()];
}

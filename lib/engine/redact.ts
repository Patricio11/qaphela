/**
 * Rule 9: a secret never reaches a log line or a finding's evidence. Everything a tool prints
 * passes through here before it is stored. Redaction keeps enough to recognise what was there
 * (a cookie's name, a key's first characters) and nothing that could be replayed.
 */

const MASK = "****";

const SENSITIVE_HEADERS = new Set(["authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"]);

/** `sid=abc123; Path=/; HttpOnly` becomes `sid=****; Path=/; HttpOnly`. The attributes are the evidence. */
function redactSetCookie(value: string): string {
  const [pair = "", ...attributes] = value.split(";");
  const eq = pair.indexOf("=");
  const masked = eq < 0 ? MASK : `${pair.slice(0, eq)}=${MASK}`;
  return [masked, ...attributes].join(";");
}

export function redactHeaderValue(name: string, value: string): string {
  const lower = name.toLowerCase();
  if (lower === "set-cookie") return redactSetCookie(value);
  if (SENSITIVE_HEADERS.has(lower)) {
    // Keep the scheme ("Bearer", "Basic") so the reader knows what kind of credential it was.
    const scheme = /^(Bearer|Basic|Digest|Token)\s/i.exec(value)?.[1];
    return scheme ? `${scheme} ${MASK}` : MASK;
  }
  return redactSecrets(value);
}

const PATTERNS: [RegExp, (match: string, ...groups: string[]) => string][] = [
  // JSON Web Tokens: three base64url parts.
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, () => `eyJ${MASK}`],
  // AWS access key ids.
  [/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g, (_m, prefix = "") => `${prefix}${MASK}`],
  // Bearer and Basic credentials wherever they appear in text.
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, (_m, scheme = "") => `${scheme} ${MASK}`],
  // A Set-Cookie value inside a log line or JSON, with either spelling of the header name.
  [/(set[-_]cookie"?\s*[:=]\s*"?[^=;"\s]+=)[^;"\s]+/gi, (_m, head = "") => `${head}${MASK}`],
  // key=value and "key":"value" pairs whose key names a secret.
  [
    /((?:pass(?:word|wd)?|secret|api[-_]?key|access[-_]?token|refresh[-_]?token|auth[-_]?token|session[-_]?id)"?\s*[:=]\s*"?)[^\s"&;,}]{4,}/gi,
    (_m, head = "") => `${head}${MASK}`,
  ],
];

/** Mask anything in free text that looks like a credential. Safe to run twice. */
export function redactSecrets(text: string): string {
  let out = text;
  for (const [pattern, replace] of PATTERNS) out = out.replace(pattern, replace);
  return out;
}

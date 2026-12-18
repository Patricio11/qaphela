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
  // A Cookie request header inside a log line or JSON: every pair keeps its name and loses its value.
  [
    /((?<!set[-_])cookie"?\s*[:=]\s*"?)([^"\r\n\\]+)/gi,
    (_m, head = "", pairs = "") =>
      head +
      pairs
        .split(";")
        .map((pair) => (pair.includes("=") ? `${pair.slice(0, pair.indexOf("="))}=${MASK}` : pair))
        .join(";"),
  ],
  // A cookie quoted on its own, as a tool does when it extracts one: recognised by the attribute that follows it.
  [/\b(?!(?:Path|Domain|Expires|Max-Age|SameSite)=)([A-Za-z0-9_.-]+)=[^;\s"=]+(?=;\s*(?:Path|Domain|Expires|Max-Age|HttpOnly|Secure|SameSite)\b)/gi, (_m, name = "") => `${name}=${MASK}`],
  // Keys whose form says what they are, whatever they are called: the secret or restricted key of a payment
  // provider, a token of GitHub or Slack, and a private key. The start is kept, so a reader sees which kind it was.
  [/\b((?:sk|rk)_(?:live|test|prod)_)[A-Za-z0-9]{10,}/g, (_m, head = "") => `${head}${MASK}`],
  [/\b(gh[pousr]_)[A-Za-z0-9]{30,}/g, (_m, head = "") => `${head}${MASK}`],
  [/\b(github_pat_)[A-Za-z0-9_]{30,}/g, (_m, head = "") => `${head}${MASK}`],
  [/\b(xox[abprs]-)[A-Za-z0-9-]{10,}/g, (_m, head = "") => `${head}${MASK}`],
  [/(-----BEGIN [A-Z ]*PRIVATE KEY-----)(?!\*{4})[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, (_m, head = "") => `${head}${MASK}`],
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

/**
 * A raw HTTP message (request or response) as evidence: every header value redacted, the body
 * redacted and cut to a readable length. When `around` is given and found in the body, the cut
 * keeps the text around it, because that is the part that proves the finding.
 */
export function redactHttpMessage(raw: string, options: { maxBody?: number; around?: string } = {}): string {
  const maxBody = options.maxBody ?? 1500;
  const text = raw.replace(/\r\n/g, "\n");
  const split = text.indexOf("\n\n");
  const head = split < 0 ? text : text.slice(0, split);
  const body = split < 0 ? "" : text.slice(split + 2);
  const [startLine = "", ...headerLines] = head.split("\n");
  const headers = headerLines.map((line) => {
    const colon = line.indexOf(":");
    if (colon <= 0) return redactSecrets(line);
    const name = line.slice(0, colon);
    return `${name}: ${redactHeaderValue(name, line.slice(colon + 1).trim())}`;
  });
  let shown = body;
  if (body.length > maxBody) {
    const at = options.around ? body.indexOf(options.around) : -1;
    const start = at < 0 ? 0 : Math.max(0, at - Math.floor(maxBody / 2));
    const end = Math.min(body.length, start + maxBody);
    shown = `${start > 0 ? `[... ${start} characters before]\n` : ""}${body.slice(start, end)}${end < body.length ? `\n[... ${body.length - end} more characters]` : ""}`;
  }
  const out = [redactSecrets(startLine), ...headers].join("\n").trimEnd();
  return shown.trim().length > 0 ? `${out}\n\n${redactSecrets(shown)}` : out;
}

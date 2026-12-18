import { redactHeaderValue, redactSecrets } from "@/lib/engine/redact";
import { maskSensitive } from "@/lib/engine/sensitive";
import { envNames } from "@/lib/runners/config";

/**
 * What a recorded request loses before it is stored (Rule 9). Pure. Stricter than the redaction of
 * log lines: a recording holds whole headers and bodies, so a field is judged by its name as well
 * as by what its value looks like.
 */

const MASK = "****";
export const MAX_BODY = 16 * 1024;

const SECRET_NAME = /(pass(word|wd|code|phrase)?|secret|token|jwt|api[-_]?key|auth|session|sess?id|^sid$|credential|signature|^sig$|otp|^pin$|^code$|cookie|csrf|xsrf|private[-_]?key)/i;
/** Named like a secret, but says something about the page and not about the person. */
const NOT_SECRET = /^(author|authors|authority|:authority|www-authenticate)$/i;

export const isSecretName = (name: string) => SECRET_NAME.test(name) && !NOT_SECRET.test(name);

/** Headers of one hop, and the ones HTTP/2 writes as fields. They are made again when a request is sent. */
const DROPPED = /^(:.*|connection|keep-alive|proxy-.*|te|trailer|transfer-encoding|upgrade|content-length|host)$/i;

export function cleanUrl(raw: string): string {
  const url = new URL(raw);
  url.hash = "";
  url.username = "";
  url.password = "";
  for (const [name, value] of [...url.searchParams]) {
    if (value && (isSecretName(name) || redactSecrets(value) !== value)) url.searchParams.set(name, MASK);
  }
  return url.toString();
}

/** Request headers without their credentials: those are removed, not masked, because the identity puts its own in. */
export function cleanRequestHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (DROPPED.test(name) || isSecretName(name)) continue;
    const lower = name.toLowerCase();
    // The page a request came from can carry a token in its address.
    if (lower === "referer") {
      if (URL.canParse(value)) out[lower] = cleanUrl(value);
    } else out[lower] = redactSecrets(value.replace(/\0/g, "")).slice(0, 2000);
  }
  return out;
}

export function cleanResponseHeaders(headers: Record<string, string | string[]>): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    const one = (text: string) => {
      if (lower === "set-cookie") return redactHeaderValue(lower, text);
      if (lower === "location" || lower === "content-location") {
        // A redirect after a sign-in can carry a code or a token. A relative address is kept relative.
        const absolute = URL.canParse(text);
        if (!absolute && !URL.canParse(text, "http://relative.invalid")) return MASK;
        return cleanUrl(new URL(text, "http://relative.invalid").toString()).replace("http://relative.invalid", "");
      }
      return isSecretName(lower) ? MASK : redactHeaderValue(lower, text).slice(0, 2000);
    };
    out[lower] = Array.isArray(value) ? value.map(one) : one(value);
  }
  return out;
}

const JSON_PAIR = /("([^"\\]{1,80})"\s*:\s*)("(?:[^"\\]|\\.)*"?|-?\d[\d.eE+-]*)/g;

/** A body with the values of secret-looking fields masked, as JSON, a form, or plain text. */
export function cleanBody(body: string, contentType = ""): string {
  const cut = body.slice(0, MAX_BODY);
  if (/x-www-form-urlencoded/i.test(contentType)) {
    const form = new URLSearchParams(cut);
    for (const [name, value] of [...form]) if (value && (isSecretName(name) || redactSecrets(value) !== value)) form.set(name, MASK);
    return form.toString();
  }
  // Postgres text cannot hold a zero byte.
  const plain = cut.replace(/\0/g, "");
  // A file of settings (`NAME=value`) that the target handed out: every value goes, whatever its name says.
  if (envNames(plain)) return plain.replace(/^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=)[^\r\n]*/gm, `$1${MASK}`);
  return redactSecrets(plain.replace(JSON_PAIR, (whole, head: string, name: string) => (isSecretName(name) ? `${head}"${MASK}"` : whole)));
}

/**
 * The body of an answer of the target, as it is stored: as `cleanBody`, and also without the personal and
 * financial values that have a form of their own or stand in a field named for one. A scan keeps what the
 * target answered, and a target that hands out its customers must not make Qaphela a second copy of them.
 */
export function cleanAnswer(body: string, contentType = ""): string {
  // The whole answer first, and the cut after it: a value that the cut would go through is then gone, not halved.
  return cleanBody(maskSensitive(body), contentType);
}

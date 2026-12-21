import { fingerprint } from "./fingerprint";
import { type GuardedRoute, handlerChecks, isAuthMiddleware } from "./laravel-gap";
import type { ObservationDraft } from "./types";
import { YII_CHECK, YII_NOTIFIED, type YiiGuarded, yiiWrites } from "./yii-gap";

/**
 * What an application that takes payments leaves open on purpose, and what then has to stand in its place.
 *
 * A payment provider, a bank or a payout rail tells the application what happened by calling an address of
 * it: an instant payment notification, a webhook, a callback. Nobody is signed in on such a call, so no
 * filter that asks who the caller is can stand before it, and the comparisons of filters (yii-gap.ts,
 * laravel-gap.ts) leave these addresses out by their names. That is right for the filter, and it leaves
 * the question that matters there unasked: what proves that the message is the provider's? Whoever knows
 * the address can send one. Three things are read here, for every handler that no filter stands before:
 *
 *   notification-without-proof  it is named for a message of another system, its code writes, and nothing
 *                               in it is known as a proof of the sender: no signature, no shared secret
 *                               that is compared, no list of addresses, no question back to the provider.
 *   proof-compared-loosely      the signature of a message is compared with `==`, which takes time by
 *                               how much of it is right, and in PHP can hold for two different texts.
 *   debug-output-open           it prints what the server knows of itself or of the request to whoever
 *                               asks: `var_dump($_SERVER)`, `phpinfo()`.
 *
 * Nothing here is of one provider or one application: the names are the words that the trade uses, and
 * the proofs are the calls of the language. The code is read as text with a few steps into the classes that
 * the handler names. A proof further away is not seen, so the first rule is of low confidence, and it is
 * silent wherever something that may be a proof stands, also where that proof is weak.
 */

const TOOL = "routes";
export const NOTIFY_RULE = "routes:notification-without-proof";
export const LOOSE_RULE = "routes:proof-compared-loosely";
export const DEBUG_RULE = "routes:debug-output-open";

/** A handler that no filter or middleware which asks who the caller is stands before. */
export interface OpenHandler {
  framework: "Yii 2" | "Laravel";
  /** As the source names it: `payment/ipn`, `/webhooks/bank`. */
  name: string;
  template: string;
  /** Empty: the source does not say. */
  methods: string[];
  file: string;
  line: number;
  snippet: string;
  /** What answers, by name. */
  answers: string;
  /** Its code, and the code of the methods of other classes that it calls, one step. Comments and the insides of texts are spaces. */
  code: string;
  beyond: string;
  /** All of that with the texts left in it. */
  said: string;
  /** Its own code asks who the caller is. */
  checks: boolean;
  writes: boolean;
  /** It is written in the class that the address names, and not inherited by it. */
  own: boolean;
}

/** The message of another system, by the words that a segment of the address is made of: `ipn`, `topup-ipn`, `bank-webhook`. */
const NOTIFIED = /(?:^|[/._-])(?:webhooks?|callbacks?|notify|notifications?|ipn|itn|postback|listener)(?:[/._-]|$)/i;
const LARAVEL_WRITES = /->\s*(?:save|delete|update|forceDelete|increment|decrement|create|insert|upsert|sync|attach|detach|push)\s*\(|::\s*(?:create|insert|update|destroy|upsert|updateOrCreate|firstOrCreate)\s*\(|\bDB\s*::\s*(?:insert|update|delete|statement|table)\s*\(/;

/**
 * Something that may prove who sent a message. Wide on purpose: the rule says nothing where any of it stands.
 * A signature or a keyed hash, a text decrypted with a key, a secret or a key that is compared or looked up,
 * the address of the sender held against a list, a password of HTTP itself, and a question back to the provider.
 */
const PROOF = new RegExp(
  [
    String.raw`\b(?:hash_equals|hash_hmac|openssl_verify|openssl_decrypt|sodium_crypto_\w+|password_verify)\s*\(`,
    String.raw`\b(?:validateSignature|verifySignature|verifyHeader|constructEvent|hasValidSignature)\s*\(`,
    String.raw`\b\w*(?:Signature|Hmac|Checksum|Hashcheck|Jwt|Jws)\w*\s*\(`,
    String.raw`\b(?:JWT|JWS)\s*::\s*\w+\s*\(`,
    String.raw`\$\w*(?:signature|hmac|checksum|hashcheck)\w*\s*(?:\[[^\]]*\]\s*)?(?:===?|!==?)|(?:===?|!==?)\s*\$\w*(?:signature|hmac|checksum|hashcheck)`,
    String.raw`\b\w*(?:api_?key|secret|token|passphrase|password)\w*\b[^;\n]{0,60}(?:===?|!==?)|(?:===?|!==?)[^;\n]{0,60}\$\w*(?:api_?key|secret|token|passphrase|password)`,
    String.raw`\b(?:findBy|findOneBy|where)\w*(?:ApiKey|Token|Secret)\w*\s*\(`,
    String.raw`\b\w*(?:whitelist|allowlist|allowed_?ips?|trusted_?ips?|ip_?ranges?)\w*\b|\b(?:get)?(?:user|remote|client|origin|sender)_?ip\w*\b|->\s*ips?\s*\(`,
    String.raw`\b(?:getAuthUser|getAuthPassword|getAuthCredentials|getUser|getPassword)\s*\(\s*\)|\bHttpBasicAuth\b`,
    String.raw`\b(?:check|query|requery|verify|confirm|poll|fetch|retrieve|lookup)\w*(?:Status|Payment|Transaction|Order|Payin|Payout)\w*\s*\(`,
  ].join("|"),
  "i",
);

/** The same, by the name of a field of the message or of a header, which stands in a text: `$post['signature']`, `'X-Api-Key'`. */
const PROOF_SAID = /['"][\w-]*(?:signature|hmac|checksum|hashcheck|api[_-]?key|secret|authorization|passphrase)[\w-]*['"]|['"](?:x-)?[\w-]*token['"]|['"]api['"]/i;

/** The signature of a message compared with an operator, or as two texts whose order is asked. */
const LOOSE = new RegExp(
  [
    String.raw`\$\w*(?:signature|hmac|checksum|hashcheck)\w*\s*(?:\[[^\]]*\]\s*)?(?:===|!==|==|!=)(?!=)(?!\s*(?:null\b|false\b|true\b|''|""|0\b|\[\s*\]))`,
    String.raw`(?:->|\[)\s*['"]?\w*(?:signature|hmac|checksum|hashcheck)\w*['"]?\s*\]?\s*(?:===|!==|==|!=)(?!=)(?!\s*(?:null\b|false\b|true\b|''|""|0\b|\[\s*\]))`,
    String.raw`(?:\)|\]|\w)\s*(?:===|!==|==|!=)(?!=)\s*\$\w*(?:signature|hmac|checksum|hashcheck)\w*`,
    String.raw`(?:===|!==|==|!=)(?!=)\s*\$\w+\s*(?:->\s*\w*(?:signature|hmac|checksum|hashcheck)\w*|\[\s*['"]\w*(?:signature|hmac|checksum|hashcheck)\w*['"]\s*\])`,
    String.raw`\b\w*(?:Signature|Hmac|Checksum)\w*\s*\([^;{}]{0,160}?\)\s*(?:===|!==|==|!=)(?!=)(?!\s*(?:null\b|false\b|true\b|''|""|0\b|\[\s*\]))`,
    String.raw`\bstr(?:case)?cmp\s*\([^;{}]{0,160}?(?:signature|hmac|checksum|hashcheck)`,
  ].join("|"),
  "i",
);
const TIMED = /\bhash_equals\s*\(/;
/** What the server knows of itself, printed. */
const DUMPS = /\b(?:var_dump|print_r|var_export|dd|dump)\s*\([^;()]{0,120}\$_(?:SERVER|ENV)\b|\bphpinfo\s*\(/;

/** The actions of a Yii app that no filter stands before, as these rules read them. */
export function yiiOpen(actions: readonly YiiGuarded[]): OpenHandler[] {
  return actions.flatMap((action): OpenHandler[] => {
    const { handler } = action;
    if (!handler || action.filters.length > 0) return [];
    const all = `${handler.code}\n${handler.beyond}`;
    return [{ framework: "Yii 2", name: action.route, template: action.template, methods: action.methods, file: handler.file, line: handler.line, snippet: handler.snippet, answers: handler.name, code: handler.code, beyond: handler.beyond, said: handler.said, checks: YII_CHECK.test(handler.code), writes: yiiWrites(all), own: action.file === handler.file }];
  });
}

/** The routes of a Laravel app that carry no middleware which asks who the caller is. */
export function laravelOpen(routes: readonly GuardedRoute[]): OpenHandler[] {
  return routes.flatMap((route): OpenHandler[] => {
    const { handler } = route;
    if (!handler || route.middleware.some(isAuthMiddleware)) return [];
    return [{ framework: "Laravel", name: route.template, template: route.template, methods: route.methods, file: handler.file, line: handler.line, snippet: handler.snippet, answers: handler.name, code: handler.code, beyond: "", said: handler.code, checks: handlerChecks(handler), writes: LARAVEL_WRITES.test(handler.code), own: true }];
  });
}

export interface OpenFinding {
  rule: typeof NOTIFY_RULE | typeof LOOSE_RULE | typeof DEBUG_RULE;
  handler: OpenHandler;
}

/** Is the address one that the comparison of filters leaves out as a message of another system? */
const leftOut = (one: OpenHandler) => (one.framework === "Yii 2" ? YII_NOTIFIED.test(one.name) : /\/webhooks?(?:\/|$)|\/callback(?:\/|$)/i.test(one.name));

export function openFindings(handlers: readonly OpenHandler[]): OpenFinding[] {
  const out: OpenFinding[] = [];
  const once = new Set<string>();
  // Of one method that several controllers inherit, the one that writes it is named.
  for (const handler of [...handlers].sort((a, b) => Number(b.own) - Number(a.own))) {
    const all = `${handler.code}\n${handler.beyond}`;
    const add = (rule: OpenFinding["rule"]) => {
      // One handler that several addresses lead to is one finding of each rule.
      const key = `${rule} ${handler.file} ${handler.line}`;
      if (!once.has(key) && once.add(key)) out.push({ rule, handler });
    };
    // An address that the comparison of filters reads is reported there when it writes. Here: the ones that it leaves out.
    if (NOTIFIED.test(handler.name) && leftOut(handler) && handler.writes && !handler.checks && !PROOF.test(all) && !PROOF_SAID.test(handler.said)) add(NOTIFY_RULE);
    if ((LOOSE.test(all) || LOOSE.test(handler.said)) && !TIMED.test(all) && !handler.checks) add(LOOSE_RULE);
    if (DUMPS.test(handler.code)) add(DEBUG_RULE);
  }
  return out.sort((a, b) => a.handler.file.localeCompare(b.handler.file) || a.handler.line - b.handler.line || a.rule.localeCompare(b.rule));
}

const NOT_SEEN = "A rule read the code of the handler as text, with one step into the methods of its own class and a few into the classes that it names. A proof in a function further away, in a filter that is not known as one, or in front of the application, as a list of addresses in the web server, is not seen. Nothing was asked of the running target.";

const WORDS: Record<OpenFinding["rule"], { title: (one: OpenHandler) => string; cwe: string; category: ObservationDraft["category"]; severity: ObservationDraft["severity"]; confidence: ObservationDraft["confidence"]; reason: string; what: (one: OpenHandler) => string; fix: string; references: string[] }> = {
  [NOTIFY_RULE]: {
    title: (one) => `A message of another system is believed without a proof of who sent it: ${one.name}`,
    cwe: "CWE-345",
    category: "auth",
    severity: "high",
    confidence: "low",
    reason: "The handler is named for a message that another system sends, nobody is signed in on such a call, its code writes something, and nothing in it is known as a proof of the sender. Whoever knows the address could then send the message: in a system that takes payments that is an order marked as paid, a balance raised or a payout released. It is rated High for what that would mean, with low confidence, because a proof one step further away is not seen.",
    what: (one) => `The handler ${one.answers} answers ${one.name} at ${one.template}${one.methods.length > 0 ? `, for ${one.methods.join(" and ")}` : ""}. No filter or middleware that asks who the caller is stands before it, which is right for a message of a payment provider or a bank. Its code, or a method that it calls, writes something. No call that is known as a proof of the sender stands in it or one step away: no signature or keyed hash that is compared, no secret or key that is compared or looked up, no address of the sender held against a list, no password of HTTP, and no question back to the provider about what the message says.`,
    fix: "Prove the sender before anything is written. Where the provider signs its messages, work out the signature over the body as it arrived and compare it with `hash_equals`. Where it does not, ask the provider for the state of the payment by the reference in the message, server to server, and write what the provider answers and not what the message says. Take the amount and the account from the stored order, never from the message. A list of the provider's addresses helps only where the address of the sender is taken from the connection and not from a header that the sender writes. Where the proof stands in a place that the rule does not read, nothing needs to change: say so by marking this finding as accepted.",
    references: ["https://cwe.mitre.org/data/definitions/345.html", "https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Payment_Gateway_Integration_Cheat_Sheet.html"],
  },
  [LOOSE_RULE]: {
    title: (one) => `The signature of a message is compared with an operator, and not in constant time: ${one.name}`,
    cwe: "CWE-208",
    category: "auth",
    severity: "low",
    confidence: "medium",
    reason: "The signature is all that stands before this handler, and it is compared with `==`, `!=` or a comparison of texts. Such a comparison stops at the first sign that differs, so the time that it takes says how much of a guess was right, and `==` in PHP holds two texts that look like numbers to be equal when they are different. Using that takes many requests and a quiet network, so it is rated Low.",
    what: (one) => `The handler ${one.answers} answers ${one.name} at ${one.template} with no filter or middleware that asks who the caller is before it. In its code, or in a method that it calls, a signature, a keyed hash or a checksum is compared with an operator or with a comparison of texts, and \`hash_equals\` stands nowhere in it.`,
    fix: "Compare the signature that was worked out with the one that arrived with `hash_equals($expected, $given)`, both as texts of the same form. Where the signature is a plain hash with the secret put in front of the message, use `hash_hmac` instead: such a hash can be continued by somebody who does not know the secret.",
    references: ["https://cwe.mitre.org/data/definitions/208.html", "https://www.php.net/manual/en/function.hash-equals.php"],
  },
  [DEBUG_RULE]: {
    title: (one) => `A page that anybody can open prints what the server knows of itself: ${one.name}`,
    cwe: "CWE-215",
    category: "info_leak",
    severity: "medium",
    confidence: "medium",
    reason: "The code prints the variables of the server or of its environment, or the settings of PHP, and no filter that asks who the caller is stands before it. Those hold paths, inner addresses, versions and often keys that were handed to the process. Whether the page is reachable on the running target was not asked, so the confidence is medium.",
    what: (one) => `The handler ${one.answers} answers ${one.name} at ${one.template} with no filter or middleware that asks who the caller is before it, and its code prints \`$_SERVER\`, \`$_ENV\` or the output of \`phpinfo()\`.`,
    fix: "Take the page out of what is deployed. Where it is needed to find a fault, put it behind the sign-in of an administrator and print only the values that are asked for.",
    references: ["https://cwe.mitre.org/data/definitions/215.html"],
  },
};

export function openDrafts(found: readonly OpenFinding[]): ObservationDraft[] {
  return found.map(({ rule, handler }): ObservationDraft => {
    const words = WORDS[rule];
    return {
      tool: TOOL,
      ruleId: rule,
      toolSeverity: null,
      // The address and the file, not the code: the finding stays the same one when the code is edited.
      fingerprint: fingerprint({ kind: "file", category: words.category, ruleFamily: rule, path: handler.file, code: handler.name }),
      title: words.title(handler),
      category: words.category,
      cwe: words.cwe,
      severity: words.severity,
      severityReasons: [words.reason, NOT_SEEN],
      confidence: words.confidence,
      location: { kind: "file", value: handler.file, line: handler.line },
      description: [words.what(handler), NOT_SEEN].join("\n\n"),
      remediation: words.fix,
      references: words.references,
      evidence: { kind: "code", path: handler.file, startLine: handler.line, snippet: handler.snippet, flaggedLine: handler.line },
    };
  });
}

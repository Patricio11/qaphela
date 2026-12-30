import type { Alarm } from "./score";

/**
 * What the scans of Juice Shop reported beside the answer key, judged against its source on 2026-12-30, after
 * the first scans, by the AI assistant that wrote the key. It judged in groups (of the values in tests it opened one in
 * four), and no person has checked it yet. The key itself (juice-shop.ts) was not changed. The published challenges are not everything that is
 * wrong with the shop, so a report that is not on the key is not yet a false alarm.
 */
export type Verdict = "right" | "test-data" | "repeat" | "no-weakness" | "wrong" | "open";

export const VERDICTS: Record<Verdict, string> = {
  right: "Right, and not on the list",
  "test-data": "Made-up values in the project's own tests",
  repeat: "The same thing again in example files that never run",
  "no-weakness": "True, but no weakness",
  wrong: "Wrong",
  open: "Not judged one by one",
};

interface Judged {
  key: RegExp;
  verdict: Verdict;
  why: string;
}

/** The first that fits counts. The key of an alarm is its first rule and its place without a query. */
export const JUDGED: Judged[] = [
  { key: /^session:lifetime /, verdict: "right", why: "The token has no end date. The source asks for six hours, but jsonwebtoken 0.4.0 does not know that setting." },
  { key: /^(headers:csp|zap:(10021|10098|10055-13|2)|nuclei:http-missing-security-headers) /, verdict: "right", why: "The answers show it. Small things, and one of them is said twice." },
  { key: /^zap:3-1 \/socket\.io/, verdict: "wrong", why: "The number in the address belongs to the connection of socket.io and signs nobody in." },
  { key: /^nuclei:(addeventlistener-detect|x-recruiting-header|security-txt|robots-txt|robots-txt-endpoint|owasp-juice-shop-detect) /, verdict: "no-weakness", why: "It says what is there. Nothing has to be repaired." },
  { key: /^gitleaks:\S+ (test\/|.*\.spec\.ts:)/, verdict: "test-data", why: "Sample tokens and passwords of tests. Some are the passwords of the shop's made-up users." },
  { key: /^gitleaks:\S+ (frontend\/src\/app\/faucet\/|frontend\/src\/app\/manage-passkeys\/)/, verdict: "wrong", why: "A public address on a blockchain, and the public numbers of kinds of passkeys." },
  { key: /^gitleaks:\S+ (data\/static\/users\.yml|routes\/login\.ts):/, verdict: "right", why: "Passwords and a key of a second factor of users that the shop creates." },
  { key: /^opengrep:js-html-from-request routes\/chat\.ts:/, verdict: "wrong", why: "The answer is a stream of events (text/event-stream), and no page." },
  { key: /^opengrep:js-file-from-request routes\/vulnCode(Fixes|Snippet)\.ts:/, verdict: "wrong", why: "The name is compared with a list of known names before the file is read." },
  { key: /^trivy:\S+ data\/static\/codefixes\//, verdict: "repeat", why: "Teaching copies of one Terraform file." },
  { key: /^trivy:\S+ (infrastructure\/|terraform\/|test\/smoke\/)?(terraform\/)?(\w+\.tf|Dockerfile)(:\d+)?$/, verdict: "right", why: "The files have these settings. Many are advice, and the Terraform files stand in the source twice." },
];

/** Advisories about packages are taken from public lists by version. Whether the shop is open to each one was not looked at. */
export const verdictOf = (alarm: Alarm): Verdict => (alarm.category === "deps" ? "open" : (JUDGED.find((one) => one.key.test(alarm.key))?.verdict ?? "open"));

import type { RecoveryCheck, RecoveryFacts } from "@/scanner-images/egress-proxy/recovery-rules";
import { fingerprint } from "./fingerprint";
import type { ObservationDraft, Severity } from "./types";

/** What the recovery check found, as findings. Pure. The facts hold no token, no password and no message, so neither does anything here. */

interface Kind {
  title: string;
  severity: Severity;
  cwe: string;
  at: "request" | "reset";
  why: string;
  fix: string;
}

const KINDS: Record<RecoveryCheck, Kind> = {
  "made-up": {
    title: "A made-up token resets a password",
    severity: "critical",
    cwe: "CWE-640",
    at: "reset",
    why: "Whoever knows an account's address can set its password and sign in as it.",
    fix: "Accept a reset only with a token that the server made, stored for that account, and has not used or let expire. Compare it on the server, and refuse when there is none.",
  },
  reuse: {
    title: "A password reset token works more than once",
    severity: "high",
    cwe: "CWE-640",
    at: "reset",
    why: "Whoever finds an old message, or the link in a browser's history, can take the account over.",
    fix: "Delete the token in the same transaction that sets the password.",
  },
  older: {
    title: "Older reset tokens still work after the password was reset",
    severity: "medium",
    cwe: "CWE-640",
    at: "reset",
    why: "A person who resets a password to keep somebody out does not keep them out while an older link still works.",
    fix: "When a password is set, delete every outstanding reset token of that account.",
  },
  sessions: {
    title: "Sessions stay open after a password reset",
    severity: "medium",
    cwe: "CWE-613",
    at: "reset",
    why: "Whoever was already signed in to the account stays signed in, which is what a reset is most often meant to end.",
    fix: "When a password is reset, end every session of the account on the server. For signed tokens, keep a version or a time on the account and refuse tokens from before it.",
  },
  "link-host": {
    title: "The reset link can be made to lead to another site",
    severity: "high",
    cwe: "CWE-640",
    at: "request",
    why: "An attacker asks for a reset of somebody's account and names a site of their own. The real message then carries the token to that site when the link is opened.",
    fix: "Build the link from an address in the server's own settings, never from the Host header or a forwarded header of the request.",
  },
  answer: {
    title: "The answer to a reset request holds the token",
    severity: "critical",
    cwe: "CWE-640",
    at: "request",
    why: "Whoever asks for a reset gets the token at once, without any access to the mailbox, and can take the account over.",
    fix: "Send the token only to the account's own address. Answer every request with the same short sentence.",
  },
  accounts: {
    title: "A reset request tells which accounts exist",
    severity: "low",
    cwe: "CWE-204",
    at: "request",
    why: "Addresses can be tried one by one to find out who has an account here.",
    fix: "Answer with the same status and the same words whether the account exists or not, and send the message in the background.",
  },
  "other-account": {
    title: "A reset token of one account works for another",
    severity: "critical",
    cwe: "CWE-640",
    at: "reset",
    why: "Anybody with an account asks for a reset of their own, and uses that token to set somebody else's password.",
    fix: "Find the account by the token, on the server, and never by a name or an address in the request.",
  },
  lifetime: {
    title: "A reset token lives longer than it is meant to",
    severity: "medium",
    cwe: "CWE-613",
    at: "reset",
    why: "The longer a link that was never used stays good, the more often an old mailbox or a backup is enough to take the account over.",
    fix: "Store when the token ends, and refuse it on the server after that. An hour or less is usual.",
  },
  guessing: {
    title: "A reset code can be tried without a limit",
    severity: "high",
    cwe: "CWE-307",
    at: "reset",
    why: "A short code has few values. Without a limit a program tries them all and sets the password.",
    fix: "Count wrong attempts for each account and throw the code away after about five. Limit how often a new one can be asked for, or send a long random token instead.",
  },
};

const REFERENCE = "https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html";

export function recoveryDrafts(facts: RecoveryFacts, at: { origin: string; requestPath: string; resetPath: string }): ObservationDraft[] {
  return facts.results
    .filter((one) => one.outcome === "weak")
    .map(({ check, detail }): ObservationDraft => {
      const kind = KINDS[check];
      const path = kind.at === "request" ? at.requestPath : at.resetPath;
      return {
        tool: "recovery",
        ruleId: `recovery:${check}`,
        toolSeverity: null,
        fingerprint: fingerprint({ kind: "url", category: "auth", ruleFamily: `recovery-${check}`, url: path.replace("{token}", "0"), method: "POST" }),
        title: kind.title,
        category: "auth",
        cwe: kind.cwe,
        location: { kind: "url", value: at.origin + path.replace("{token}", "token"), method: "POST" },
        severity: kind.severity,
        severityReasons: [kind.why],
        confidence: "high",
        verification: "verified",
        description: `${detail} It was tested with throwaway accounts and a local test mailbox.`,
        remediation: kind.fix,
        references: [REFERENCE],
        evidence: { kind: "text", text: `${detail}\n\n(The tokens, the passwords and the messages were not kept.)` },
      };
    });
}

/**
 * The vocabulary of the engine. Pure types and constants: no database, no network, no clock.
 * The database schema and the screens both import from here so the words never drift.
 */

export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CATEGORIES = [
  "injection",
  "xss",
  "access_control",
  "auth",
  "ssrf",
  "config",
  "headers",
  "tls",
  "deps",
  "secrets",
  "info_leak",
  "network",
  "other",
] as const;
export type Category = (typeof CATEGORIES)[number];

export const CONFIDENCES = ["low", "medium", "high"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const VERIFICATIONS = ["unverified", "verified", "refuted"] as const;
export type Verification = (typeof VERIFICATIONS)[number];

export const FINDING_STATUSES = ["new", "triaged", "confirmed", "false_positive", "accepted", "fixed"] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const SCAN_STATUSES = ["queued", "running", "done", "failed", "cancelled"] as const;
export type ScanStatus = (typeof SCAN_STATUSES)[number];

export const STEP_STATUSES = ["queued", "running", "done", "failed", "skipped"] as const;
export type StepStatus = (typeof STEP_STATUSES)[number];

/** `retest`: one finding's checks run again, without a whole scan (`lib/engine/retest.ts`). */
export const SCAN_KINDS = ["scan", "selftest", "retest"] as const;
export type ScanKind = (typeof SCAN_KINDS)[number];

export const PROFILES = ["recon", "standard", "deep"] as const;
export type Profile = (typeof PROFILES)[number];

/** How an identity signs in. `header` is a fixed header such as a bearer token; `cookie` is a session a person copied. */
export const IDENTITY_KINDS = ["form", "json", "browser", "header", "cookie"] as const;
export type IdentityKind = (typeof IDENTITY_KINDS)[number];

/**
 * `leads_to`: what the first finding gives is what the second needs (`lib/engine/paths.ts`).
 * `fixed_together`: two weaknesses of one piece of code, repaired in one visit (`lib/engine/fixed-together.ts`). Neither goes behind the other.
 */
// "grouped": a person accepted that two findings are shown as one. No scan makes or removes it.
export const LINK_KINDS = ["correlates", "confirms", "duplicates", "fixed_together", "leads_to", "grouped"] as const;
export type LinkKind = (typeof LINK_KINDS)[number];

/**
 * How sure a link of an attack path is. `proven`: a check showed what the first finding gives being used
 * in the second. `supported`: both findings are verified, the join is not. `unproven`: the rest.
 */
export const LINK_STATES = ["proven", "supported", "unproven"] as const;
export type LinkState = (typeof LINK_STATES)[number];

/** What an attacker can hold. Only what a check can compare exactly is in the list. */
export const FACT_KINDS = ["identifier", "script", "session", "role", "source", "address"] as const;
export type FactKind = (typeof FACT_KINDS)[number];

/** One thing a finding gives an attacker, or needs from one. */
export interface Fact {
  kind: FactKind;
  /** The thing itself, as it was seen. Two facts are about the same thing only when this is the same. */
  value: string;
  /** What it names, in a word of the address: "vehicle". For the sentence only. */
  of?: string;
}

/** What an observation declares for attack paths. Who held or used it is the observation's own reader. */
export interface Facts {
  gives?: Fact[];
  needs?: Fact[];
  /**
   * What a second method saw the gain of this finding used for, in the same scan: the browser that
   * ran the script of a finding read these cookies. A link to a finding that gives one of them is proven.
   */
  shown?: Fact[];
}

export const SITE_MAP_KINDS = ["page", "api", "form", "script", "asset", "other"] as const;
export type SiteMapKind = (typeof SITE_MAP_KINDS)[number];

/** One line of the site map: a URL a scan discovered or requested, in scope. */
export interface SiteMapEntry {
  method: string;
  url: string;
  kind: SiteMapKind;
  source: string;
  statusCode: number | null;
  params: string[];
  /** The identity whose request the status comes from. Null or absent: nobody was signed in. */
  identity?: string | null;
}

export type FindingLocation =
  | { kind: "url"; value: string; method?: string; param?: string }
  | { kind: "file"; value: string; line?: number }
  /** `image`: the container image it was found in, without tag or digest. Absent: the package is one of the source. */
  | { kind: "package"; value: string; ecosystem?: string; image?: string }
  | { kind: "host"; value: string; port?: number; protocol?: string };

/** What a tool showed as proof. Secrets are redacted before this is built (Rule 9). */
export type Evidence =
  | { kind: "http"; request: string; response: string; highlight?: string }
  | { kind: "code"; path: string; startLine: number; snippet: string; flaggedLine?: number }
  | { kind: "package"; name: string; version: string; fixedVersion?: string; advisory?: string }
  | { kind: "text"; text: string };

/** Whether the source itself names a package: by its imports, not by what it calls. */
export interface ImportedUse {
  state: "imported" | "not-imported";
  /** The first few files that import it, relative to the source folder. */
  files: string[];
  /** How many files import it. */
  fileCount: number;
}

/** What a finding rests on when no check saw the flaw itself. */
export type RestsOn = "version";

/** What EPSS, the Exploit Prediction Scoring System of FIRST, says of a CVE on one day. */
export interface Epss {
  cve: string;
  /** The probability, 0 to 1, that the flaw is used in an attack in the 30 days after `date`. */
  score: number;
  /** The share of all scored CVEs, 0 to 1, that have this score or a lower one. */
  percentile: number;
  /** The day of the scores, `2026-12-18`. */
  date: string;
}

/** An entry of CISA's catalogue of Known Exploited Vulnerabilities, as far as a finding shows it. The words are CISA's. */
export interface KnownExploited {
  cve: string;
  name: string;
  /** The vendor and the product, as the catalogue names them. */
  product: string;
  /** The day it was added, `2021-12-10`. */
  added: string;
  /** What CISA tells United States agencies to do about it. */
  action: string;
  /** The day by which those agencies had to. */
  due?: string;
  /** True when CISA knows of its use in ransomware campaigns. */
  ransomware: boolean;
}

/** One sentence of the AI layer, and the evidence it rests on: `F` for the stored words of the finding, `E1`, `E2` for its pieces of evidence. Never without one (Rule 5). */
export type AiSentence = { text: string; evidence: string[] };

/** What a model proposed about the open findings of one target. Kept beside the target and nowhere else. */
export type AiReview = {
  first: { id: string; why: string }[];
  groups: { ids: string[]; why: string; accepted: boolean }[];
  /** How many open findings the model was shown, and how many there were. */
  shown: number;
  open: number;
  provider: string;
  model: string;
  generatedAt: string;
};

/**
 * What the AI layer wrote about a finding (ROADMAP.md, Phase 7). A suggestion beside what the tools said: it changes
 * no severity, no status and no word of the finding. `readAt`: when a person said that they read it. Until then it is marked "AI".
 */
export type AiNote = {
  explanation?: string;
  suggestedSeverity?: Severity;
  suggestedFix?: string;
  /** What it is, in plain words. */
  explained?: AiSentence[];
  /** How to see it again, with a request that only reads. */
  reproduce?: AiSentence[];
  /** A draft of a fix, for a person to read and apply. */
  fix?: AiSentence[];
  /** Another severity than the rating gave, with the reasons. Null: it suggests none. */
  severity?: { suggested: Severity; why: AiSentence[] } | null;
  /** For a finding of the source: whether the model reads the lines around it as reachable. A suggestion. */
  reachability?: { verdict: "reachable" | "cleaned" | "unclear"; why: AiSentence[] } | null;
  /** How a person could find out whether it is real. Never run by the platform. */
  check?: AiSentence[];
  /** A draft diff of the lines of the source that were read. Never applied by the platform. */
  patch?: { diff: string; evidence: string[] } | null;
  /** True when it drafted a diff that does not fit the lines it was given. The diff was not kept. */
  patchLeft?: boolean;
  /** The evidence as it was numbered for the model: which tool rule each number is. */
  evidence?: { id: string; tool: string; ruleId: string }[];
  provider?: string;
  model: string;
  generatedAt: string;
  readAt?: string | null;
};

/**
 * What a normaliser produces from one tool result: everything needed to find or create the
 * finding, plus this tool's own evidence. The orchestrator stores it; the engine never does.
 */
export interface ObservationDraft {
  tool: string;
  ruleId: string;
  toolSeverity: string | null;
  fingerprint: string;
  title: string;
  category: Category;
  cwe: string | null;
  severity: Severity;
  /** Why the severity is what it is. Shown on the finding. */
  severityReasons: string[];
  confidence: Confidence;
  location: FindingLocation;
  description: string;
  remediation: string;
  references: string[];
  /** Only when the tool or an advisory supplies it. Never worked out here. */
  cvssVector?: string;
  evidence: Evidence;
  /** Set only by a check that proved it with a control. Absent: unverified. */
  verification?: Verification;
  /** The label of who saw it, for a step that asks as several people. Null: nobody was signed in. */
  seenAs?: string | null;
  /** The CVE numbers this is about, where the tool names them. */
  cves?: string[];
  /** Set by the scan, never by a normaliser: the catalogue's entry, or null when it was looked up and is not there. Absent: not looked up. */
  knownExploited?: KnownExploited | null;
  /** Set by the scan, never by a normaliser: the EPSS score of its CVE, or null when it was looked up and has none. Absent: not looked up. */
  epss?: Epss | null;
  /** For a finding of a package: whether the source imports it. Absent: it could not be told, or was not looked at. */
  imported?: ImportedUse;
  /**
   * Set by a normaliser when nothing showed the flaw itself: "version" means that the finding rests only on a
   * version number the target named. What is known of its CVEs is then shown and raises no severity.
   */
  restsOn?: RestsOn;
  /** What it gives an attacker and what it needs from one, as the check saw it. Absent: it declares nothing. */
  facts?: Facts;
}

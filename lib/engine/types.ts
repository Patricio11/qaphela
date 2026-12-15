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

export const SCAN_KINDS = ["scan", "selftest"] as const;
export type ScanKind = (typeof SCAN_KINDS)[number];

export const PROFILES = ["recon", "standard", "deep"] as const;
export type Profile = (typeof PROFILES)[number];

/** How an identity signs in. `header` is a fixed header such as a bearer token; `cookie` is a session a person copied. */
export const IDENTITY_KINDS = ["form", "json", "browser", "header", "cookie"] as const;
export type IdentityKind = (typeof IDENTITY_KINDS)[number];

export const LINK_KINDS = ["correlates", "confirms", "duplicates"] as const;
export type LinkKind = (typeof LINK_KINDS)[number];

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
  | { kind: "package"; value: string; ecosystem?: string }
  | { kind: "host"; value: string; port?: number; protocol?: string };

/** What a tool showed as proof. Secrets are redacted before this is built (Rule 9). */
export type Evidence =
  | { kind: "http"; request: string; response: string; highlight?: string }
  | { kind: "code"; path: string; startLine: number; snippet: string; flaggedLine?: number }
  | { kind: "package"; name: string; version: string; fixedVersion?: string; advisory?: string }
  | { kind: "text"; text: string };

export type AiNote = {
  explanation?: string;
  suggestedSeverity?: Severity;
  suggestedFix?: string;
  model: string;
  generatedAt: string;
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
}

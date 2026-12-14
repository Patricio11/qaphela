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

export const LINK_KINDS = ["correlates", "confirms", "duplicates"] as const;
export type LinkKind = (typeof LINK_KINDS)[number];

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

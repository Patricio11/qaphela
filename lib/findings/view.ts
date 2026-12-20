import type { ReachMark } from "@/lib/engine/impact";
import type { Category, Confidence, Evidence, FindingLocation, FindingStatus, ImportedUse, KnownExploited, Severity, Verification } from "@/lib/engine/types";

/** A finding as the list shows it: plain JSON, with the latest evidence each tool gave. */
export interface FindingView {
  id: string;
  title: string;
  category: Category;
  cwe: string | null;
  severity: Severity;
  severityReasons: string[];
  confidence: Confidence;
  verification: Verification;
  location: FindingLocation;
  description: string;
  remediation: string;
  references: string[];
  status: FindingStatus;
  /** Its entry in CISA's catalogue of known exploited vulnerabilities, or null. */
  knownExploited: KnownExploited | null;
  /** For a package: whether the source imports it. Null: not known. */
  imported: ImportedUse | null;
  targetName: string;
  /** True when the scan being shown is the first that saw it. Null outside a scan page. */
  isNew: boolean | null;
  /** The other tools that reported the same weakness in a finding of their own, which stands behind this one. */
  alsoReportedBy: string[];
  /** `identity`: the label of the identity the tool was signed in as, or null. */
  evidence: { tool: string; ruleId: string; evidence: Evidence; identity: string | null }[];
  /** The routes that a person labelled and that it is at or leads to (`lib/engine/impact.ts`). Absent: the list does not show them. */
  reaches?: ReachMark[];
}

/** The explorer's filter bar, as it arrives in the URL. Every field is optional and untrusted. */
export interface FindingFilters {
  severity?: string;
  category?: string;
  /** A finding status, or "open" for new, triaged and confirmed together. */
  status?: string;
  tool?: string;
  targetId?: string;
  /** A kind of label, or "any": only the findings that are at such a route or lead to one. */
  label?: string;
  q?: string;
  sort?: string;
}

export const FINDING_SORTS = [
  { value: "severity", label: "Known to be exploited, then highest severity" },
  { value: "newest", label: "First seen, newest" },
  { value: "updated", label: "Last seen, newest" },
  { value: "title", label: "Title, A to Z" },
] as const;

/** A status change to one of these hides the finding from the open counts, so it needs a reason (Rule 6). */
export const NOTE_REQUIRED: FindingStatus[] = ["false_positive", "accepted"];

/** Where it is, as one mono line: `GET http://localhost:3000/ [server]`, `src/a.ts:12`, `lodash`, `db:5432/tcp`. */
export function locationText(location: FindingLocation): string {
  switch (location.kind) {
    case "url":
      return `${location.method ?? "GET"} ${location.value}${location.param ? ` [${location.param}]` : ""}`;
    case "file":
      return location.line ? `${location.value}:${location.line}` : location.value;
    case "package":
      return location.ecosystem ? `${location.value} (${location.ecosystem})` : location.value;
    case "host":
      return `${location.value}${location.port ? `:${location.port}` : ""}${location.protocol ? `/${location.protocol}` : ""}`;
  }
}

export const STATUS_WORD: Record<FindingStatus, string> = {
  new: "New",
  triaged: "Triaged",
  confirmed: "Confirmed",
  false_positive: "False positive",
  accepted: "Accepted",
  fixed: "Fixed",
};

export const CATEGORY_WORD: Record<Category, string> = {
  injection: "Injection",
  xss: "XSS",
  access_control: "Access control",
  auth: "Authentication",
  ssrf: "SSRF",
  config: "Configuration",
  headers: "Headers",
  tls: "Transport",
  deps: "Dependencies",
  secrets: "Secrets",
  info_leak: "Information leak",
  network: "Network",
  other: "Other",
};

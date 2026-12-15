import type { Category, Confidence, Evidence, FindingLocation, FindingStatus, Severity, Verification } from "@/lib/engine/types";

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
  targetName: string;
  /** True when the scan being shown is the first that saw it. Null outside a scan page. */
  isNew: boolean | null;
  evidence: { tool: string; ruleId: string; evidence: Evidence }[];
}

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

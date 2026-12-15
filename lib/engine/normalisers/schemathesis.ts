import type { SchemathesisReport } from "@/lib/runners/schemathesis";
import { fingerprint } from "../fingerprint";
import { redactSecrets } from "../redact";
import type { Category, ObservationDraft, Severity } from "../types";

/**
 * schemathesis failures to observations. Pure: no clock, no database, no network.
 *
 * schemathesis calls any 5xx "critical". Here a server error from generated input is Low: it shows
 * the input was not validated and the error was not handled, which is worth fixing, but on its own
 * it proves no way in. Responses that only disagree with the specification are Info.
 */

const TOOL = "schemathesis";

interface Rule {
  title: string;
  severity: Severity;
  category: Category;
  cwe: string | null;
  reason: string;
  fix: string;
}

const RULES: Record<string, Rule> = {
  ST101: {
    title: "The API answers generated input with a server error",
    severity: "low",
    category: "other",
    cwe: null,
    reason:
      "Low: an unhandled error shows this input is not validated, and the error text can leak internals. It is not proof of an exploitable flaw, so it is not rated higher until a verifier confirms one (Phase 5).",
    fix: "Validate the parameter against the limits the specification states before using it, and return a 4xx response with a plain message when it is out of range. Do not send stack traces to the client.",
  },
  ST102: {
    title: "The API returns a response that does not match its specification",
    severity: "info",
    category: "other",
    cwe: null,
    reason: "Info: the response body disagrees with the documented schema. A client built from the specification may break, but nothing is exposed.",
    fix: "Bring the response and the specification into agreement: fix whichever of the two is wrong.",
  },
  ST103: {
    title: "The API returns a status code its specification does not document",
    severity: "info",
    category: "other",
    cwe: null,
    reason: "Info: the specification is incomplete or the handler takes a path nobody planned for. Nothing is exposed by this alone.",
    fix: "Document the status code in the specification, or change the handler so it only returns the documented ones.",
  },
  ST104: {
    title: "The API returns a content type its specification does not document",
    severity: "info",
    category: "other",
    cwe: null,
    reason: "Info: the response content type disagrees with the specification.",
    fix: "Return the documented content type, or document the one that is returned.",
  },
};

const fallback = (code: string, title: string | undefined): Rule => ({
  title: title ? `API check failed: ${title}` : `API check ${code} failed`,
  severity: "info",
  category: "other",
  cwe: null,
  reason: "Info: schemathesis reported a mismatch between the API and its specification that Qaphela has no rubric for yet.",
  fix: "Read the failure below and bring the API and its specification into agreement.",
});

export function normaliseSchemathesis(report: SchemathesisReport, origin: string): ObservationDraft[] {
  const drafts: ObservationDraft[] = [];
  for (const failure of report.failures) {
    const space = failure.operation.indexOf(" ");
    const method = space > 0 ? failure.operation.slice(0, space).toUpperCase() : "GET";
    const path = space > 0 ? failure.operation.slice(space + 1) : failure.operation;
    const url = `${origin.replace(/\/$/, "")}${path.startsWith("/") ? path : `/${path}`}`;
    const reproduce = /curl -X [A-Z]+ (\S+)/.exec(failure.detail)?.[1];

    for (const code of failure.codes) {
      const rule = RULES[code] ?? fallback(code, report.titles[code]);
      drafts.push({
        tool: TOOL,
        ruleId: `schemathesis:${code}`,
        toolSeverity: null,
        fingerprint: fingerprint({ kind: "url", category: rule.category, ruleFamily: `schemathesis:${code}`, url: path, method }),
        title: rule.title,
        category: rule.category,
        cwe: rule.cwe,
        severity: rule.severity,
        severityReasons: [rule.reason],
        confidence: "high",
        location: { kind: "url", value: url, method },
        description: redactSecrets(
          `schemathesis generated requests for \`${failure.operation}\` from the OpenAPI specification and check ${code}${report.titles[code] ? ` (${report.titles[code]})` : ""} failed.${reproduce ? ` It can be reproduced with a ${method} request to ${reproduce}.` : ""}`,
        ),
        remediation: rule.fix,
        references: ["https://schemathesis.readthedocs.io/"],
        evidence: { kind: "text", text: redactSecrets(failure.detail.slice(0, 3000)) },
      });
    }
  }
  return drafts;
}

import { routeTemplate } from "./fingerprint";
import { serverOf } from "./same-weakness";
import type { FindingLocation } from "./types";

/**
 * Findings that are different weaknesses of one piece of code, so that one visit to that code repairs them. Pure.
 *
 * This is not "the same weakness" (`same-weakness.ts`): there two tools say one thing, and one finding goes
 * behind the other. Here each finding is a weakness of its own, with its own proof and its own repair, and
 * each stays in the list. What joins them is where the repair is made: a message that is not verified, one
 * that is believed when it is old and one that is taken twice are three faults of the one handler that takes
 * the provider's messages.
 *
 * Nothing is worked out from titles or from addresses that look alike. A pair is joined only when both rules
 * stand in one line of the table below, which a person wrote, when both are at the same place as that line
 * asks, and when the same scan saw both last. A rule that is not in the table is joined to nothing. No
 * severity moves, and it is no attack path: nothing here says that one finding leads to the other.
 */

interface Line {
  /** A short name, for the tests. */
  code: string;
  /** What the findings share, in words that follow "Both are in". */
  label: string;
  /** Why they are repaired together, as a sentence. */
  why: string;
  rules: string[];
  /**
   * What must be equal:
   *   address  the server, the route of the address and the method
   *   server   the server alone: the code is shared by several addresses of it
   */
  same: "address" | "server";
}

export const TOGETHER: readonly Line[] = [
  {
    code: "provider-message",
    label: "the handler that takes the messages of the payment provider",
    why: "Verify the signature, then the age of the message, then whether its id was handled before, in that order and in that one handler, and compare the amount with what the order owed before the order is marked as paid.",
    same: "address",
    rules: ["payment-callback:signature", "payment-callback:replay", "payment-callback:idempotency", "payment-amount:unchecked"],
  },
  {
    code: "refund",
    label: "the code that refunds an order",
    why: "Check that the order belongs to the account that asks, and record the refund and credit the wallet in one step that only one request can win. While either is missing, a refund can still be taken by the wrong account or more than once.",
    same: "address",
    rules: ["payment-race:refund", "payment-whose:other-refund"],
  },
  {
    code: "whose-order",
    label: "the check of whose order it is, which every order endpoint needs",
    why: "Put the check in one place that every order endpoint goes through, so that reading, cancelling and refunding all ask whether the order belongs to the signed-in account.",
    same: "server",
    rules: ["payment-whose:other-read", "payment-whose:other-cancel", "payment-whose:other-refund"],
  },
];

/** What is needed of a finding: the rules that reported it, where it is, and the scan that saw it last. */
export interface Placed {
  id: string;
  location: FindingLocation;
  rules: readonly string[];
  lastSeenScanId: string;
}

export interface Together {
  findingId: string;
  otherId: string;
  code: string;
  /** For the page: what both are in, and why one visit repairs them. */
  about: string;
}

function partOf(line: Line, location: FindingLocation): string | null {
  const server = serverOf(location);
  if (server === null || location.kind !== "url") return null;
  if (line.same === "server") return server;
  try {
    return `${server} ${(location.method ?? "GET").toUpperCase()} ${routeTemplate(new URL(location.value).pathname)}`;
  } catch {
    return null;
  }
}

/**
 * Which findings are repaired together. Each pair is given both ways, so that either finding names the other.
 * Two findings that the same scan did not both see last are not joined: one of them may be repaired already.
 */
export function fixedTogether(findings: readonly Placed[]): Together[] {
  const out = new Map<string, Together>();
  for (const line of TOGETHER) {
    const groups = new Map<string, Placed[]>();
    for (const finding of findings) {
      if (!finding.rules.some((rule) => line.rules.includes(rule))) continue;
      const part = partOf(line, finding.location);
      if (part === null) continue;
      const key = `${part}\n${finding.lastSeenScanId}`;
      groups.set(key, [...(groups.get(key) ?? []), finding]);
    }
    for (const members of groups.values()) {
      for (const one of members) {
        for (const other of members) {
          // The first line that joins a pair says why. A finding of two rules of one line is not joined to itself.
          if (one.id === other.id || out.has(`${one.id} ${other.id}`)) continue;
          out.set(`${one.id} ${other.id}`, { findingId: one.id, otherId: other.id, code: line.code, about: `Both are in ${line.label}. ${line.why}` });
        }
      }
    }
  }
  return [...out.values()].sort((a, b) => a.findingId.localeCompare(b.findingId) || a.otherId.localeCompare(b.otherId));
}

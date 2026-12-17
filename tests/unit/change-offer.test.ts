import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { OfferedTests } from "@/components/targets/scan-button";
import { type ChangeOffer, templateWords } from "@/lib/containment/check";
import type { ChangeTemplate } from "@/lib/runners/nuclei-reviewed";

vi.mock("@/app/(app)/scans/actions", () => ({ startScanAction: async () => ({ ok: false, error: "" }) }));

/** What a person is told before they approve a template that changes the target (Phase 3F, steps 5 and 6). */

const additive: ChangeTemplate = { id: "adds", path: "/a.yaml", sha256: "a".repeat(64), standard: true, posts: false, class: "additive", reason: "Writes a harmless text", reviewer: "A Person", date: "2026-12-17", leaves: "A text file in /tmp" };
const modifying: ChangeTemplate = { ...additive, id: "changes", class: "state-modifying", reason: "Writes over a file of the product", leaves: "Overwrites config_application.txt" };
const tests: ChangeOffer["tests"] = [additive, modifying].map((one) => ({ name: `nuclei template ${one.id}`, ...templateWords(one) }));

describe("the offer", () => {
  it("says of one that changes what is there what that is, and that it is not undone", () => {
    expect(templateWords(modifying)).toEqual({
      what: "Uses the flaw it looks for, and so changes or deletes something that is already on a target that has it. A Person reviewed it on 2026-12-17: Writes over a file of the product.",
      modifies: "Overwrites config_application.txt.",
      leaves: "Qaphela does not revert this automatically. You have to put back what was there yourself.",
    });
    expect(JSON.stringify(templateWords(modifying))).not.toMatch(/makes something new|It leaves/);
  });
  it("says of one that only adds what it leaves", () => {
    expect(templateWords(additive)).toEqual({ what: expect.stringContaining("makes something new"), leaves: "It leaves: A text file in /tmp. Qaphela does not remove it." });
  });
  it("is shown in two lists, and the one that changes what is there comes first", () => {
    const html = renderToStaticMarkup(createElement(OfferedTests, { tests }));
    const [first = "", second = ""] = html.split(/(?=<ul aria-label="Tests that change something")/);
    expect(first).toContain('aria-label="Tests that change or delete what is already there"');
    for (const text of ["nuclei template changes", "What it does:", "What it changes or deletes:", "Overwrites config_application.txt.", "Qaphela does not revert this automatically."]) expect(first, text).toContain(text);
    expect(first).not.toContain("nuclei template adds");
    expect(second).toContain("nuclei template adds");
    expect(second).not.toContain("nuclei template changes");
    // With none of a kind its heading is not there either.
    expect(renderToStaticMarkup(createElement(OfferedTests, { tests: tests.slice(0, 1) }))).not.toContain("already there");
  });
});

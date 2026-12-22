import { describe, expect, it } from "vitest";
import { refusedSentence } from "@/lib/scan/tools/httpx";

describe("the first probe, when the proxy kept it back", () => {
  it("says that the proxy refused and why, and not that the target is down", () => {
    const said = refusedSentence("https://shop.test/", "its source changes something there");
    expect(said).toContain("The proxy did not open https://shop.test/: its source changes something there.");
    expect(said).toContain("The target was not asked");
    expect(said).not.toContain("did not answer");
  });

  it("stands without a reason too", () => {
    expect(refusedSentence("https://shop.test/", undefined)).toContain("The proxy did not open https://shop.test/. The target");
  });
});

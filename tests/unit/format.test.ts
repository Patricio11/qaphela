import { describe, expect, it } from "vitest";
import { fixedClock } from "@/lib/clock";
import { formatBytes, formatCount, formatDuration, formatUtc, shortDigest } from "@/lib/format";

describe("format", () => {
  it("durations", () => {
    expect(formatDuration(0)).toBe("0ms");
    expect(formatDuration(840)).toBe("840ms");
    expect(formatDuration(1500)).toBe("1.5s");
    expect(formatDuration(61_000)).toBe("1m 01s");
    expect(formatDuration(3_725_000)).toBe("1h 02m");
    expect(formatDuration(-5)).toBe("0s");
  });
  it("counts, sizes, digests", () => {
    expect(formatCount(1234567)).toBe("1,234,567");
    expect(formatCount(12)).toBe("12");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(250 * 1024 * 1024)).toBe("250 MB");
    expect(shortDigest("sha256:4458ef60897c6abd1d93")).toBe("4458ef60897c");
  });
  it("timestamps are UTC and do not depend on the machine", () => {
    expect(formatUtc(new Date("2026-12-15T09:04:59Z"))).toBe("2026-12-15 09:04 UTC");
  });
});

describe("clock", () => {
  it("a fixed clock only moves when told to", () => {
    const clock = fixedClock("2026-12-15T00:00:00Z");
    expect(clock.now().toISOString()).toBe("2026-12-15T00:00:00.000Z");
    clock.advance(1500);
    expect(clock.now().toISOString()).toBe("2026-12-15T00:00:01.500Z");
  });
});

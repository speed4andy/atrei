import { describe, expect, it } from "vitest";

import { formatDateTime, localInputToIso, parseList, parsePorts, truncateList } from "./format";

describe("parseList", () => {
  it("splits on newlines and commas, trims and dedupes case-insensitively", () => {
    expect(parseList("Example.com\n*.lab.test, example.com,  , 10.0.0.1/24")).toEqual([
      "Example.com",
      "*.lab.test",
      "10.0.0.1/24",
    ]);
  });
});

describe("parsePorts", () => {
  it("parses, dedupes and sorts valid ports", () => {
    expect(parsePorts("443, 80 443")).toBeNull();
    expect(parsePorts("443, 80\n443")).toEqual([80, 443]);
    expect(parsePorts("")).toEqual([]);
  });

  it("rejects invalid or out-of-range ports", () => {
    expect(parsePorts("0")).toBeNull();
    expect(parsePorts("65536")).toBeNull();
    expect(parsePorts("80, http")).toBeNull();
    expect(parsePorts("80.5")).toBeNull();
  });
});

describe("date helpers", () => {
  it("converts datetime-local values to ISO strings", () => {
    const iso = localInputToIso("2030-01-02T03:04");
    expect(iso).toMatch(/^2030-01-0[12]T\d{2}:04:00\.000Z$/);
    expect(localInputToIso("")).toBe("");
    expect(localInputToIso("garbage")).toBe("");
  });

  it("formats UTC API timestamps in the requested locale", () => {
    const formatted = formatDateTime("2030-01-02T03:04:05Z", "en");
    expect(formatted).toContain("2030");
    expect(formatDateTime("not-a-date", "en")).toBe("not-a-date");
  });
});

describe("truncateList", () => {
  it("returns the visible prefix and remaining count", () => {
    expect(truncateList(["a", "b", "c", "d"], 2)).toEqual({ visible: ["a", "b"], more: 2 });
    expect(truncateList(["a"], 3)).toEqual({ visible: ["a"], more: 0 });
  });
});

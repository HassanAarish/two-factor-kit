import { describe, expect, test } from "vitest";
import { findBackupCode, generateBackupCode, hashBackupCode, newSalt, normalizeBackupCode } from "../src/backup-codes.js";

describe("backup codes", () => {
  test("look like 7KQ2-M9XD-4TPB, without I, L, O or U", () => {
    for (let i = 0; i < 200; i++) expect(generateBackupCode()).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
  });

  test("are different every time", () => {
    const codes = new Set(Array.from({ length: 1000 }, generateBackupCode));
    expect(codes.size).toBe(1000);
  });

  test("normalizing ignores case, spaces and dashes, and maps O to 0 and I/L to 1", () => {
    expect(normalizeBackupCode(" 7kq2 m9xd-4tpb ")).toBe("7KQ2M9XD4TPB");
    expect(normalizeBackupCode("OIL0-0000-0000")).toBe("011000000000");
    expect(normalizeBackupCode("7KQ2-M9XD")).toBeNull(); // too short
    expect(normalizeBackupCode("7KQ2-M9XD-4TP!")).toBeNull();
  });

  test("are found by their salted hash, in any format", () => {
    const salt = newSalt();
    const codes = [generateBackupCode(), generateBackupCode(), generateBackupCode()];
    const hashes = codes.map((code) => hashBackupCode(normalizeBackupCode(code)!, salt));
    expect(hashes[0]).toMatch(/^[0-9a-f]{64}$/);
    expect(hashes.join()).not.toContain(codes[0]!.replace(/-/g, ""));

    expect(findBackupCode(codes[1]!, salt, hashes)).toBe(1);
    expect(findBackupCode(codes[2]!.toLowerCase().replace(/-/g, " "), salt, hashes)).toBe(2);
    expect(findBackupCode(generateBackupCode(), salt, hashes)).toBe(-1);
    expect(findBackupCode("not a code", salt, hashes)).toBe(-1);
    expect(findBackupCode(codes[0]!, newSalt(), hashes)).toBe(-1); // another user's salt
  });
});

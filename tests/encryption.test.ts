import { randomBytes } from "node:crypto";
import { describe, expect, test } from "vitest";
import { SecretBox } from "../src/encryption.js";
import { generateEncryptionKey, TwoFactorError } from "../src/index.js";

describe("SecretBox", () => {
  const key = generateEncryptionKey();

  test("encrypts and decrypts", () => {
    const box = new SecretBox(key);
    const encrypted = box.encrypt("JBSWY3DPEHPK3PXP", "user-1");
    expect(encrypted).not.toContain("JBSWY3DPEHPK3PXP");
    expect(encrypted).toMatch(/^v1\.[0-9a-f]{8}\./);
    expect(box.decrypt(encrypted, "user-1")).toBe("JBSWY3DPEHPK3PXP");
  });

  test("each encryption is different (random IV)", () => {
    const box = new SecretBox(key);
    expect(box.encrypt("same", "user-1")).not.toBe(box.encrypt("same", "user-1"));
  });

  test("a secret copied to another user's record can't be decrypted", () => {
    const box = new SecretBox(key);
    const encrypted = box.encrypt("JBSWY3DPEHPK3PXP", "user-1");
    expect(() => box.decrypt(encrypted, "user-2")).toThrow(TwoFactorError);
    expect(() => box.decrypt(encrypted, "user-2")).toThrow(/different user/);
  });

  test("a changed secret can't be decrypted", () => {
    const box = new SecretBox(key);
    const parts = box.encrypt("JBSWY3DPEHPK3PXP", "user-1").split(".");
    parts[4] = Buffer.from("tampered").toString("base64url");
    expect(() => box.decrypt(parts.join("."), "user-1")).toThrow(expect.objectContaining({ code: "DECRYPTION_FAILED" }));
  });

  test("keys can be rotated: the first encrypts, all decrypt", () => {
    const oldKey = generateEncryptionKey();
    const encryptedWithOld = new SecretBox(oldKey).encrypt("secret", "user-1");

    const rotated = new SecretBox([key, oldKey]);
    expect(rotated.decrypt(encryptedWithOld, "user-1")).toBe("secret");
    expect(rotated.isCurrent(encryptedWithOld)).toBe(false);
    expect(rotated.isCurrent(rotated.encrypt("secret", "user-1"))).toBe(true);
  });

  test("a secret from a removed key gives a clear error", () => {
    const encrypted = new SecretBox(generateEncryptionKey()).encrypt("secret", "user-1");
    expect(() => new SecretBox(key).decrypt(encrypted, "user-1")).toThrow(expect.objectContaining({ code: "UNKNOWN_KEY" }));
  });

  test("accepts keys as base64, hex or bytes, and only 32 bytes long", () => {
    const bytes = randomBytes(32);
    const box = new SecretBox(bytes.toString("hex"));
    expect(new SecretBox(bytes.toString("base64")).decrypt(box.encrypt("x", "u"), "u")).toBe("x");
    expect(new SecretBox(bytes).decrypt(box.encrypt("x", "u"), "u")).toBe("x");
    expect(() => new SecretBox("too-short")).toThrow(/must be 32 bytes/);
    expect(() => new SecretBox(randomBytes(16))).toThrow(/must be 32 bytes/);
    expect(() => new SecretBox([])).toThrow(/required/);
  });
});

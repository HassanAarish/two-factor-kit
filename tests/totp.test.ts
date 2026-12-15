import { describe, expect, test } from "vitest";
import { base32Decode, base32Encode } from "../src/base32.js";
import { generateSecret, generateTotp, otpauthUri, verifyTotp, type TotpAlgorithm } from "../src/index.js";

const ascii = (text: string) => base32Encode(Buffer.from(text, "ascii"));

describe("base32 (RFC 4648 test vectors)", () => {
  test.each([
    ["", ""],
    ["f", "MY"],
    ["fo", "MZXQ"],
    ["foo", "MZXW6"],
    ["foob", "MZXW6YQ"],
    ["fooba", "MZXW6YTB"],
    ["foobar", "MZXW6YTBOI"],
  ])("%j ↔ %s", (text, encoded) => {
    expect(base32Encode(Buffer.from(text))).toBe(encoded);
    expect(Buffer.from(base32Decode(encoded)).toString()).toBe(text);
  });

  test("decoding ignores case, spaces, dashes and padding", () => {
    expect(Buffer.from(base32Decode("mzxw 6ytb-oi======")).toString()).toBe("foobar");
  });

  test("decoding rejects other characters", () => {
    expect(() => base32Decode("MZXW1")).toThrow(/"1" isn't a valid base32 character/);
  });
});

describe("TOTP (RFC 6238 test vectors)", () => {
  // Appendix B of RFC 6238: 8-digit codes, each algorithm with its own ASCII secret
  const secrets: Record<TotpAlgorithm, string> = {
    SHA1: ascii("12345678901234567890"),
    SHA256: ascii("12345678901234567890123456789012"),
    SHA512: ascii("1234567890123456789012345678901234567890123456789012345678901234"),
  };
  test.each([
    [59, "94287082", "46119246", "90693936"],
    [1111111109, "07081804", "68084774", "25091201"],
    [1111111111, "14050471", "67062674", "99943326"],
    [1234567890, "89005924", "91819424", "93441116"],
    [2000000000, "69279037", "90698825", "38618901"],
    [20000000000, "65353130", "77737706", "47863826"],
  ])("at %i seconds", (seconds, sha1, sha256, sha512) => {
    const now = seconds * 1000;
    expect(generateTotp(secrets.SHA1, { now, digits: 8 })).toBe(sha1);
    expect(generateTotp(secrets.SHA256, { now, digits: 8, algorithm: "SHA256" })).toBe(sha256);
    expect(generateTotp(secrets.SHA512, { now, digits: 8, algorithm: "SHA512" })).toBe(sha512);
  });

  test("6-digit codes are the last 6 digits", () => {
    expect(generateTotp(secrets.SHA1, { now: 59_000 })).toBe("287082");
  });
});

describe("verifyTotp", () => {
  const secret = generateSecret();
  const now = 1_700_000_000_000;
  const step = Math.floor(now / 30_000);

  test("returns the time step of a matching code", () => {
    expect(verifyTotp(secret, generateTotp(secret, { now }), { now })).toBe(step);
  });

  test("accepts the previous and next code by default, for clocks that are a little off", () => {
    expect(verifyTotp(secret, generateTotp(secret, { now: now - 30_000 }), { now })).toBe(step - 1);
    expect(verifyTotp(secret, generateTotp(secret, { now: now + 30_000 }), { now })).toBe(step + 1);
    expect(verifyTotp(secret, generateTotp(secret, { now: now - 60_000 }), { now })).toBeNull();
  });

  test("window: 0 accepts only the current code", () => {
    expect(verifyTotp(secret, generateTotp(secret, { now: now - 30_000 }), { now, window: 0 })).toBeNull();
  });

  test("ignores spaces, and rejects wrong lengths and non-digits", () => {
    const code = generateTotp(secret, { now });
    expect(verifyTotp(secret, `${code.slice(0, 3)} ${code.slice(3)}`, { now })).toBe(step);
    expect(verifyTotp(secret, code.slice(1), { now })).toBeNull();
    expect(verifyTotp(secret, "12345a", { now })).toBeNull();
    expect(verifyTotp(secret, "", { now })).toBeNull();
  });

  test("a code that isn't a string (e.g. a number from a JSON body, or missing) is just wrong", () => {
    const code = generateTotp(secret, { now });
    for (const notAString of [Number(code), undefined, null, {}, [code]]) {
      expect(verifyTotp(secret, notAString as unknown as string, { now })).toBeNull();
    }
  });

  test("rejects a wrong code", () => {
    const code = generateTotp(secret, { now });
    const wrong = String((Number(code) + 1) % 1_000_000).padStart(6, "0");
    expect(verifyTotp(secret, wrong, { now })).toBeNull();
  });
});

describe("generateSecret", () => {
  test("is 20 random bytes as base32 by default", () => {
    const secret = generateSecret();
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(base32Decode(secret)).toHaveLength(20);
    expect(generateSecret()).not.toBe(secret);
  });
});

describe("otpauthUri", () => {
  test("follows the Key URI format authenticator apps read", () => {
    const uri = otpauthUri({ secret: "JBSW Y3DP EHPK 3PXP", issuer: "Library Hub", accountName: "ali@example.com" });
    expect(uri).toBe(
      "otpauth://totp/Library%20Hub:ali%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Library%20Hub&algorithm=SHA1&digits=6&period=30",
    );
  });

  test("leaves out dashes and padding, which the rest of the library ignores too", () => {
    const secret = "jbsw-y3dp-ehpk-3pxp==";
    const uri = otpauthUri({ secret, issuer: "x", accountName: "y" });
    expect(new URL(uri).searchParams.get("secret")).toBe("JBSWY3DPEHPK3PXP");
    // Same secret, same codes: what the app shows from the QR code is accepted.
    const now = Date.UTC(2026, 11, 15, 9, 0, 0);
    expect(verifyTotp(secret, generateTotp("JBSWY3DPEHPK3PXP", { now }), { now })).not.toBeNull();
  });
});

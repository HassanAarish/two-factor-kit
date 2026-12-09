import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Crockford's base32 alphabet: no I, L, O or U, so codes are easy to read and type.
 * 32 characters, so each random byte gives one character without bias (byte & 31).
 */
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const LENGTH = 12; // 60 bits of randomness per code

/** A new random backup code, e.g. "7KQ2-M9XD-4TPB". */
export function generateBackupCode(): string {
  const chars = Array.from(randomBytes(LENGTH), (byte) => ALPHABET[byte & 31]).join("");
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8)}`;
}

/**
 * The code as it's hashed: uppercase, without spaces or dashes, with the letters people
 * confuse with digits mapped like Crockford's base32 does (O → 0, I and L → 1).
 * Returns `null` if it can't be a backup code.
 */
export function normalizeBackupCode(input: string): string | null {
  const code = input
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");
  if (code.length !== LENGTH || [...code].some((char) => !ALPHABET.includes(char))) return null;
  return code;
}

/** A random salt for a set of backup codes. */
export function newSalt(): string {
  return randomBytes(16).toString("hex");
}

/**
 * Hashes a normalized code. The codes are random with 60 bits each, so a fast hash
 * with a per-user salt is enough: they can't be guessed from a dictionary.
 */
export function hashBackupCode(normalized: string, salt: string): string {
  return createHash("sha256").update(`${salt}:${normalized}`).digest("hex");
}

/**
 * The index of the hash matching `input`, or -1. Every stored hash is compared in
 * constant time, so timing doesn't reveal which code matched, or how many there are.
 */
export function findBackupCode(input: string, salt: string, hashes: readonly string[]): number {
  const normalized = normalizeBackupCode(input);
  // Still hash something for invalid input, so its timing looks like a real check.
  const hash = Buffer.from(hashBackupCode(normalized ?? "", salt), "hex");
  let found = -1;
  hashes.forEach((stored, index) => {
    if (timingSafeEqual(hash, Buffer.from(stored, "hex")) && found === -1 && normalized !== null) found = index;
  });
  return found;
}

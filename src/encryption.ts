import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { TwoFactorError } from "./errors.js";

/** A 32-byte key: as base64 (44 characters), hex (64 characters) or bytes. */
export type EncryptionKey = string | Uint8Array;

/** Creates a random 32-byte encryption key, as base64. Store it as a secret, e.g. in an environment variable. */
export function generateEncryptionKey(): string {
  return randomBytes(32).toString("base64");
}

function parseKey(key: EncryptionKey): Buffer {
  let bytes: Buffer;
  if (typeof key !== "string") bytes = Buffer.from(key);
  else if (/^[0-9a-f]{64}$/i.test(key)) bytes = Buffer.from(key, "hex");
  else bytes = Buffer.from(key, "base64");
  if (bytes.length !== 32) {
    throw new TypeError(
      "two-factor-kit: encryptionKey must be 32 bytes, as base64 (44 characters) or hex (64 characters). " +
        "Create one with generateEncryptionKey().",
    );
  }
  return bytes;
}

/** A short, non-secret id for a key, stored with each secret so the right key decrypts it. */
const keyId = (key: Buffer): string => createHash("sha256").update(key).digest("hex").slice(0, 8);

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

/**
 * Encrypts secrets with AES-256-GCM. The first key encrypts; every key can decrypt, so
 * keys can be rotated: put the new key first and keep the old one until every secret
 * has been re-encrypted (`TwoFactor` does that whenever a user signs in).
 *
 * Each secret is bound to its user id, so a secret copied to another user's record in
 * the database fails to decrypt.
 */
export class SecretBox {
  readonly #keys: { id: string; key: Buffer }[];

  constructor(keys: EncryptionKey | readonly EncryptionKey[]) {
    const list = Array.isArray(keys) ? keys : [keys];
    if (list.length === 0) throw new TypeError("two-factor-kit: encryptionKey is required.");
    this.#keys = list.map((key: EncryptionKey) => {
      const bytes = parseKey(key);
      return { id: keyId(bytes), key: bytes };
    });
  }

  /** Whether a value was encrypted with the current (first) key. */
  isCurrent(encrypted: string): boolean {
    return encrypted.split(".")[1] === this.#keys[0]!.id;
  }

  encrypt(plaintext: string, userId: string): string {
    const { id, key } = this.#keys[0]!;
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv).setAAD(Buffer.from(userId));
    const data = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    return ["v1", id, b64(iv), b64(cipher.getAuthTag()), b64(data)].join(".");
  }

  decrypt(encrypted: string, userId: string): string {
    const [version, id, iv, tag, data] = encrypted.split(".");
    if (version !== "v1" || !id || !iv || !tag || data === undefined) {
      throw new TwoFactorError("DECRYPTION_FAILED", "The stored secret isn't in a format two-factor-kit can read.");
    }
    const entry = this.#keys.find((candidate) => candidate.id === id);
    if (!entry) {
      throw new TwoFactorError(
        "UNKNOWN_KEY",
        "The stored secret was encrypted with a key that isn't in encryptionKey. Add the old key back to decrypt it.",
      );
    }
    try {
      const decipher = createDecipheriv("aes-256-gcm", entry.key, Buffer.from(iv, "base64url"))
        .setAAD(Buffer.from(userId))
        .setAuthTag(Buffer.from(tag, "base64url"));
      return Buffer.concat([decipher.update(Buffer.from(data, "base64url")), decipher.final()]).toString("utf8");
    } catch {
      throw new TwoFactorError(
        "DECRYPTION_FAILED",
        "The stored secret couldn't be decrypted: it was changed, or belongs to a different user.",
      );
    }
  }
}

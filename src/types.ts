import type { TotpAlgorithm } from "./totp.js";
import type { EncryptionKey } from "./encryption.js";

/**
 * What's stored for each user. Everything is JSON-safe (times are milliseconds since 1970),
 * so any database can hold it. The secret is encrypted and backup codes are only hashed.
 */
export interface TwoFactorRecord {
  /** Increases on every change. Stores use it to apply changes atomically. */
  version: number;
  /** "pending" after startSetup, "enabled" once the first code is confirmed. */
  status: "pending" | "enabled";
  /** The authenticator secret, encrypted with AES-256-GCM. */
  secret: string;
  createdAt: number;
  enabledAt: number | null;
  /** The time step of the last accepted code. Codes from this step or older are refused. */
  lastUsedStep: number | null;
  /** Salt for the backup code hashes. */
  backupCodeSalt: string;
  /** Hashes of the backup codes not used yet. */
  backupCodes: string[];
  /** Wrong codes in a row. Reset by a correct one, or when the account locks. */
  failedAttempts: number;
  /** While this is in the future, every code is refused. */
  lockedUntil: number | null;
  /**
   * When the store may delete this record on its own, or `null`/missing to keep it.
   * Set on unconfirmed setups (a day after they expire), so abandoned ones don't stay in the
   * database with their secret; cleared when two-factor authentication is turned on.
   * `RedisStore` expires the key at this time, and `MongoStore` with a TTL index (see
   * `MongoStore.ensureIndexes`). Your own store can use it the same way, or ignore it.
   */
  deleteAfter?: number | null;
}

/**
 * Where two-factor records are kept. Implement it to use any database: it only needs a
 * read and one conditional write.
 */
export interface TwoFactorStore {
  /** The user's record, or `null` if there's none. */
  get(userId: string): Promise<TwoFactorRecord | null>;
  /**
   * Replaces the user's record with `next` (or deletes it when `next` is `null`), but only
   * if the stored record's version is still `expectedVersion`. `0` means "no record yet".
   * Returns `false`, changing nothing, if another request changed the record first.
   *
   * This single compare-and-set is what makes two-factor-kit safe with several servers:
   * two requests with the same code can't both succeed.
   */
  set(userId: string, expectedVersion: number, next: TwoFactorRecord | null): Promise<boolean>;
}

export interface TwoFactorOptions {
  /** Your app's name, shown in authenticator apps, e.g. "LibraryHub". */
  issuer: string;
  /**
   * 32-byte key that encrypts secrets in the store, as base64 or hex. Pass an array to
   * rotate keys: the first encrypts, all of them decrypt. Create one with
   * `generateEncryptionKey()`, and keep it out of the database.
   */
  encryptionKey: EncryptionKey | readonly EncryptionKey[];
  /** Where records are kept: `MongoStore`, `RedisStore`, your own, or `MemoryStore` for tests. */
  store: TwoFactorStore;
  /** Wrong codes in a row before the account is locked. Default: 5. */
  maxAttempts?: number;
  /** How long a locked account refuses codes. Default: 15 minutes. */
  lockoutMs?: number;
  /** Backup codes created when 2FA is turned on, or regenerated. Default: 10. */
  backupCodeCount?: number;
  /** How long a started setup can be confirmed. Default: 15 minutes. */
  setupTtlMs?: number;
  /** Periods before and after the current one to accept. Default: 1. */
  window?: number;
  /** Code length. Default: 6. Change only if your users' apps support it. */
  digits?: number;
  /** Seconds per code. Default: 30. */
  period?: number;
  /** Default: "SHA1", the only one every authenticator app supports. */
  algorithm?: TotpAlgorithm;
  /** Current time in milliseconds, for tests. Default: `Date.now`. */
  now?: () => number;
}

/** Returned by `startSetup`: show `uri` as a QR code, and `secret` for typing in by hand. */
export interface SetupDetails {
  /** The secret as base32, grouped in fours for typing, e.g. "JBSW Y3DP EHPK 3PXP …". */
  secret: string;
  /** The `otpauth://` link to show as a QR code. */
  uri: string;
  /** When the setup expires if no code is confirmed. */
  expiresAt: Date;
}

/** Why a code wasn't accepted. */
export type FailureReason =
  /** The code is wrong. */
  | "invalid-code"
  /** The code is right, but was already used: someone may be replaying it. */
  | "code-already-used";

export type Failure =
  | { ok: false; reason: FailureReason; /** Wrong codes left before the account locks. */ attemptsLeft: number }
  | { ok: false; reason: "locked"; /** How long until codes are accepted again. */ retryAfterMs: number }
  | { ok: false; reason: "not-enabled" };

/** The result of `verify` and `disable`. */
export type VerifyResult =
  | { ok: true; method: "totp" | "backup-code"; /** Backup codes left after this one. */ backupCodesLeft: number }
  | Failure;

/** The result of `confirmSetup` and `regenerateBackupCodes`. */
export type BackupCodesResult =
  | { ok: true; /** Show these once, and ask the user to keep them safe. They're only stored hashed. */ backupCodes: string[] }
  | Failure
  | { ok: false; reason: "no-setup" | "setup-expired" };

/** The result of `status`. */
export interface TwoFactorStatus {
  enabled: boolean;
  /** Setup was started but not confirmed (and hasn't expired). */
  pending: boolean;
  backupCodesLeft: number;
  /** Set while the account is locked after too many wrong codes. */
  lockedUntil: Date | null;
}

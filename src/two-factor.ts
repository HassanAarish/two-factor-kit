import { findBackupCode, generateBackupCode, hashBackupCode, newSalt, normalizeBackupCode } from "./backup-codes.js";
import { SecretBox } from "./encryption.js";
import { TwoFactorError } from "./errors.js";
import { generateSecret, otpauthUri, verifyTotp, type TotpAlgorithm } from "./totp.js";
import type {
  BackupCodesResult,
  Failure,
  SetupDetails,
  TwoFactorOptions,
  TwoFactorRecord,
  TwoFactorStatus,
  TwoFactorStore,
  VerifyResult,
} from "./types.js";

const MINUTE = 60_000;
/** How long after a setup expires the store may delete it (see TwoFactorRecord.deleteAfter). */
const PENDING_CLEANUP_GRACE_MS = 24 * 60 * MINUTE;
const ALGORITHMS: readonly TotpAlgorithm[] = ["SHA1", "SHA256", "SHA512"];

/** Throws unless `value` is a whole number from `min` to `max`. */
function checkInteger(name: string, value: number, min: number, max = Number.MAX_SAFE_INTEGER): void {
  if (!Number.isInteger(value) || value < min || value > max) {
    const range = max === Number.MAX_SAFE_INTEGER ? `at least ${min}` : `from ${min} to ${max}`;
    throw new TypeError(`two-factor-kit: ${name} must be a whole number ${range}.`);
  }
}

/** Throws unless `value` is a finite number greater than 0 (a duration in milliseconds). */
function checkPositive(name: string, value: number): void {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new TypeError(`two-factor-kit: ${name} must be a number of milliseconds greater than 0.`);
  }
}
/** Compare-and-set attempts before giving up. Each retry means another request changed the record. */
const MAX_RETRIES = 10;

/** What a change decided: the value to return, and the record to write (`undefined`: write nothing). */
interface Decision<T> {
  result: T;
  next?: TwoFactorRecord | null;
}

type CodeCheck =
  | { ok: true; method: "totp" | "backup-code"; next: TwoFactorRecord }
  | { ok: false; failure: Failure; next?: TwoFactorRecord };

/**
 * Two-factor authentication with authenticator apps (TOTP) and backup codes.
 *
 * ```ts
 * const twoFactor = new TwoFactor({
 *   issuer: "LibraryHub",
 *   encryptionKey: process.env.TWO_FACTOR_KEY!,
 *   store: new MongoStore(db.collection("two_factor")),
 * });
 * ```
 */
export class TwoFactor {
  readonly #issuer: string;
  readonly #store: TwoFactorStore;
  readonly #box: SecretBox;
  readonly #maxAttempts: number;
  readonly #lockoutMs: number;
  readonly #backupCodeCount: number;
  readonly #setupTtlMs: number;
  readonly #window: number;
  readonly #digits: number;
  readonly #period: number;
  readonly #algorithm: TotpAlgorithm;
  readonly #now: () => number;

  constructor(options: TwoFactorOptions) {
    if (!options?.issuer) throw new TypeError("two-factor-kit: issuer is required, e.g. your app's name.");
    if (!options.store) {
      throw new TypeError("two-factor-kit: store is required: MongoStore, RedisStore, your own, or MemoryStore for tests.");
    }
    this.#issuer = options.issuer;
    this.#store = options.store;
    this.#box = new SecretBox(options.encryptionKey);
    this.#maxAttempts = options.maxAttempts ?? 5;
    this.#lockoutMs = options.lockoutMs ?? 15 * MINUTE;
    this.#backupCodeCount = options.backupCodeCount ?? 10;
    this.#setupTtlMs = options.setupTtlMs ?? 15 * MINUTE;
    this.#window = options.window ?? 1;
    this.#digits = options.digits ?? 6;
    this.#period = options.period ?? 30;
    this.#algorithm = options.algorithm ?? "SHA1";
    this.#now = options.now ?? Date.now;
    // Checked here, because a bad value would otherwise only show up later as odd behaviour:
    // period 0 throws on every code, window -1 refuses every code, digits 0 matches nothing.
    checkInteger("maxAttempts", this.#maxAttempts, 1);
    checkInteger("digits", this.#digits, 6, 10);
    checkInteger("period", this.#period, 1);
    checkInteger("window", this.#window, 0, 10);
    checkInteger("backupCodeCount", this.#backupCodeCount, 0, 100);
    checkPositive("lockoutMs", this.#lockoutMs);
    checkPositive("setupTtlMs", this.#setupTtlMs);
    if (!ALGORITHMS.includes(this.#algorithm)) {
      throw new TypeError(`two-factor-kit: algorithm must be one of ${ALGORITHMS.join(", ")}.`);
    }
  }

  /**
   * Starts turning on two-factor authentication: creates a new secret for the user's
   * authenticator app. Show `uri` as a QR code (and `secret` for typing in by hand), then
   * call `confirmSetup` with the first code the app shows. Until then, nothing changes for
   * the user. Calling it again replaces the unconfirmed secret.
   *
   * @throws TwoFactorError `ALREADY_ENABLED` if the user already has it turned on.
   */
  async startSetup(userId: string, options: { accountName: string }): Promise<SetupDetails> {
    checkUserId(userId);
    if (!options?.accountName) throw new TypeError("two-factor-kit: accountName is required, usually the user's email.");
    return this.#change(userId, (record, now) => {
      if (record?.status === "enabled") {
        throw new TwoFactorError("ALREADY_ENABLED", "Two-factor authentication is already on for this user.");
      }
      const secret = generateSecret();
      const uri = otpauthUri({
        secret,
        issuer: this.#issuer,
        accountName: options.accountName,
        digits: this.#digits,
        period: this.#period,
        algorithm: this.#algorithm,
      });
      const next: TwoFactorRecord = {
        version: 0,
        status: "pending",
        secret: this.#box.encrypt(secret, userId),
        createdAt: now,
        enabledAt: null,
        lastUsedStep: null,
        backupCodeSalt: newSalt(),
        backupCodes: [],
        failedAttempts: 0,
        lockedUntil: null,
        // An unconfirmed setup is removed by the store a day after it expires. Until then,
        // confirmSetup can still say "setup-expired" instead of "no-setup".
        deleteAfter: now + this.#setupTtlMs + PENDING_CLEANUP_GRACE_MS,
      };
      const details: SetupDetails = {
        secret: secret.match(/.{1,4}/g)!.join(" "),
        uri,
        expiresAt: new Date(now + this.#setupTtlMs),
      };
      return { result: details, next };
    });
  }

  /**
   * Finishes setup with the first code from the authenticator app, and turns two-factor
   * authentication on. Returns the backup codes: show them once and ask the user to keep
   * them safe. Wrong codes count towards the lockout, like at sign-in.
   *
   * @throws TwoFactorError `ALREADY_ENABLED` if setup was already confirmed.
   */
  async confirmSetup(userId: string, code: string): Promise<BackupCodesResult> {
    checkUserId(userId);
    return this.#change<BackupCodesResult>(userId, (record, now) => {
      if (!record) return { result: { ok: false, reason: "no-setup" } };
      if (record.status === "enabled") {
        throw new TwoFactorError("ALREADY_ENABLED", "Two-factor authentication is already on for this user.");
      }
      if (now >= record.createdAt + this.#setupTtlMs) {
        return { result: { ok: false, reason: "setup-expired" }, next: null }; // clean up the old secret
      }
      const check = this.#checkCode(userId, record, code, now, { allowBackupCode: false });
      if (!check.ok) return { result: check.failure, next: check.next };
      const { backupCodes, hashes } = this.#newBackupCodes(record.backupCodeSalt);
      return {
        result: { ok: true, backupCodes },
        // Turned on: the record is kept for good, so it no longer has a time to be deleted.
        next: { ...check.next, status: "enabled", enabledAt: now, backupCodes: hashes, deleteAfter: null },
      };
    });
  }

  /**
   * Checks a code at sign-in: a code from the authenticator app, or a backup code (which
   * then can't be used again). Each code works once. After `maxAttempts` wrong codes in a
   * row, every code is refused for `lockoutMs`.
   */
  async verify(userId: string, code: string): Promise<VerifyResult> {
    checkUserId(userId);
    return this.#change<VerifyResult>(userId, (record, now) => {
      if (record?.status !== "enabled") return { result: { ok: false, reason: "not-enabled" } };
      const check = this.#checkCode(userId, record, code, now, { allowBackupCode: true });
      if (!check.ok) return { result: check.failure, next: check.next };
      return {
        result: { ok: true, method: check.method, backupCodesLeft: check.next.backupCodes.length },
        next: check.next,
      };
    });
  }

  /**
   * Replaces the backup codes with new ones, for example when the user lost them or used
   * most. Needs a code from the authenticator app (not a backup code). The old codes stop
   * working.
   */
  async regenerateBackupCodes(userId: string, code: string): Promise<BackupCodesResult> {
    checkUserId(userId);
    return this.#change<BackupCodesResult>(userId, (record, now) => {
      if (record?.status !== "enabled") return { result: { ok: false, reason: "not-enabled" } };
      const check = this.#checkCode(userId, record, code, now, { allowBackupCode: false });
      if (!check.ok) return { result: check.failure, next: check.next };
      const salt = newSalt();
      const { backupCodes, hashes } = this.#newBackupCodes(salt);
      return {
        result: { ok: true, backupCodes },
        next: { ...check.next, backupCodeSalt: salt, backupCodes: hashes },
      };
    });
  }

  /**
   * Turns two-factor authentication off, after checking a current code or backup code.
   * Everything stored for the user is deleted.
   */
  async disable(userId: string, code: string): Promise<VerifyResult> {
    checkUserId(userId);
    return this.#change<VerifyResult>(userId, (record, now) => {
      if (record?.status !== "enabled") return { result: { ok: false, reason: "not-enabled" } };
      const check = this.#checkCode(userId, record, code, now, { allowBackupCode: true });
      if (!check.ok) return { result: check.failure, next: check.next };
      return { result: { ok: true, method: check.method, backupCodesLeft: 0 }, next: null };
    });
  }

  /**
   * Turns two-factor authentication off without a code, for account recovery by an admin
   * or support. Make sure the person's identity was checked another way first.
   */
  async reset(userId: string): Promise<void> {
    checkUserId(userId);
    await this.#change(userId, (record) => ({ result: undefined, next: record ? null : undefined }));
  }

  /** Whether the user has two-factor authentication on, and related details. Changes nothing. */
  async status(userId: string): Promise<TwoFactorStatus> {
    checkUserId(userId);
    const record = await this.#store.get(userId);
    const now = this.#now();
    const enabled = record?.status === "enabled";
    return {
      enabled,
      pending: record?.status === "pending" && now < record.createdAt + this.#setupTtlMs,
      backupCodesLeft: enabled ? record.backupCodes.length : 0,
      lockedUntil: record?.lockedUntil && record.lockedUntil > now ? new Date(record.lockedUntil) : null,
    };
  }

  /** Whether the user has two-factor authentication on. */
  async isEnabled(userId: string): Promise<boolean> {
    return (await this.status(userId)).enabled;
  }

  /**
   * Reads the record, decides what to return and write, and writes it with the store's
   * compare-and-set. If another request changed the record in between, decide again
   * with the new record: that's how two requests with the same code can't both succeed.
   */
  async #change<T>(userId: string, decide: (record: TwoFactorRecord | null, now: number) => Decision<T>): Promise<T> {
    for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
      const record = await this.#store.get(userId);
      const { result, next } = decide(record, this.#now());
      if (next === undefined) return result;
      const expectedVersion = record?.version ?? 0;
      const written = next === null ? null : { ...next, version: expectedVersion + 1 };
      if (await this.#store.set(userId, expectedVersion, written)) return result;
    }
    throw new TwoFactorError("CONFLICT", "The record kept changing under concurrent requests. Try again.");
  }

  /** Checks a code against a record, and works out the record after this attempt. */
  #checkCode(
    userId: string,
    record: TwoFactorRecord,
    code: string,
    now: number,
    { allowBackupCode }: { allowBackupCode: boolean },
  ): CodeCheck {
    if (record.lockedUntil !== null && record.lockedUntil > now) {
      return { ok: false, failure: { ok: false, reason: "locked", retryAfterMs: record.lockedUntil - now } };
    }
    const secret = this.#box.decrypt(record.secret, userId);
    const success = (method: "totp" | "backup-code", changes: Partial<TwoFactorRecord>): CodeCheck => ({
      ok: true,
      method,
      next: {
        ...record,
        ...changes,
        failedAttempts: 0,
        lockedUntil: null,
        // Re-encrypt with the newest key, so old keys can be retired over time.
        secret: this.#box.isCurrent(record.secret) ? record.secret : this.#box.encrypt(secret, userId),
      },
    });

    const input = typeof code === "string" ? code.trim() : "";
    let reason: "invalid-code" | "code-already-used" = "invalid-code";
    // Authenticator codes are all digits. (A backup code can be all digits too, but it's longer.)
    if (/^\d+$/.test(input.replace(/\s/g, "")) && input.replace(/\s/g, "").length === this.#digits) {
      const step = verifyTotp(secret, input, {
        now,
        window: this.#window,
        digits: this.#digits,
        period: this.#period,
        algorithm: this.#algorithm,
      });
      if (step !== null) {
        if (record.lastUsedStep === null || step > record.lastUsedStep) return success("totp", { lastUsedStep: step });
        reason = "code-already-used";
      }
    } else if (allowBackupCode && normalizeBackupCode(input) !== null) {
      const index = findBackupCode(input, record.backupCodeSalt, record.backupCodes);
      if (index !== -1) {
        return success("backup-code", { backupCodes: record.backupCodes.filter((_, i) => i !== index) });
      }
    }

    const failedAttempts = record.failedAttempts + 1;
    if (failedAttempts >= this.#maxAttempts) {
      return {
        ok: false,
        failure: { ok: false, reason: "locked", retryAfterMs: this.#lockoutMs },
        next: { ...record, failedAttempts: 0, lockedUntil: now + this.#lockoutMs },
      };
    }
    return {
      ok: false,
      failure: { ok: false, reason, attemptsLeft: this.#maxAttempts - failedAttempts },
      next: { ...record, failedAttempts },
    };
  }

  #newBackupCodes(salt: string): { backupCodes: string[]; hashes: string[] } {
    const backupCodes = Array.from({ length: this.#backupCodeCount }, generateBackupCode);
    const hashes = backupCodes.map((code) => hashBackupCode(normalizeBackupCode(code)!, salt));
    return { backupCodes, hashes };
  }
}

function checkUserId(userId: string): void {
  if (typeof userId !== "string" || userId === "") {
    throw new TypeError("two-factor-kit: userId must be a non-empty string, e.g. String(user._id).");
  }
}

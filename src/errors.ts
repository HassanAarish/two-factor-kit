/** Why a call failed. These are mistakes in how the API is used, or problems with stored data. */
export type TwoFactorErrorCode =
  /** startSetup was called for a user who already has two-factor authentication. */
  | "ALREADY_ENABLED"
  /** The stored secret can't be decrypted: changed, moved to another user, or in an unknown format. */
  | "DECRYPTION_FAILED"
  /** The stored secret was encrypted with a key that's no longer configured. */
  | "UNKNOWN_KEY"
  /** The record kept changing under concurrent requests. Rare; the request can be retried. */
  | "CONFLICT";

/**
 * Thrown for misuse and storage problems. Expected outcomes, such as a wrong code or a
 * locked account, aren't errors: they're returned as `{ ok: false, reason }`.
 */
export class TwoFactorError extends Error {
  readonly code: TwoFactorErrorCode;

  constructor(code: TwoFactorErrorCode, message: string) {
    super(`two-factor-kit: ${message}`);
    this.name = "TwoFactorError";
    this.code = code;
  }
}

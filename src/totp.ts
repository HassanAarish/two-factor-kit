import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { base32Decode, base32Encode } from "./base32.js";

/** Hash algorithm for codes. Most authenticator apps only support SHA1, the default. */
export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpOptions {
  /** Code length. Default: 6. */
  digits?: number;
  /** Seconds each code is valid for. Default: 30. */
  period?: number;
  /** Default: "SHA1", which every authenticator app supports. */
  algorithm?: TotpAlgorithm;
}

export interface VerifyTotpOptions extends TotpOptions {
  /** Current time in milliseconds. Default: `Date.now()`. */
  now?: number;
  /**
   * How many periods before and after the current one to accept, for clocks that are a
   * little off. Default: 1, so a code is accepted for about 30 seconds either side.
   */
  window?: number;
}

const DEFAULTS = { digits: 6, period: 30, algorithm: "SHA1" } as const;

/** Creates a random secret for an authenticator app, as base32. Default: 20 bytes (160 bits, RFC 4226's recommendation). */
export function generateSecret(bytes = 20): string {
  return base32Encode(randomBytes(bytes));
}

/** The time step (counter) for a moment: how many periods have passed since 1970. */
export function timeStep(now: number, period: number = DEFAULTS.period): number {
  return Math.floor(now / 1000 / period);
}

/** The code for a time step (RFC 4226 HOTP, which TOTP uses with the time step as the counter). */
export function codeForStep(secret: string, step: number, options: TotpOptions = {}): string {
  const digits = options.digits ?? DEFAULTS.digits;
  const algorithm = options.algorithm ?? DEFAULTS.algorithm;
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = createHmac(algorithm.toLowerCase(), base32Decode(secret)).update(counter).digest();
  // Dynamic truncation: 4 bytes at an offset taken from the last byte
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary = (hmac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return String(binary).padStart(digits, "0");
}

/** The current code for a secret, as an authenticator app would show it (RFC 6238). */
export function generateTotp(secret: string, options: TotpOptions & { now?: number } = {}): string {
  return codeForStep(secret, timeStep(options.now ?? Date.now(), options.period), options);
}

/**
 * Checks a code against a secret. Returns the time step the code belongs to, or `null`
 * if it doesn't match. Comparisons take constant time, so timing reveals nothing.
 *
 * The step is what makes replay protection possible: store the last accepted step and
 * reject codes whose step isn't newer. `TwoFactor` does this for you.
 */
export function verifyTotp(secret: string, code: string, options: VerifyTotpOptions = {}): number | null {
  const digits = options.digits ?? DEFAULTS.digits;
  const window = options.window ?? 1;
  // From a request body, the code may be a number or missing: that's a wrong code, not a crash.
  if (typeof code !== "string") return null;
  const given = code.replace(/\s/g, "");
  if (!/^\d+$/.test(given) || given.length !== digits) return null;

  const current = timeStep(options.now ?? Date.now(), options.period);
  let matched: number | null = null;
  // Check every step in the window, even after a match, so timing doesn't reveal which one matched.
  for (let step = current - window; step <= current + window; step++) {
    if (step < 0) continue;
    const expected = codeForStep(secret, step, options);
    if (timingSafeEqual(Buffer.from(expected), Buffer.from(given)) && matched === null) matched = step;
  }
  return matched;
}

export interface OtpauthUriOptions extends TotpOptions {
  /** The secret, as base32. */
  secret: string;
  /** Your app's name, shown in the authenticator app, e.g. "LibraryHub". */
  issuer: string;
  /** Which account this is, shown under the issuer, usually the user's email. */
  accountName: string;
}

/**
 * The `otpauth://` link authenticator apps read from a QR code (Google's Key URI format).
 * Turn it into a QR code with any QR library, e.g. `await QRCode.toDataURL(uri)` from `qrcode`.
 */
export function otpauthUri({ secret, issuer, accountName, ...options }: OtpauthUriOptions): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}`;
  const params = new URLSearchParams({
    // Spaces, dashes and padding are ignored when a secret is read (see base32Decode), so
    // they're left out here too: authenticator apps reject a secret that contains them.
    secret: secret.replace(/[\s=-]/g, "").toUpperCase(),
    issuer,
    algorithm: options.algorithm ?? DEFAULTS.algorithm,
    digits: String(options.digits ?? DEFAULTS.digits),
    period: String(options.period ?? DEFAULTS.period),
  });
  return `otpauth://totp/${label}?${params.toString().replace(/\+/g, "%20")}`;
}

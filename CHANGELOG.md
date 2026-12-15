# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-15

### Fixed

- Unconfirmed setups were never deleted: a user who started setup and never confirmed it left a record with an (encrypted) secret in the store for good. Records now have a `deleteAfter` time, set on unconfirmed setups to a day after the setup expires (until then `confirmSetup` still answers `setup-expired`) and cleared when 2FA is turned on.
  - `RedisStore` makes the key expire then, in the same atomic write. Turning 2FA on removes the expiry.
  - `MongoStore` stores an `expiresAt` date for such records. Call the new `store.ensureIndexes()` once at startup to create the TTL index that deletes them.
  - Records written by earlier versions keep working; they just have no `deleteAfter`.

### Added

- `TwoFactorRecord.deleteAfter` (optional), so your own store can clean up unconfirmed setups too.
- `MongoStore.ensureIndexes()`. `MongoCollectionLike` has an optional `createIndex`, used only by it.

## [0.2.0] - 2026-12-15

### Fixed

- `TwoFactor` options are checked when it's created. Before, only `maxAttempts` was: a value such as `period: 0` (every code threw a RangeError), `window: -1` (every valid code was refused, so users locked themselves out) or `digits: 0` (no code could ever match) only showed up later. Out-of-range values now throw a `TypeError` naming the option. The allowed ranges are listed in the README.
- `otpauthUri` left dashes in the secret, while the rest of the library ignores them: a secret written as `JBSW-Y3DP-…` produced a QR code that authenticator apps reject. Dashes, spaces and padding are now left out.
- `verifyTotp` threw `code.replace is not a function` when the code wasn't a string, e.g. a number from a JSON body, or a missing field. It now returns `null`, like any other wrong code.

## [0.1.1] - 2026-12-11

### Fixed

- `package.json` now has `"main"`, so tools that don't read `"exports"` (older bundlers and test runners), and `require()` of the package's folder, can find the package. Normal `import` and `require()` already worked.

## [0.1.0] - 2026-12-09

First release.

### Added

- `TwoFactor`, the complete two-factor flow with authenticator apps (RFC 6238 TOTP):
  - `startSetup` creates a secret and an `otpauth://` link for the QR code; `confirmSetup` turns it on with the first code and returns backup codes. Unconfirmed setups expire after 15 minutes.
  - `verify` accepts a code from the app or a backup code, at sign-in.
  - `regenerateBackupCodes`, `disable`, `reset`, `status` and `isEnabled`.
- Replay protection: each code is accepted once, and codes older than the last accepted one are refused.
- Lockout: 5 wrong codes in a row lock the account for 15 minutes (`maxAttempts`, `lockoutMs`).
- Backup codes: 10 single-use codes like `7KQ2-M9XD-4TPB`, stored only as salted SHA-256 hashes, accepted in any case and with or without dashes.
- Secrets encrypted with AES-256-GCM and bound to their user id. `encryptionKey` accepts several keys for rotation, and secrets are re-encrypted with the newest key at the next sign-in.
- Expected outcomes are returned as `{ ok: false, reason }`; misuse and storage problems throw `TwoFactorError` with a `code`.
- Stores: `MongoStore` (official driver or Mongoose), `RedisStore` (`redis`, or `ioredis` through `fromIoredis()`) and `MemoryStore` (tests), plus the two-method `TwoFactorStore` interface for any other database. Every write is an atomic compare-and-set, so concurrent requests with the same code can't both succeed.
- Low-level helpers: `generateSecret`, `generateTotp`, `verifyTotp`, `otpauthUri` and `generateEncryptionKey`.
- No runtime dependencies. ES module build with type definitions for ES module and CommonJS projects; it can also be loaded with `require()` on Node.js 20.19+.

[Unreleased]: https://github.com/HassanAarish/two-factor-kit/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/HassanAarish/two-factor-kit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/HassanAarish/two-factor-kit/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/HassanAarish/two-factor-kit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/HassanAarish/two-factor-kit/releases/tag/v0.1.0

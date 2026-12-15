# two-factor-kit

[![npm version](https://img.shields.io/npm/v/two-factor-kit.svg)](https://www.npmjs.com/package/two-factor-kit)
[![CI](https://github.com/HassanAarish/two-factor-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/HassanAarish/two-factor-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/HassanAarish/two-factor-kit/blob/main/LICENSE)
[![TypeScript](https://img.shields.io/badge/types-included-blue.svg)](https://www.typescriptlang.org/)

**Complete two-factor authentication for Node.js.** Not just the one-time code maths: the whole flow, with the security details that are easy to get wrong.

```ts
const twoFactor = new TwoFactor({
  issuer: "LibraryHub",
  encryptionKey: process.env.TWO_FACTOR_KEY!,
  store: new MongoStore(db.collection("two_factor")),
});

const { uri } = await twoFactor.startSetup(user.id, { accountName: user.email }); // show as a QR code
const setup = await twoFactor.confirmSetup(user.id, firstCode);                    // on, with backup codes
const signIn = await twoFactor.verify(user.id, codeFromLogin);                     // at every sign-in
```

## What it handles

- 📱 **Authenticator app setup:** a secret and an `otpauth://` link for the QR code, confirmed with a first code before anything changes for the user. Works with Google Authenticator, Microsoft Authenticator, 1Password, Authy and others (RFC 6238 TOTP).
- 🔁 **Each code works once.** A code that was already used is refused, even within its 30 seconds, so a code seen over someone's shoulder or in a log can't be replayed.
- 🔒 **Lockout after wrong codes:** 5 wrong codes in a row lock the account for 15 minutes, so the 1,000,000 possible codes can't be guessed.
- 🧾 **Backup codes** for a lost phone: 10 single-use codes like `7KQ2-M9XD-4TPB`, stored only as salted hashes.
- 🔐 **Encrypted secrets:** AES-256-GCM, with key rotation. Each secret is tied to its user, so one copied to another account in the database doesn't work.
- 🖥️ **Safe with several servers:** every change is a single atomic compare-and-set, so two requests with the same code (or backup code) can't both succeed.
- 🗄️ **Your database:** MongoDB, Redis (node-redis or ioredis), or your own, such as PostgreSQL, with two small methods.
- 📦 **No dependencies.** Only Node's built-in `crypto`. Fully typed, ESM and CommonJS.

## Contents

- [Installation](#installation)
- [Quick start](#quick-start)
- [The flow, step by step](#the-flow-step-by-step)
- [Full Express example](#full-express-example)
- [Stores](#stores)
- [Options](#options)
- [Results](#results)
- [Security notes](#security-notes)
- [Low-level helpers](#low-level-helpers)
- [Contributing](#contributing)

## Installation

```bash
npm install two-factor-kit
```

Requires Node.js 20.19 or newer. To show the setup link as a QR code, also install a QR library, such as [`qrcode`](https://www.npmjs.com/package/qrcode).

## Quick start

**1. Create an encryption key** for the secrets, once, and keep it with your other secrets (not in the database):

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
# or: import { generateEncryptionKey } from "two-factor-kit"
```

**2. Create a `TwoFactor`** with a store:

```ts
import { MongoClient } from "mongodb";
import { TwoFactor, MongoStore } from "two-factor-kit";

const db = new MongoClient(process.env.MONGO_URL!).db("app");

const twoFactor = new TwoFactor({
  issuer: "LibraryHub", // shown in the authenticator app
  encryptionKey: process.env.TWO_FACTOR_KEY!, // 32 bytes, base64: generateEncryptionKey()
  store: new MongoStore(db.collection("two_factor")),
});
```

## The flow, step by step

### 1. Turn it on: `startSetup`

```ts
const { uri, secret, expiresAt } = await twoFactor.startSetup(user.id, { accountName: user.email });
const qrCode = await QRCode.toDataURL(uri); // an <img src> for the settings page
```

Show the QR code, and `secret` (grouped like `JBSW Y3DP EHPK 3PXP …`) for people who type it in. Nothing changes for the user yet. Calling it again replaces the unconfirmed secret.

### 2. Confirm with the first code: `confirmSetup`

```ts
const result = await twoFactor.confirmSetup(user.id, codeFromApp);
if (result.ok) showOnce(result.backupCodes);
```

This proves the app was set up correctly, turns two-factor authentication on, and returns the backup codes. **Show them once** and ask the user to save them: only their hashes are stored. Setups not confirmed within 15 minutes expire (`reason: "setup-expired"`).

### 3. At sign-in: `verify`

After the password is checked, ask for a code and verify it. It accepts a code from the app or a backup code:

```ts
const result = await twoFactor.verify(userId, code);

if (result.ok) {
  // result.method: "totp" or "backup-code"; result.backupCodesLeft: number
} else if (result.reason === "locked") {
  // too many wrong codes: try again in result.retryAfterMs
} else {
  // "invalid-code", "code-already-used" (with result.attemptsLeft) or "not-enabled"
}
```

### 4. Managing it

```ts
await twoFactor.status(user.id);                      // { enabled, pending, backupCodesLeft, lockedUntil }
await twoFactor.isEnabled(user.id);                   // true or false
await twoFactor.regenerateBackupCodes(user.id, code); // new backup codes; needs a code from the app
await twoFactor.disable(user.id, code);               // off, after a code or backup code
await twoFactor.reset(user.id);                       // off without a code: account recovery by support
```

## Full Express example

A two-step sign-in: the password first, then the code. The `ticket` between the steps is your own short-lived, signed token that says "password OK, code pending". Never create the session before the code is verified.

```ts
import express from "express";
import QRCode from "qrcode";

const app = express();
app.use(express.json());

// 1. Settings page: "Turn on two-factor authentication"
app.post("/2fa/setup", async (req, res) => {
  const user = currentUser(req);
  const { uri, secret } = await twoFactor.startSetup(user.id, { accountName: user.email });
  res.json({ qrCode: await QRCode.toDataURL(uri), secret });
});

// 2. The user scans the QR code and types the first code
app.post("/2fa/confirm", async (req, res) => {
  const result = await twoFactor.confirmSetup(currentUser(req).id, req.body.code);
  if (!result.ok) return res.status(400).json(result);
  res.json({ backupCodes: result.backupCodes }); // show once, ask the user to save them
});

// 3. Sign-in, step 1: the password
app.post("/login", async (req, res) => {
  const user = await checkPassword(req.body.email, req.body.password);
  if (!user) return res.status(401).json({ error: "Wrong email or password" });
  if (await twoFactor.isEnabled(user.id)) {
    return res.json({ twoFactorRequired: true, ticket: createLoginTicket(user.id) });
  }
  res.json({ session: createSession(user.id) });
});

// 3. Sign-in, step 2: the code from the app, or a backup code
app.post("/login/2fa", async (req, res) => {
  const userId = readLoginTicket(req.body.ticket);
  if (!userId) return res.status(401).json({ error: "Sign in again" });

  const result = await twoFactor.verify(userId, req.body.code);
  if (!result.ok) {
    if (result.reason === "locked") {
      res.set("Retry-After", String(Math.ceil(result.retryAfterMs / 1000)));
      return res.status(429).json({ error: "Too many wrong codes. Try again later." });
    }
    return res.status(401).json({ error: "Wrong code", reason: result.reason });
  }
  res.json({ session: createSession(userId), backupCodesLeft: result.backupCodesLeft });
});
```

`currentUser`, `checkPassword`, `createLoginTicket`, `readLoginTicket` and `createSession` are your app's own. This example is type-checked in the repository ([tests/readme/examples.check.ts](tests/readme/examples.check.ts)).

## Stores

Each store saves one small record per user. Every write is a compare-and-set on a `version` field, which is what makes concurrent requests safe.

### MongoDB

```ts
const store = new MongoStore(db.collection("two_factor"));
await store.ensureIndexes(); // once at startup; safe to repeat
```

Works with the official `mongodb` driver and with Mongoose (`mongoose.connection.collection("two_factor")`). The user id is the document `_id`. `ensureIndexes()` adds a TTL index that deletes unconfirmed setups a day after they expire, so abandoned ones don't stay in the collection with their (encrypted) secret. Records of users with 2FA turned on are never deleted by it. Without the index everything still works; abandoned setups just stay.

### Redis

```ts
const store = new RedisStore(redisClient);                // node-redis v4+
const store = new RedisStore(fromIoredis(ioredisClient)); // ioredis
const store = new RedisStore(redisClient, { prefix: "myapp:2fa:" });
```

Writes run as a small Lua script, so they're atomic. Unconfirmed setups expire on their own a day after the setup expired; records of users with 2FA turned on never expire. Use Redis with persistence (AOF or RDB): losing these records turns two-factor authentication off for your users.

### Your own database

A store has two methods: `get(userId)` and `set(userId, expectedVersion, next)`, which writes only if the stored version is still `expectedVersion` (`0` means "no record yet"; `next = null` deletes). For example, PostgreSQL with a `jsonb` column:

```ts
// CREATE TABLE two_factor (user_id text PRIMARY KEY, data jsonb NOT NULL);
const postgresStore: TwoFactorStore = {
  async get(userId) {
    const { rows } = await pool.query("SELECT data FROM two_factor WHERE user_id = $1", [userId]);
    return rows[0]?.data ?? null;
  },
  async set(userId, expectedVersion, next) {
    if (expectedVersion === 0) {
      if (!next) return true;
      const { rowCount } = await pool.query(
        "INSERT INTO two_factor (user_id, data) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        [userId, next],
      );
      return rowCount === 1;
    }
    const { rowCount } = next
      ? await pool.query(
          "UPDATE two_factor SET data = $3 WHERE user_id = $1 AND (data->>'version')::int = $2",
          [userId, expectedVersion, next],
        )
      : await pool.query("DELETE FROM two_factor WHERE user_id = $1 AND (data->>'version')::int = $2", [
          userId,
          expectedVersion,
        ]);
    return rowCount === 1;
  },
};
```

Records may have a `deleteAfter` time (milliseconds since 1970): set on unconfirmed setups, `null` once 2FA is turned on. Your store can delete such records after that time (for example, a scheduled `DELETE … WHERE (data->>'deleteAfter')::bigint < $now`), or ignore it.

### In memory

`new MemoryStore()` is for tests only: it forgets everything on restart and isn't shared between servers.

## Options

| Option            | Default         | Description |
| :---------------- | :-------------- | :---------- |
| `issuer`          | **Required**    | Your app's name, shown in authenticator apps |
| `encryptionKey`   | **Required**    | 32-byte key (base64 or hex) that encrypts secrets. An array rotates keys: the first encrypts, all decrypt |
| `store`           | **Required**    | `MongoStore`, `RedisStore`, your own, or `MemoryStore` for tests |
| `maxAttempts`     | `5`             | Wrong codes in a row before the account locks. A whole number, at least 1 |
| `lockoutMs`       | 15 minutes      | How long a locked account refuses every code. More than 0 |
| `backupCodeCount` | `10`            | Backup codes created when turning it on, or regenerating. 0 to 100 |
| `setupTtlMs`      | 15 minutes      | How long a started setup can be confirmed. More than 0 |
| `window`          | `1`             | Periods before and after now to accept, for clocks that are a little off. 0 to 10 |
| `digits`          | `6`             | Code length, 6 to 10. Change only if your users' apps support it |
| `period`          | `30`            | Seconds per code. A whole number, at least 1 |
| `algorithm`       | `"SHA1"`        | `"SHA256"` and `"SHA512"` are supported, but many authenticator apps only support SHA1 |

Values outside these ranges throw a `TypeError` when `TwoFactor` is created, rather than misbehaving later (for example, `period: 0` would make every code fail).

## Results

Expected outcomes, such as a wrong code, are returned rather than thrown, so they're easy to handle:

| `reason`              | When | Extra fields |
| :-------------------- | :--- | :----------- |
| `"invalid-code"`      | The code is wrong | `attemptsLeft` |
| `"code-already-used"` | The code was right, but already used. Someone may be replaying it | `attemptsLeft` |
| `"locked"`            | Too many wrong codes in a row | `retryAfterMs` |
| `"not-enabled"`       | The user doesn't have two-factor authentication on | |
| `"no-setup"`          | `confirmSetup` without `startSetup` | |
| `"setup-expired"`     | `confirmSetup` after `setupTtlMs` | |

Mistakes in how the API is used, and problems with stored data, throw a `TwoFactorError` with a `code`: `ALREADY_ENABLED`, `DECRYPTION_FAILED`, `UNKNOWN_KEY` or `CONFLICT`.

## Security notes

- **Keep the encryption key out of the database,** for example in an environment variable or a secrets manager. Then a database leak alone doesn't reveal any secret.
- **Rotate keys** by putting the new key first: `encryptionKey: [newKey, oldKey]`. Each secret is re-encrypted with the new key the next time its user signs in. Remove the old key once that's happened for everyone, or `reset` the users who haven't signed in since.
- **Check the password first, and only create the session after `verify` succeeds.** The code step must not be skippable.
- **Also rate-limit sign-in by IP address.** The lockout protects each account; an IP limit protects against trying many accounts.
- **Ask for the code only after the password is right,** as in the example. Then strangers can't use the lockout to lock people out of their accounts.
- **Codes need a correct clock** on your server (use NTP). One period either side is accepted by default.
- **`reset` skips the code.** Only use it after confirming the person's identity another way.

Found a security problem? Please report it privately, see [SECURITY.md](SECURITY.md).

## Low-level helpers

The building blocks are exported too, for custom flows and tests:

```ts
import { generateSecret, generateTotp, verifyTotp, otpauthUri, generateEncryptionKey } from "two-factor-kit";

const secret = generateSecret();                   // base32, 20 random bytes
const code = generateTotp(secret);                 // the current 6-digit code
const step = verifyTotp(secret, code);             // the code's time step, or null
const uri = otpauthUri({ secret, issuer: "App", accountName: "ali@example.com" });
```

`generateTotp` is handy in your own tests: it gives the code an authenticator app would show.

## Contributing

Bug reports, new stores, documentation and tests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © Aarish Jafri

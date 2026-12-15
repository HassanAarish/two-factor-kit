/**
 * The README's examples, type-checked by `npm run typecheck` so they can't go out of date.
 * Never run: helpers your app would have are only declared.
 */
import express, { type Request, type Response } from "express";
import { MongoClient } from "mongodb";
import QRCode from "qrcode";
import { createClient } from "redis";
import { Redis } from "ioredis";
import {
  MongoStore,
  RedisStore,
  TwoFactor,
  fromIoredis,
  type TwoFactorRecord,
  type TwoFactorStore,
} from "../../src/index.js";

// Your app's own pieces
interface User {
  id: string;
  email: string;
}
declare function currentUser(req: Request): User; // from your session or auth middleware
declare function checkPassword(email: string, password: string): Promise<User | null>;
declare function createLoginTicket(userId: string): string; // short-lived, signed: "password OK, code pending"
declare function readLoginTicket(ticket: string): string | null; // the user id, or null if invalid or expired
declare function createSession(userId: string): string;

// ---- Quick start ----
const db = new MongoClient(process.env.MONGO_URL!).db("app");

const twoFactor = new TwoFactor({
  issuer: "LibraryHub", // shown in the authenticator app
  encryptionKey: process.env.TWO_FACTOR_KEY!, // 32 bytes, base64: generateEncryptionKey()
  store: new MongoStore(db.collection("two_factor")),
});

// ---- Express example ----
const app = express();
app.use(express.json());

// 1. Settings page: "Turn on two-factor authentication"
app.post("/2fa/setup", async (req: Request, res: Response) => {
  const user = currentUser(req);
  const { uri, secret } = await twoFactor.startSetup(user.id, { accountName: user.email });
  res.json({ qrCode: await QRCode.toDataURL(uri), secret });
});

// 2. The user scans the QR code and types the first code
app.post("/2fa/confirm", async (req: Request, res: Response) => {
  const result = await twoFactor.confirmSetup(currentUser(req).id, req.body.code);
  if (!result.ok) return res.status(400).json(result);
  res.json({ backupCodes: result.backupCodes }); // show once, ask the user to save them
});

// 3. Sign-in, step 1: the password
app.post("/login", async (req: Request, res: Response) => {
  const user = await checkPassword(req.body.email, req.body.password);
  if (!user) return res.status(401).json({ error: "Wrong email or password" });
  if (await twoFactor.isEnabled(user.id)) {
    return res.json({ twoFactorRequired: true, ticket: createLoginTicket(user.id) });
  }
  res.json({ session: createSession(user.id) });
});

// 3. Sign-in, step 2: the code from the app, or a backup code
app.post("/login/2fa", async (req: Request, res: Response) => {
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

// ---- Stores ----
const mongoStore = new MongoStore(db.collection("two_factor"));
await mongoStore.ensureIndexes(); // a real driver collection has createIndex
const redis = createClient({ url: process.env.REDIS_URL });
const nodeRedisStore = new RedisStore(redis);
const ioredisStore = new RedisStore(fromIoredis(new Redis(process.env.REDIS_URL!)));
void mongoStore;
void nodeRedisStore;
void ioredisStore;

// ---- Your own store: PostgreSQL ----
declare const pool: {
  query(sql: string, values: unknown[]): Promise<{ rows: { data: TwoFactorRecord }[]; rowCount: number | null }>;
};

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
void postgresStore;

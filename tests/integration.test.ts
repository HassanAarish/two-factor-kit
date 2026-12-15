/**
 * Runs against real databases. Set MONGO_URL and/or REDIS_URL (CI starts both):
 *   MONGO_URL=mongodb://127.0.0.1:27017 REDIS_URL=redis://127.0.0.1:6379/0 npm run test:integration
 * Without them, these tests are skipped.
 */
import { Redis as IORedis } from "ioredis";
import { MongoClient } from "mongodb";
import { createClient } from "redis";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import {
  MongoStore,
  RedisStore,
  TwoFactor,
  fromIoredis,
  generateEncryptionKey,
  generateTotp,
  type TwoFactorStore,
} from "../src/index.js";
import { storeContract, uniqueUser } from "./store-contract.js";

const { MONGO_URL, REDIS_URL } = process.env;

/** End-to-end flows through TwoFactor, with a real store. */
function flows(name: string, getStore: () => TwoFactorStore) {
  describe(`${name}: TwoFactor end to end`, () => {
    const make = () => new TwoFactor({ issuer: "LibraryHub", encryptionKey: generateEncryptionKey(), store: getStore() });

    test("set up, sign in, use a backup code, turn off", async () => {
      const twoFactor = make();
      const user = uniqueUser();
      const { secret } = await twoFactor.startSetup(user, { accountName: "ali@example.com" });
      const plain = secret.replace(/ /g, "");
      const setup = await twoFactor.confirmSetup(user, generateTotp(plain));
      if (!setup.ok) throw new Error(setup.reason);

      expect(await twoFactor.verify(user, setup.backupCodes[0]!)).toMatchObject({ ok: true, backupCodesLeft: 9 });
      expect(await twoFactor.verify(user, setup.backupCodes[0]!)).toMatchObject({ ok: false });
      expect(await twoFactor.disable(user, setup.backupCodes[1]!)).toMatchObject({ ok: true });
      expect(await twoFactor.isEnabled(user)).toBe(false);
    });

    test("of 20 simultaneous uses of one backup code, exactly one succeeds", async () => {
      const twoFactor = make();
      const user = uniqueUser();
      const { secret } = await twoFactor.startSetup(user, { accountName: "a" });
      const setup = await twoFactor.confirmSetup(user, generateTotp(secret.replace(/ /g, "")));
      if (!setup.ok) throw new Error(setup.reason);

      const results = await Promise.all(Array.from({ length: 20 }, () => twoFactor.verify(user, setup.backupCodes[0]!)));
      expect(results.filter((result) => result.ok)).toHaveLength(1);
    });
  });
}

describe.skipIf(!MONGO_URL)("MongoDB", () => {
  let client: MongoClient;
  const collection = () => client.db("two_factor_kit_test").collection("two_factor");

  beforeAll(async () => {
    client = await MongoClient.connect(MONGO_URL!);
  });
  afterAll(async () => {
    await client?.db("two_factor_kit_test").dropDatabase();
    await client?.close();
  });

  storeContract("MongoStore (real MongoDB)", () => new MongoStore(collection()));
  flows("MongoStore", () => new MongoStore(collection()));

  test("ensureIndexes adds a TTL index; only unconfirmed setups carry the expiresAt it uses", async () => {
    const store = new MongoStore(collection());
    await store.ensureIndexes();
    await store.ensureIndexes(); // safe to repeat
    const ttl = (await collection().indexes()).find((index) => "expiresAt" in index.key);
    expect(ttl?.expireAfterSeconds).toBe(0);

    const twoFactor = new TwoFactor({ issuer: "x", encryptionKey: generateEncryptionKey(), store });
    const user = uniqueUser();
    const { secret } = await twoFactor.startSetup(user, { accountName: "a" });
    expect((await collection().findOne({ _id: user as never }))?.expiresAt).toBeInstanceOf(Date);
    await twoFactor.confirmSetup(user, generateTotp(secret.replace(/ /g, "")));
    expect(await collection().findOne({ _id: user as never })).not.toHaveProperty("expiresAt");
  });
});

describe.skipIf(!REDIS_URL)("Redis", () => {
  const nodeRedis = createClient({ url: REDIS_URL });
  let ioredis: IORedis;

  beforeAll(async () => {
    await nodeRedis.connect();
    ioredis = new IORedis(REDIS_URL!);
  });
  afterAll(async () => {
    for (const key of await nodeRedis.keys("two-factor-kit-test:*")) await nodeRedis.del(key);
    await nodeRedis.quit();
    ioredis?.disconnect();
  });

  const options = { prefix: "two-factor-kit-test:" };
  storeContract("RedisStore (real Redis, node-redis)", () => new RedisStore(nodeRedis, options));
  storeContract("RedisStore (real Redis, ioredis)", () => new RedisStore(fromIoredis(ioredis), options));
  flows("RedisStore (node-redis)", () => new RedisStore(nodeRedis, options));
  flows("RedisStore (ioredis)", () => new RedisStore(fromIoredis(ioredis), options));

  for (const [name, client] of [
    ["node-redis", () => nodeRedis],
    ["ioredis", () => fromIoredis(ioredis)],
  ] as const) {
    test(`an unconfirmed setup's key expires; once 2FA is on it doesn't (${name})`, async () => {
      const store = new RedisStore(client(), options);
      const twoFactor = new TwoFactor({ issuer: "x", encryptionKey: generateEncryptionKey(), store });
      const user = uniqueUser();
      const key = `${options.prefix}${user}`;

      const { secret } = await twoFactor.startSetup(user, { accountName: "a" });
      const ttl = await nodeRedis.pTTL(key);
      // 15 minutes of setup + 1 day before the store may delete it.
      expect(ttl).toBeGreaterThan(24 * 60 * 60_000);
      expect(ttl).toBeLessThanOrEqual(24 * 60 * 60_000 + 15 * 60_000);

      await twoFactor.confirmSetup(user, generateTotp(secret.replace(/ /g, "")));
      expect(await nodeRedis.pTTL(key)).toBe(-1); // exists, with no expiry
    });
  }
});

import { describe, expect, test } from "vitest";
import {
  MemoryStore,
  MongoStore,
  RedisStore,
  fromIoredis,
  type IoredisLike,
  type MongoCollectionLike,
  type RedisClientLike,
} from "../src/index.js";
import { sampleRecord, storeContract } from "./store-contract.js";

/** An in-memory stand-in for a MongoDB collection with a unique _id. */
function fakeCollection(): MongoCollectionLike {
  const docs = new Map<string, Record<string, unknown>>();
  const matches = (filter: { _id: string; version?: number }) => {
    const doc = docs.get(filter._id);
    return doc && (filter.version === undefined || doc.version === filter.version) ? doc : undefined;
  };
  return {
    async findOne(filter) {
      const doc = matches(filter);
      return doc ? structuredClone(doc) : null;
    },
    async insertOne(doc) {
      if (docs.has(doc._id)) throw Object.assign(new Error("E11000 duplicate key"), { code: 11000 });
      docs.set(doc._id, structuredClone(doc));
    },
    async replaceOne(filter, replacement) {
      if (!matches(filter)) return { matchedCount: 0 };
      docs.set(filter._id, structuredClone(replacement));
      return { matchedCount: 1 };
    },
    async deleteOne(filter) {
      if (!matches(filter)) return { deletedCount: 0 };
      docs.delete(filter._id);
      return { deletedCount: 1 };
    },
  };
}

/** Runs the compare-and-set the store's Lua script does, the way Redis would. */
function compareAndSet(values: Map<string, string>, key: string, expected: string, next: string): number {
  const current = values.get(key);
  const version = current ? (JSON.parse(current) as { version: number }).version : 0;
  if (version !== Number(expected)) return 0;
  if (next === "") values.delete(key);
  else values.set(key, next);
  return 1;
}

/** A stand-in for a node-redis client. */
function fakeNodeRedis(): RedisClientLike & { values: Map<string, string> } {
  const values = new Map<string, string>();
  return {
    values,
    async get(key) {
      return values.get(key) ?? null;
    },
    async eval(script, { keys, arguments: args }) {
      expect(script).toContain("cjson.decode");
      return compareAndSet(values, keys[0]!, args[0]!, args[1]!);
    },
  };
}

/** A stand-in for an ioredis client: eval(script, numKeys, ...keys, ...args). */
function fakeIoredis(): IoredisLike {
  const values = new Map<string, string>();
  return {
    async get(key) {
      return values.get(key) ?? null;
    },
    async eval(_script: string, numKeys: number, ...rest: string[]) {
      expect(numKeys).toBe(1);
      const [key, expected, next] = rest;
      return compareAndSet(values, key!, expected!, next!);
    },
  };
}

storeContract("MemoryStore", () => new MemoryStore());
storeContract("MongoStore", () => new MongoStore(fakeCollection()));
storeContract("RedisStore (node-redis)", () => new RedisStore(fakeNodeRedis()));
storeContract("RedisStore (ioredis)", () => new RedisStore(fromIoredis(fakeIoredis())));

describe("store details", () => {
  test("MemoryStore returns copies, so changing them doesn't change what's stored", async () => {
    const store = new MemoryStore();
    await store.set("u", 0, sampleRecord(1));
    const record = (await store.get("u"))!;
    record.backupCodes.push("extra");
    expect((await store.get("u"))!.backupCodes).toEqual(["hash-1", "hash-2"]);
  });

  test("MongoStore uses the user id as _id and doesn't return it", async () => {
    const collection = fakeCollection();
    await new MongoStore(collection).set("user-1", 0, sampleRecord(1));
    expect(await collection.findOne({ _id: "user-1" })).toMatchObject({ _id: "user-1", version: 1 });
    expect(await new MongoStore(collection).get("user-1")).not.toHaveProperty("_id");
  });

  test("MongoStore passes on errors other than duplicate keys", async () => {
    const collection = fakeCollection();
    collection.insertOne = async () => {
      throw new Error("connection lost");
    };
    await expect(new MongoStore(collection).set("u", 0, sampleRecord(1))).rejects.toThrow("connection lost");
  });

  test("RedisStore prefixes keys", async () => {
    const client = fakeNodeRedis();
    await new RedisStore(client).set("user-1", 0, sampleRecord(1));
    await new RedisStore(client, { prefix: "app:2fa:" }).set("user-1", 0, sampleRecord(1));
    expect([...client.values.keys()]).toEqual(["two-factor-kit:user-1", "app:2fa:user-1"]);
  });

  test("RedisStore expires a record at its deleteAfter, and only then", async () => {
    const calls: string[][] = [];
    const client = fakeNodeRedis();
    const evalOriginal = client.eval.bind(client);
    client.eval = async (script, options) => {
      calls.push(options.arguments);
      return evalOriginal(script, options);
    };
    const store = new RedisStore(client);
    await store.set("u", 0, { ...sampleRecord(1), status: "pending", deleteAfter: 1_900_000_000_000 });
    await store.set("u", 1, { ...sampleRecord(2), deleteAfter: null });
    await store.set("v", 0, sampleRecord(1)); // a record without deleteAfter (written by 0.2.0)
    expect(calls.map((args) => args[2])).toEqual(["1900000000000", "", ""]);
  });

  test("MongoStore adds an expiresAt date only to records with a deleteAfter, and get() hides it", async () => {
    const collection = fakeCollection();
    const store = new MongoStore(collection);
    await store.set("u", 0, { ...sampleRecord(1), status: "pending", deleteAfter: 1_900_000_000_000 });
    expect(await collection.findOne({ _id: "u" })).toMatchObject({ expiresAt: new Date(1_900_000_000_000) });
    expect(await store.get("u")).not.toHaveProperty("expiresAt");
    expect((await store.get("u"))!.deleteAfter).toBe(1_900_000_000_000);

    // Turned on: the replacement has no expiresAt, so the TTL index no longer applies.
    await store.set("u", 1, { ...sampleRecord(2), deleteAfter: null });
    expect(await collection.findOne({ _id: "u" })).not.toHaveProperty("expiresAt");
  });

  test("MongoStore.ensureIndexes creates the TTL index on expiresAt", async () => {
    const created: unknown[][] = [];
    const collection = { ...fakeCollection(), createIndex: async (...args: unknown[]) => void created.push(args) };
    await new MongoStore(collection).ensureIndexes();
    expect(created).toEqual([[{ expiresAt: 1 }, { expireAfterSeconds: 0 }]]);
    await expect(new MongoStore(fakeCollection()).ensureIndexes()).rejects.toThrow(/createIndex/);
  });

  test("stores need their client", () => {
    expect(() => new MongoStore(undefined as never)).toThrow(/needs a collection/);
    expect(() => new RedisStore(undefined as never)).toThrow(/needs a Redis client/);
  });
});

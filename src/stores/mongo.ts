import type { TwoFactorRecord, TwoFactorStore } from "../types.js";

/* eslint-disable @typescript-eslint/no-explicit-any */
/**
 * The parts of a MongoDB collection this store uses. Any collection from the official
 * `mongodb` driver fits (`db.collection("two_factor")`), as does one from Mongoose
 * (`mongoose.connection.collection("two_factor")`).
 *
 * Parameters are typed loosely on purpose: a default `Collection<Document>` expects an
 * ObjectId `_id`, but this store uses your user id (a string) as `_id`.
 */
export interface MongoCollectionLike {
  findOne(filter: any, ...rest: any[]): Promise<unknown>;
  insertOne(doc: any, ...rest: any[]): Promise<unknown>;
  replaceOne(filter: any, replacement: any, ...rest: any[]): Promise<{ matchedCount: number }>;
  deleteOne(filter: any, ...rest: any[]): Promise<{ deletedCount: number }>;
  /** Optional: only `ensureIndexes()` uses it. */
  createIndex?(spec: any, options?: any): Promise<unknown>;
}
/* eslint-enable @typescript-eslint/no-explicit-any */

/**
 * The document stored for a record: the record itself, plus `expiresAt` (a Date) when it
 * has a `deleteAfter`. MongoDB's TTL index needs a Date field; documents without one,
 * like those of users with 2FA turned on, are never removed by it.
 */
const toDocument = (userId: string, record: TwoFactorRecord) =>
  record.deleteAfter ? { _id: userId, ...record, expiresAt: new Date(record.deleteAfter) } : { _id: userId, ...record };

const isDuplicateKeyError = (error: unknown): boolean =>
  typeof error === "object" && error !== null && (error as { code?: unknown }).code === 11000;

/**
 * Keeps records in a MongoDB collection, one document per user, with the user id as `_id`.
 *
 * ```ts
 * const store = new MongoStore(db.collection("two_factor"));
 * ```
 *
 * Every write matches on `{ _id, version }`, so it's atomic and safe with several servers.
 *
 * Call `ensureIndexes()` once at startup so unconfirmed setups are deleted a day after they
 * expire (a TTL index on `expiresAt`). Without it everything still works; abandoned setups
 * just stay in the collection.
 */
export class MongoStore implements TwoFactorStore {
  readonly #collection: MongoCollectionLike;

  constructor(collection: MongoCollectionLike) {
    if (!collection) throw new TypeError("two-factor-kit: MongoStore needs a collection.");
    this.#collection = collection;
  }

  /**
   * Creates the TTL index that deletes unconfirmed setups once their `expiresAt` has passed.
   * Safe to call on every start. Records of users with 2FA turned on have no `expiresAt`,
   * so the index never touches them.
   */
  async ensureIndexes(): Promise<void> {
    if (typeof this.#collection.createIndex !== "function") {
      throw new TypeError("two-factor-kit: ensureIndexes needs a collection with createIndex.");
    }
    await this.#collection.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  }

  async get(userId: string): Promise<TwoFactorRecord | null> {
    const doc = (await this.#collection.findOne({ _id: userId })) as
      | (TwoFactorRecord & { _id?: unknown; expiresAt?: unknown })
      | null;
    if (!doc) return null;
    const { _id, expiresAt, ...record } = doc;
    void _id;
    void expiresAt; // storage only: the record has deleteAfter
    return record;
  }

  async set(userId: string, expectedVersion: number, next: TwoFactorRecord | null): Promise<boolean> {
    if (expectedVersion === 0) {
      if (!next) return (await this.get(userId)) === null; // nothing to delete
      try {
        await this.#collection.insertOne(toDocument(userId, next));
        return true;
      } catch (error) {
        if (isDuplicateKeyError(error)) return false; // created by another request first
        throw error;
      }
    }
    if (!next) {
      const { deletedCount } = await this.#collection.deleteOne({ _id: userId, version: expectedVersion });
      return deletedCount === 1;
    }
    const { matchedCount } = await this.#collection.replaceOne(
      { _id: userId, version: expectedVersion },
      // A replacement without expiresAt removes it, so a record turned on is kept for good.
      toDocument(userId, next),
    );
    return matchedCount === 1;
  }
}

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
}
/* eslint-enable @typescript-eslint/no-explicit-any */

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
 * No extra index is needed: `_id` is always unique.
 */
export class MongoStore implements TwoFactorStore {
  readonly #collection: MongoCollectionLike;

  constructor(collection: MongoCollectionLike) {
    if (!collection) throw new TypeError("two-factor-kit: MongoStore needs a collection.");
    this.#collection = collection;
  }

  async get(userId: string): Promise<TwoFactorRecord | null> {
    const doc = (await this.#collection.findOne({ _id: userId })) as (TwoFactorRecord & { _id?: unknown }) | null;
    if (!doc) return null;
    const { _id, ...record } = doc;
    void _id;
    return record;
  }

  async set(userId: string, expectedVersion: number, next: TwoFactorRecord | null): Promise<boolean> {
    if (expectedVersion === 0) {
      if (!next) return (await this.get(userId)) === null; // nothing to delete
      try {
        await this.#collection.insertOne({ _id: userId, ...next });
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
      { _id: userId, ...next },
    );
    return matchedCount === 1;
  }
}

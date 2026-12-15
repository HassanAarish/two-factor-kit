import type { TwoFactorRecord, TwoFactorStore } from "../types.js";

/**
 * The parts of a Redis client this store uses, in the shape of the official `redis`
 * (node-redis v4+) client. For `ioredis`, wrap the client with `fromIoredis()`.
 */
export interface RedisClientLike {
  get(key: string): Promise<string | null>;
  eval(script: string, options: { keys: string[]; arguments: string[] }): Promise<unknown>;
}

/** The parts of an ioredis client that `fromIoredis` uses. */
export interface IoredisLike {
  get(key: string): Promise<string | null>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  eval(...args: any[]): Promise<unknown>;
}

/** Adapts an `ioredis` client to the shape RedisStore expects. */
export function fromIoredis(client: IoredisLike): RedisClientLike {
  return {
    get: (key) => client.get(key),
    eval: (script, { keys, arguments: args }) => client.eval(script, keys.length, ...keys, ...args),
  };
}

/**
 * Compare-and-set in one step on the Redis server: write (or delete, when the new value is
 * empty) only if the stored record's version is the expected one. ARGV[3], when given, is
 * the record's `deleteAfter` (milliseconds since 1970): the key expires then. A plain SET
 * removes any earlier expiry, so a record that's kept for good never inherits one.
 */
const COMPARE_AND_SET = `
local current = redis.call("GET", KEYS[1])
local version = 0
if current then version = cjson.decode(current).version end
if version ~= tonumber(ARGV[1]) then return 0 end
if ARGV[2] == "" then
  redis.call("DEL", KEYS[1])
else
  redis.call("SET", KEYS[1], ARGV[2])
  if ARGV[3] ~= "" then redis.call("PEXPIREAT", KEYS[1], ARGV[3]) end
end
return 1
`;

export interface RedisStoreOptions {
  /** Key prefix. Default: "two-factor-kit:". */
  prefix?: string;
}

/**
 * Keeps records in Redis, one JSON value per user. Writes run as a small Lua script, so
 * they're atomic and safe with several servers.
 *
 * ```ts
 * const store = new RedisStore(redisClient);           // node-redis
 * const store = new RedisStore(fromIoredis(ioredis));  // ioredis
 * ```
 *
 * Use Redis with persistence (AOF or RDB): losing these records turns two-factor
 * authentication off for your users.
 *
 * Unconfirmed setups expire on their own a day after the setup expired (see
 * `TwoFactorRecord.deleteAfter`). Records of users with 2FA turned on never expire.
 */
export class RedisStore implements TwoFactorStore {
  readonly #client: RedisClientLike;
  readonly #prefix: string;

  constructor(client: RedisClientLike, options: RedisStoreOptions = {}) {
    if (!client) throw new TypeError("two-factor-kit: RedisStore needs a Redis client.");
    this.#client = client;
    this.#prefix = options.prefix ?? "two-factor-kit:";
  }

  async get(userId: string): Promise<TwoFactorRecord | null> {
    const value = await this.#client.get(this.#prefix + userId);
    return value ? (JSON.parse(value) as TwoFactorRecord) : null;
  }

  async set(userId: string, expectedVersion: number, next: TwoFactorRecord | null): Promise<boolean> {
    const result = await this.#client.eval(COMPARE_AND_SET, {
      keys: [this.#prefix + userId],
      arguments: [
        String(expectedVersion),
        next ? JSON.stringify(next) : "",
        next?.deleteAfter ? String(Math.floor(next.deleteAfter)) : "",
      ],
    });
    return Number(result) === 1;
  }
}

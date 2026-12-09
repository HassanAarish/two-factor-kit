import { describe, expect, test } from "vitest";
import type { TwoFactorRecord, TwoFactorStore } from "../src/index.js";

/** A record as two-factor-kit writes it. */
export function sampleRecord(version: number, changes: Partial<TwoFactorRecord> = {}): TwoFactorRecord {
  return {
    version,
    status: "enabled",
    secret: "v1.abcd1234.iv.tag.data",
    createdAt: 1_700_000_000_000,
    enabledAt: 1_700_000_060_000,
    lastUsedStep: 56_666_668,
    backupCodeSalt: "salt",
    backupCodes: ["hash-1", "hash-2"],
    failedAttempts: 0,
    lockedUntil: null,
    ...changes,
  };
}

let counter = 0;
/** A user id no other test uses, so tests can share a database. */
export const uniqueUser = (): string => `user-${Date.now()}-${++counter}`;

/**
 * What every store must do. Run against each store, and against real databases in the
 * integration tests.
 */
export function storeContract(name: string, makeStore: () => TwoFactorStore | Promise<TwoFactorStore>): void {
  describe(`${name} (store contract)`, () => {
    test("returns null for an unknown user", async () => {
      const store = await makeStore();
      expect(await store.get(uniqueUser())).toBeNull();
    });

    test("creates a record only when none exists (expected version 0)", async () => {
      const store = await makeStore();
      const user = uniqueUser();
      expect(await store.set(user, 0, sampleRecord(1))).toBe(true);
      expect(await store.get(user)).toEqual(sampleRecord(1));
      expect(await store.set(user, 0, sampleRecord(1, { status: "pending" }))).toBe(false);
      expect(await store.get(user)).toEqual(sampleRecord(1));
    });

    test("replaces a record only when its version matches", async () => {
      const store = await makeStore();
      const user = uniqueUser();
      await store.set(user, 0, sampleRecord(1));
      expect(await store.set(user, 1, sampleRecord(2, { failedAttempts: 1 }))).toBe(true);
      expect(await store.set(user, 1, sampleRecord(2, { failedAttempts: 9 }))).toBe(false); // stale version
      expect(await store.get(user)).toEqual(sampleRecord(2, { failedAttempts: 1 }));
    });

    test("deletes a record only when its version matches", async () => {
      const store = await makeStore();
      const user = uniqueUser();
      await store.set(user, 0, sampleRecord(1));
      expect(await store.set(user, 7, null)).toBe(false);
      expect(await store.get(user)).not.toBeNull();
      expect(await store.set(user, 1, null)).toBe(true);
      expect(await store.get(user)).toBeNull();
    });

    test("keeps every field, including nulls, arrays and large numbers", async () => {
      const store = await makeStore();
      const user = uniqueUser();
      const record = sampleRecord(1, { lastUsedStep: null, lockedUntil: 1_800_000_000_000, backupCodes: [] });
      await store.set(user, 0, record);
      expect(await store.get(user)).toEqual(record);
    });

    test("records are separate per user", async () => {
      const store = await makeStore();
      const [a, b] = [uniqueUser(), uniqueUser()];
      await store.set(a, 0, sampleRecord(1, { failedAttempts: 1 }));
      await store.set(b, 0, sampleRecord(1, { failedAttempts: 2 }));
      expect((await store.get(a))?.failedAttempts).toBe(1);
      expect((await store.get(b))?.failedAttempts).toBe(2);
    });

    test("of many concurrent writes with the same expected version, exactly one wins", async () => {
      const store = await makeStore();
      const user = uniqueUser();
      await store.set(user, 0, sampleRecord(1));
      const results = await Promise.all(
        Array.from({ length: 20 }, (_, i) => store.set(user, 1, sampleRecord(2, { failedAttempts: i }))),
      );
      expect(results.filter(Boolean)).toHaveLength(1);
      expect((await store.get(user))?.failedAttempts).toBe(results.indexOf(true));
    });
  });
}

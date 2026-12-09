import type { TwoFactorRecord, TwoFactorStore } from "../types.js";

/**
 * Keeps records in memory. For tests and trying things out only: everything is lost
 * when the process stops, and it isn't shared between servers.
 */
export class MemoryStore implements TwoFactorStore {
  readonly #records = new Map<string, TwoFactorRecord>();

  async get(userId: string): Promise<TwoFactorRecord | null> {
    const record = this.#records.get(userId);
    // Copies, like a database would return, so callers can't change stored data by accident.
    return record ? structuredClone(record) : null;
  }

  async set(userId: string, expectedVersion: number, next: TwoFactorRecord | null): Promise<boolean> {
    // No await between the check and the write, so this is atomic in a single process.
    const currentVersion = this.#records.get(userId)?.version ?? 0;
    if (currentVersion !== expectedVersion) return false;
    if (next) this.#records.set(userId, structuredClone(next));
    else this.#records.delete(userId);
    return true;
  }
}

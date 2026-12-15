import { describe, expect, test } from "vitest";
import {
  MemoryStore,
  TwoFactor,
  TwoFactorError,
  generateEncryptionKey,
  generateTotp,
  type TwoFactorOptions,
  type TwoFactorStore,
} from "../src/index.js";

const START = Date.UTC(2026, 11, 9, 10, 0, 0); // on a 30-second boundary

/** A TwoFactor with an in-memory store and a clock the test controls. */
function setup(options: Partial<TwoFactorOptions> = {}) {
  let now = START;
  const store = options.store ?? new MemoryStore();
  const twoFactor = new TwoFactor({
    issuer: "LibraryHub",
    encryptionKey: options.encryptionKey ?? generateEncryptionKey(),
    store,
    now: () => now,
    ...options,
  });
  return {
    twoFactor,
    store,
    /** Moves the clock forward. */
    advance: (ms: number) => {
      now += ms;
    },
    now: () => now,
  };
}

/** Starts and confirms setup, returning the plain secret and the backup codes. */
async function enable(t: ReturnType<typeof setup>, userId = "user-1") {
  const { secret, uri } = await t.twoFactor.startSetup(userId, { accountName: "ali@example.com" });
  const plain = secret.replace(/ /g, "");
  const confirmed = await t.twoFactor.confirmSetup(userId, generateTotp(plain, { now: t.now() }));
  if (!confirmed.ok) throw new Error(`setup failed: ${confirmed.reason}`);
  t.advance(30_000); // the next sign-in gets a fresh code
  return { secret: plain, uri, backupCodes: confirmed.backupCodes };
}

const codeAt = (secret: string, t: ReturnType<typeof setup>) => generateTotp(secret, { now: t.now() });
const wrongCode = (secret: string, t: ReturnType<typeof setup>) =>
  String((Number(codeAt(secret, t)) + 1) % 1_000_000).padStart(6, "0");

describe("cleaning up unconfirmed setups", () => {
  const DAY = 24 * 60 * 60_000;

  test("an unconfirmed setup may be deleted by the store a day after it expires", async () => {
    const t = setup();
    await t.twoFactor.startSetup("user-1", { accountName: "a" });
    expect((await t.store.get("user-1"))!.deleteAfter).toBe(START + 15 * 60_000 + DAY);

    // Wrong codes during setup change the record, but not when it may be deleted.
    await t.twoFactor.confirmSetup("user-1", "000000");
    expect((await t.store.get("user-1"))!.deleteAfter).toBe(START + 15 * 60_000 + DAY);
  });

  test("turning 2FA on keeps the record for good, also after later changes", async () => {
    const t = setup();
    const { backupCodes } = await enable(t);
    expect((await t.store.get("user-1"))!.deleteAfter).toBeNull();
    await t.twoFactor.verify("user-1", backupCodes[0]!);
    expect((await t.store.get("user-1"))!.deleteAfter).toBeNull();
  });

  test("records stored before deleteAfter existed still work", async () => {
    const t = setup();
    const { secret } = await enable(t);
    const stored = (await t.store.get("user-1"))!;
    delete stored.deleteAfter; // as written by 0.2.0
    await t.store.set("user-1", stored.version, { ...stored, version: stored.version + 1 });
    expect(await t.twoFactor.verify("user-1", codeAt(secret, t))).toMatchObject({ ok: true });
  });
});

describe("setup", () => {
  test("startSetup gives a QR link and a secret, and nothing is on yet", async () => {
    const t = setup();
    const details = await t.twoFactor.startSetup("user-1", { accountName: "ali@example.com" });

    expect(details.secret).toMatch(/^([A-Z2-7]{4} ){7}[A-Z2-7]{4}$/);
    expect(details.uri).toBe(
      `otpauth://totp/LibraryHub:ali%40example.com?secret=${details.secret.replace(/ /g, "")}&issuer=LibraryHub&algorithm=SHA1&digits=6&period=30`,
    );
    expect(details.expiresAt).toEqual(new Date(START + 15 * 60_000));
    expect(await t.twoFactor.status("user-1")).toEqual({ enabled: false, pending: true, backupCodesLeft: 0, lockedUntil: null });
  });

  test("the secret is stored encrypted", async () => {
    const t = setup();
    const { secret } = await t.twoFactor.startSetup("user-1", { accountName: "ali@example.com" });
    const stored = JSON.stringify(await t.store.get("user-1"));
    expect(stored).not.toContain(secret.replace(/ /g, ""));
  });

  test("confirmSetup turns it on with the first code, and returns 10 backup codes", async () => {
    const t = setup();
    const { secret, backupCodes } = await enable(t);
    expect(backupCodes).toHaveLength(10);
    expect(new Set(backupCodes).size).toBe(10);
    expect(await t.twoFactor.status("user-1")).toEqual({ enabled: true, pending: false, backupCodesLeft: 10, lockedUntil: null });
    expect(await t.twoFactor.isEnabled("user-1")).toBe(true);

    const stored = JSON.stringify(await t.store.get("user-1"));
    for (const code of backupCodes) expect(stored).not.toContain(code.replace(/-/g, ""));
    expect(secret).toHaveLength(32);
  });

  test("a wrong first code keeps it off and counts as a wrong attempt", async () => {
    const t = setup();
    const { secret } = await t.twoFactor.startSetup("user-1", { accountName: "a" });
    const result = await t.twoFactor.confirmSetup("user-1", wrongCode(secret.replace(/ /g, ""), t));
    expect(result).toEqual({ ok: false, reason: "invalid-code", attemptsLeft: 4 });
    expect(await t.twoFactor.isEnabled("user-1")).toBe(false);
  });

  test("the first code also works as a sign-in code once only", async () => {
    const t = setup();
    const { secret } = await t.twoFactor.startSetup("user-1", { accountName: "a" });
    const code = generateTotp(secret.replace(/ /g, ""), { now: t.now() });
    await t.twoFactor.confirmSetup("user-1", code);
    expect(await t.twoFactor.verify("user-1", code)).toMatchObject({ ok: false, reason: "code-already-used" });
  });

  test("confirmSetup without startSetup, or after it expired", async () => {
    const t = setup();
    expect(await t.twoFactor.confirmSetup("user-1", "123456")).toEqual({ ok: false, reason: "no-setup" });

    const { secret } = await t.twoFactor.startSetup("user-1", { accountName: "a" });
    t.advance(15 * 60_000);
    const late = await t.twoFactor.confirmSetup("user-1", codeAt(secret.replace(/ /g, ""), t));
    expect(late).toEqual({ ok: false, reason: "setup-expired" });
    expect(await t.store.get("user-1")).toBeNull(); // the unused secret is removed
  });

  test("starting setup again replaces the unconfirmed secret", async () => {
    const t = setup();
    const first = await t.twoFactor.startSetup("user-1", { accountName: "a" });
    const second = await t.twoFactor.startSetup("user-1", { accountName: "a" });
    expect(second.secret).not.toBe(first.secret);
    const result = await t.twoFactor.confirmSetup("user-1", codeAt(first.secret.replace(/ /g, ""), t));
    expect(result).toMatchObject({ ok: false, reason: "invalid-code" });
  });

  test("startSetup and confirmSetup throw ALREADY_ENABLED once it's on", async () => {
    const t = setup();
    await enable(t);
    await expect(t.twoFactor.startSetup("user-1", { accountName: "a" })).rejects.toMatchObject({ code: "ALREADY_ENABLED" });
    await expect(t.twoFactor.confirmSetup("user-1", "123456")).rejects.toBeInstanceOf(TwoFactorError);
  });
});

describe("verify", () => {
  test("accepts the current code from the authenticator app", async () => {
    const t = setup();
    const { secret } = await enable(t);
    expect(await t.twoFactor.verify("user-1", codeAt(secret, t))).toEqual({ ok: true, method: "totp", backupCodesLeft: 10 });
  });

  test("accepts codes with spaces, and the previous code for slow typists", async () => {
    const t = setup();
    const { secret } = await enable(t);
    const code = codeAt(secret, t);
    t.advance(30_000);
    expect(await t.twoFactor.verify("user-1", ` ${code.slice(0, 3)} ${code.slice(3)} `)).toMatchObject({ ok: true });
  });

  test("each code works once (replay protection), and so do older codes", async () => {
    const t = setup();
    const { secret } = await enable(t);
    const code = codeAt(secret, t);
    expect(await t.twoFactor.verify("user-1", code)).toMatchObject({ ok: true });
    expect(await t.twoFactor.verify("user-1", code)).toEqual({ ok: false, reason: "code-already-used", attemptsLeft: 4 });

    // The code from the period before was never used, but it's older than one that was
    const previous = generateTotp(secret, { now: t.now() - 30_000 });
    expect(await t.twoFactor.verify("user-1", previous)).toMatchObject({ ok: false, reason: "code-already-used" });

    t.advance(30_000);
    expect(await t.twoFactor.verify("user-1", codeAt(secret, t))).toMatchObject({ ok: true });
  });

  test("refuses wrong codes and counts down the attempts left", async () => {
    const t = setup();
    const { secret } = await enable(t);
    expect(await t.twoFactor.verify("user-1", wrongCode(secret, t))).toEqual({ ok: false, reason: "invalid-code", attemptsLeft: 4 });
    expect(await t.twoFactor.verify("user-1", "nonsense")).toEqual({ ok: false, reason: "invalid-code", attemptsLeft: 3 });
    expect(await t.twoFactor.verify("user-1", "")).toEqual({ ok: false, reason: "invalid-code", attemptsLeft: 2 });
  });

  test("a correct code resets the wrong attempts", async () => {
    const t = setup();
    const { secret } = await enable(t);
    await t.twoFactor.verify("user-1", wrongCode(secret, t));
    await t.twoFactor.verify("user-1", wrongCode(secret, t));
    await t.twoFactor.verify("user-1", codeAt(secret, t));
    expect(await t.twoFactor.verify("user-1", wrongCode(secret, t))).toMatchObject({ attemptsLeft: 4 });
  });

  test("locks the account after 5 wrong codes, then even the right code is refused until it expires", async () => {
    const t = setup();
    const { secret, backupCodes } = await enable(t);
    for (let i = 0; i < 4; i++) await t.twoFactor.verify("user-1", wrongCode(secret, t));
    expect(await t.twoFactor.verify("user-1", wrongCode(secret, t))).toEqual({ ok: false, reason: "locked", retryAfterMs: 15 * 60_000 });

    t.advance(60_000);
    expect(await t.twoFactor.verify("user-1", codeAt(secret, t))).toEqual({ ok: false, reason: "locked", retryAfterMs: 14 * 60_000 });
    expect(await t.twoFactor.verify("user-1", backupCodes[0]!)).toMatchObject({ reason: "locked" });
    expect((await t.twoFactor.status("user-1")).lockedUntil).toEqual(new Date(t.now() + 14 * 60_000));

    t.advance(14 * 60_000);
    expect(await t.twoFactor.verify("user-1", codeAt(secret, t))).toMatchObject({ ok: true });
    expect((await t.twoFactor.status("user-1")).lockedUntil).toBeNull();
  });

  test("after a lockout ends, there are 5 attempts again", async () => {
    const t = setup({ maxAttempts: 2, lockoutMs: 60_000 });
    const { secret } = await enable(t);
    await t.twoFactor.verify("user-1", wrongCode(secret, t));
    await t.twoFactor.verify("user-1", wrongCode(secret, t));
    t.advance(60_000);
    expect(await t.twoFactor.verify("user-1", wrongCode(secret, t))).toEqual({ ok: false, reason: "invalid-code", attemptsLeft: 1 });
  });

  test("accepts each backup code once, in any format", async () => {
    const t = setup();
    const { backupCodes } = await enable(t);
    expect(await t.twoFactor.verify("user-1", backupCodes[3]!)).toEqual({ ok: true, method: "backup-code", backupCodesLeft: 9 });
    expect(await t.twoFactor.verify("user-1", backupCodes[3]!)).toMatchObject({ ok: false, reason: "invalid-code" });
    expect(await t.twoFactor.verify("user-1", backupCodes[4]!.toLowerCase().replace(/-/g, " "))).toMatchObject({ ok: true, backupCodesLeft: 8 });
    expect((await t.twoFactor.status("user-1")).backupCodesLeft).toBe(8);
  });

  test("a user without two-factor authentication gets not-enabled", async () => {
    const t = setup();
    expect(await t.twoFactor.verify("nobody", "123456")).toEqual({ ok: false, reason: "not-enabled" });
    await t.twoFactor.startSetup("user-1", { accountName: "a" });
    expect(await t.twoFactor.verify("user-1", "123456")).toEqual({ ok: false, reason: "not-enabled" });
  });

  test("of 20 simultaneous sign-ins with the same code, exactly one succeeds", async () => {
    const t = setup();
    const { secret } = await enable(t);
    const code = codeAt(secret, t);
    const results = await Promise.all(Array.from({ length: 20 }, () => t.twoFactor.verify("user-1", code)));
    expect(results.filter((result) => result.ok)).toHaveLength(1);
    // The rest are refused: as reused codes, and once those lock the account, as locked
    const refused = results.filter((result) => !result.ok);
    expect(refused).toHaveLength(19);
    for (const result of refused) expect(["code-already-used", "locked"]).toContain(result.ok ? "" : result.reason);
  });

  test("of 20 simultaneous uses of one backup code, exactly one succeeds", async () => {
    const t = setup();
    const { backupCodes } = await enable(t);
    const results = await Promise.all(Array.from({ length: 20 }, () => t.twoFactor.verify("user-1", backupCodes[0]!)));
    expect(results.filter((result) => result.ok)).toHaveLength(1);
  });

  test("simultaneous wrong codes are all counted", async () => {
    const t = setup({ maxAttempts: 100 });
    const { secret } = await enable(t);
    await Promise.all(Array.from({ length: 10 }, () => t.twoFactor.verify("user-1", wrongCode(secret, t))));
    expect((await t.store.get("user-1"))!.failedAttempts).toBe(10);
  });

  test("gives up with CONFLICT if the record never stops changing", async () => {
    const encryptionKey = generateEncryptionKey();
    const t = setup({ encryptionKey });
    await enable(t);
    const busy: TwoFactorStore = { get: (id) => t.store.get(id), set: async () => false };
    const twoFactor = new TwoFactor({ issuer: "x", encryptionKey, store: busy });
    await expect(twoFactor.verify("user-1", "123456")).rejects.toMatchObject({ code: "CONFLICT" });
  });
});

describe("backup codes and turning it off", () => {
  test("regenerateBackupCodes needs an authenticator code, and replaces the old codes", async () => {
    const t = setup();
    const { secret, backupCodes } = await enable(t);
    expect(await t.twoFactor.regenerateBackupCodes("user-1", backupCodes[0]!)).toMatchObject({ ok: false, reason: "invalid-code" });

    const result = await t.twoFactor.regenerateBackupCodes("user-1", codeAt(secret, t));
    if (!result.ok) throw new Error(result.reason);
    expect(result.backupCodes).toHaveLength(10);
    expect(result.backupCodes).not.toContain(backupCodes[1]);
    expect(await t.twoFactor.verify("user-1", backupCodes[1]!)).toMatchObject({ ok: false });
    expect(await t.twoFactor.verify("user-1", result.backupCodes[0]!)).toMatchObject({ ok: true, method: "backup-code" });
  });

  test("disable needs a code, then deletes everything", async () => {
    const t = setup();
    const { secret } = await enable(t);
    expect(await t.twoFactor.disable("user-1", wrongCode(secret, t))).toMatchObject({ ok: false, reason: "invalid-code" });
    expect(await t.twoFactor.disable("user-1", codeAt(secret, t))).toEqual({ ok: true, method: "totp", backupCodesLeft: 0 });
    expect(await t.store.get("user-1")).toBeNull();
    expect(await t.twoFactor.isEnabled("user-1")).toBe(false);
  });

  test("disable works with a backup code (lost phone)", async () => {
    const t = setup();
    const { backupCodes } = await enable(t);
    expect(await t.twoFactor.disable("user-1", backupCodes[0]!)).toMatchObject({ ok: true, method: "backup-code" });
  });

  test("reset turns it off without a code, and does nothing for users without it", async () => {
    const t = setup();
    await enable(t);
    await t.twoFactor.reset("user-1");
    expect(await t.store.get("user-1")).toBeNull();
    await expect(t.twoFactor.reset("nobody")).resolves.toBeUndefined();
  });

  test("it can be set up again after being turned off", async () => {
    const t = setup();
    await enable(t);
    await t.twoFactor.reset("user-1");
    const again = await enable(t);
    expect(again.backupCodes).toHaveLength(10);
  });
});

describe("encryption keys", () => {
  test("a new key can be added first; secrets are re-encrypted with it at the next sign-in", async () => {
    const oldKey = generateEncryptionKey();
    const newKey = generateEncryptionKey();
    const store = new MemoryStore();
    const before = setup({ store, encryptionKey: oldKey });
    const { secret } = await enable(before);
    const oldId = (await store.get("user-1"))!.secret.split(".")[1];

    const after = setup({ store, encryptionKey: [newKey, oldKey] });
    after.advance(60_000);
    expect(await after.twoFactor.verify("user-1", codeAt(secret, after))).toMatchObject({ ok: true });
    expect((await store.get("user-1"))!.secret.split(".")[1]).not.toBe(oldId);

    const onlyNew = setup({ store, encryptionKey: newKey });
    onlyNew.advance(90_000);
    expect(await onlyNew.twoFactor.verify("user-1", codeAt(secret, onlyNew))).toMatchObject({ ok: true });
  });

  test("a secret moved to another user's record isn't accepted", async () => {
    const t = setup();
    await enable(t, "user-1");
    const record = (await t.store.get("user-1"))!;
    await t.store.set("user-2", 0, record);
    await expect(t.twoFactor.verify("user-2", "123456")).rejects.toMatchObject({ code: "DECRYPTION_FAILED" });
  });
});

describe("options and input checks", () => {
  test("8-digit codes and a 60-second period", async () => {
    const t = setup({ digits: 8, period: 60 });
    const { uri } = await t.twoFactor.startSetup("user-1", { accountName: "a" });
    expect(uri).toContain("digits=8&period=60");
    const secret = new URL(uri).searchParams.get("secret")!;
    const result = await t.twoFactor.confirmSetup("user-1", generateTotp(secret, { now: t.now(), digits: 8, period: 60 }));
    expect(result.ok).toBe(true);
  });

  test("backupCodeCount sets how many codes are created", async () => {
    const { backupCodes } = await enable(setup({ backupCodeCount: 5 }));
    expect(backupCodes).toHaveLength(5);
  });

  test("required options and arguments", async () => {
    const key = generateEncryptionKey();
    const store = new MemoryStore();
    expect(() => new TwoFactor({ issuer: "", encryptionKey: key, store })).toThrow(/issuer is required/);
    expect(() => new TwoFactor({ issuer: "x", encryptionKey: key } as TwoFactorOptions)).toThrow(/store is required/);
    expect(() => new TwoFactor({ issuer: "x", encryptionKey: "short", store })).toThrow(/32 bytes/);
    expect(() => new TwoFactor({ issuer: "x", encryptionKey: key, store, maxAttempts: 0 })).toThrow(/maxAttempts/);
  });

  test("options that would break codes later are refused up front", () => {
    const base = { issuer: "x", encryptionKey: generateEncryptionKey(), store: new MemoryStore() };
    const refused: [keyof TwoFactorOptions, unknown][] = [
      ["maxAttempts", 1.5],
      ["maxAttempts", Number.NaN],
      ["period", 0],
      ["period", -30],
      ["period", 7.5],
      ["window", -1],
      ["window", 1.5],
      ["window", 11],
      ["digits", 0],
      ["digits", 5],
      ["digits", 11],
      ["backupCodeCount", -1],
      ["backupCodeCount", 2.5],
      ["backupCodeCount", 101],
      ["lockoutMs", 0],
      ["lockoutMs", -1],
      ["lockoutMs", Infinity],
      ["setupTtlMs", 0],
      ["setupTtlMs", Number.NaN],
      ["algorithm", "MD5"],
    ];
    for (const [name, value] of refused) {
      expect(() => new TwoFactor({ ...base, [name]: value } as TwoFactorOptions), `${name}: ${String(value)}`).toThrow(
        new RegExp(`two-factor-kit: ${name} must be`),
      );
    }
  });

  test("valid options outside the defaults are accepted", () => {
    const base = { issuer: "x", encryptionKey: generateEncryptionKey(), store: new MemoryStore() };
    for (const options of [
      { window: 0 },
      { window: 10 },
      { digits: 8 },
      { digits: 10 },
      { period: 60 },
      { backupCodeCount: 0 },
      { backupCodeCount: 100 },
      { maxAttempts: 1 },
      { lockoutMs: 1 },
      { algorithm: "SHA512" as const },
    ]) {
      expect(() => new TwoFactor({ ...base, ...options })).not.toThrow();
    }
  });

  test("required arguments", async () => {

    const { twoFactor } = setup();
    await expect(twoFactor.verify("", "123456")).rejects.toThrow(/userId must be a non-empty string/);
    await expect(twoFactor.startSetup("u", { accountName: "" })).rejects.toThrow(/accountName is required/);
  });
});

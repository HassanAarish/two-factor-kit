#!/usr/bin/env bash
# Packs the package, installs it in a throwaway project, and type-checks typical user code
# in a CommonJS, an ES module and a bundler-style TypeScript project. Then loads it with
# require() and import. This catches packaging problems the package's own tests can't see.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

cd "$ROOT"
npm pack --pack-destination "$WORK" >/dev/null
cd "$WORK"
npm init -y >/dev/null
npm install --no-audit --no-fund ./two-factor-kit-*.tgz mongodb redis ioredis typescript @types/node >/dev/null

cat > use.ts <<'TS'
import { MongoClient } from "mongodb";
import { createClient } from "redis";
import { Redis } from "ioredis";
import {
  TwoFactor, MongoStore, RedisStore, MemoryStore, fromIoredis, generateEncryptionKey,
  type VerifyResult, type TwoFactorStore,
} from "two-factor-kit";

async function main(): Promise<void> {
  const db = new MongoClient("mongodb://localhost").db("app");
  const stores: TwoFactorStore[] = [
    new MongoStore(db.collection("two_factor")),
    new RedisStore(createClient()),
    new RedisStore(fromIoredis(new Redis())),
    new MemoryStore(),
  ];
  const twoFactor = new TwoFactor({ issuer: "App", encryptionKey: generateEncryptionKey(), store: stores[0]! });
  const result: VerifyResult = await twoFactor.verify("user-1", "123456");
  if (result.ok) console.log(result.method, result.backupCodesLeft);
  else if (result.reason === "locked") console.log(result.retryAfterMs);
}
void main;
TS

status=0
for mode in "commonjs:nodenext:nodenext" "module:nodenext:nodenext" "module:bundler:esnext"; do
  IFS=: read -r type resolution module <<< "$mode"
  npm pkg set type="$type" >/dev/null
  if npx tsc --noEmit --strict --esModuleInterop --skipLibCheck --module "$module" --moduleResolution "$resolution" use.ts; then
    echo "✓ types OK in a ${type} project (moduleResolution: ${resolution})"
  else
    echo "✗ type errors in a ${type} project (moduleResolution: ${resolution})"
    status=1
  fi
done

npm pkg set type=commonjs >/dev/null
node -e 'require(require("path").resolve("node_modules/two-factor-kit")); console.log("✓ main works (tools that ignore exports)")'
node -e 'const { TwoFactor } = require("two-factor-kit"); if (typeof TwoFactor !== "function") process.exit(1); console.log("✓ require() works")'
node --input-type=module -e 'const { TwoFactor } = await import("two-factor-kit"); if (typeof TwoFactor !== "function") process.exit(1); console.log("✓ import works")'
exit $status

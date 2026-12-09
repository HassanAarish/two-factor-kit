# Contributing to two-factor-kit

Thanks for helping. Bug reports, new stores, documentation and tests are all welcome. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting problems

- **Bugs:** [open a bug report](https://github.com/HassanAarish/two-factor-kit/issues/new?template=bug_report.yml). Include your Node.js and `two-factor-kit` versions, your store, and the smallest code that shows the problem.
- **Ideas:** [open a feature request](https://github.com/HassanAarish/two-factor-kit/issues/new?template=feature_request.yml). For anything big, open an issue before writing code.
- **Security problems** (for example, a way to get a code accepted twice or to skip the lockout): report them privately, see [SECURITY.md](SECURITY.md).

Never paste real encryption keys, authenticator secrets, backup codes or user data into issues.

## Development setup

You need Node.js 22 or newer (`nvm use` reads `.nvmrc`).

```bash
git clone https://github.com/HassanAarish/two-factor-kit.git
cd two-factor-kit
npm install
npm run typecheck   # also type-checks the README examples (tests/readme/)
npm test            # unit tests, no database needed
npm run build
```

### Integration tests (real MongoDB and Redis)

```bash
docker run -d -p 27017:27017 mongo:8
docker run -d -p 6379:6379 redis:7
MONGO_URL=mongodb://127.0.0.1:27017 REDIS_URL=redis://127.0.0.1:6379/15 npm run test:integration
```

They use their own database and key prefix and clean up afterwards. Without `MONGO_URL` / `REDIS_URL` they're skipped.

### Type check as a user would

```bash
npm run test:types
```

This packs the package, installs it in a throwaway project, type-checks typical user code in CommonJS, ES module and bundler projects, and loads it with `require()` and `import`.

## Project layout

| Path | What it is |
| :-- | :-- |
| `src/two-factor.ts` | `TwoFactor`: setup, verification, lockout, backup codes |
| `src/totp.ts` | TOTP codes (RFC 6238), secrets and `otpauth://` links |
| `src/encryption.ts` | AES-256-GCM encryption of secrets, with key rotation |
| `src/backup-codes.ts` | Creating, hashing and checking backup codes |
| `src/types.ts` | Public types, including `TwoFactorStore` and `TwoFactorRecord` |
| `src/stores/` | `MemoryStore`, `MongoStore`, `RedisStore` |
| `tests/` | Unit tests (`*.test.ts`), the shared store contract, integration tests, README type checks |
| `scripts/` | The CommonJS type generator and the consumer type check |

## Guidelines

- **Security and correctness first.** Compare secrets and codes in constant time, never log or return secrets, and keep every change to a record inside a single compare-and-set (see `#change` in `src/two-factor.ts`).
- **Every store must pass the shared contract** in `tests/store-contract.ts`, including the concurrency test, and its integration tests if a server can run in CI.
- **No runtime dependencies.** Use Node's built-in `crypto`, and have stores take the user's own client, described as a small interface.
- **New store?** Add it under `src/stores/`, export it from `src/index.ts`, run it through the contract, and document it in the README.
- Add a line under **[Unreleased]** in [CHANGELOG.md](CHANGELOG.md), and use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(stores): add PostgresStore`).

## Pull requests

1. Fork, then create a branch from `main`.
2. Make your change with tests.
3. Run `npm run typecheck`, `npm test` and, if you touched a store, the integration tests.
4. Open the pull request and fill in the template. CI runs unit, integration and consumer type checks.

## Releasing (maintainers)

1. Move the **[Unreleased]** notes under a new version heading in `CHANGELOG.md` and update the links. Commit.
2. `npm version patch|minor|major`, then `git push --follow-tags`.
3. Create a GitHub release for the tag. The [Publish to npm](.github/workflows/publish.yml) workflow runs the checks and publishes with provenance through npm trusted publishing.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).

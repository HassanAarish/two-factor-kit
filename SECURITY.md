# Security Policy

This package protects sign-ins for the applications that use it, so security reports are taken seriously.

## Supported versions

Security fixes are released for the latest published version.

| Version        | Supported |
| :------------- | :-------- |
| Latest `0.x`   | Yes       |
| Older versions | No        |

## Reporting a vulnerability

**Please don't report security problems in a public issue.** Examples include a way to get a code accepted twice, to skip or reset the lockout, to use a backup code more than once, to read a secret from the store without the encryption key, or a mistake in how codes are generated or compared.

Report privately through GitHub instead:

1. Go to the repository's [Security tab](https://github.com/HassanAarish/two-factor-kit/security).
2. Click **Report a vulnerability**.
3. Describe the problem, the affected version, and how to reproduce it.

You should hear back within 7 days. Once confirmed, a fix is released as soon as possible, and you'll be credited in the changelog unless you'd rather not be.

## Using it safely

- **Keep `encryptionKey` out of your code, repository and database.** Load it from an environment variable or a secrets manager.
- **Use a shared, persistent store in production** (`MongoStore`, `RedisStore` with persistence, or your own). `MemoryStore` forgets everything on restart, which turns two-factor authentication off.
- **Check the password before asking for the code, and only create the session after `verify` succeeds.**
- **Rate-limit sign-in by IP address too.** The lockout protects each account; an IP limit protects against trying many accounts.
- **Only `reset` an account after checking the person's identity another way.** It turns two-factor authentication off without a code.
- **Keep your server's clock correct** (NTP), or valid codes will be refused.

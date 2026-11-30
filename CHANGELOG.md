## Unreleased

- `UserData.toJson` no longer contains `passwordHash` and `tokenVersion`.
- `authMiddleware` reads `?token=` only with `allowQueryToken: true`, the `Authorization` header always wins.
- Login answers unknown users like a wrong password, only 5xx errors from `findById` pass through.
- `/verify-email` checks the user's `tokenVersion`.
- `/request-password-reset` no longer waits for `sendPasswordResetMessage`.
- `JwtCodec` needs a secret of at least 32 bytes and tokens with `exp`.
- Request bodies are limited by `AuthSettings.maxBodyBytes`.
- Response timestamps are in UTC.
- New `createEmailVerificationToken`, `createPasswordResetToken` and the `jwtDataFor` callback.

## 1.0.0

- Initial version.

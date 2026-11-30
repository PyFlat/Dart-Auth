## 2.3.0

- Access and URL tokens from a session carry its id as `sid`. With `AuthSettings(checkSessionOnRequest: true)` they
  stop working as soon as their session is ended, not only when they expire.
- New `req.authSessionId`, `Authenticated.sessionId` and `isCurrent(jwt, sessionId:)`.
- `GET /sessions` marks the session of the request with `current`.
- `/change-password`, `/2fa/enable` and `/2fa/disable` keep the current session and its id, with a new refresh token
  and the new token version. Before, they started a new session.
- `JwtCodec.createToken` takes extra `claims`, `verifyWithClaims` returns them.

## 2.2.1

- Requires `pyflat_shared_utils` 0.0.15: the IP based limiters only trust `CF-Connecting-IP` and `X-Forwarded-For`
  from proxies in loopback and private networks.

## 2.2.0

- New `POST /url-token`, `createUrlToken` and `JwtType.urlToken`: tokens for `?token=` that live 30 seconds
  (`urlTokenTTL`), accepted with `authMiddleware(allowUrlToken: true)`.
- `allowQueryToken`, which takes the access token from the URL, is deprecated.
- New `isCurrent(jwt)` to check long-lived connections such as WebSockets.
- Projects with their own `JwtData` class run `build_runner` again, so the new `JwtType` value is known.

## 2.1.0

- Optional sessions with `AuthSettings(enableSessions: true)` and the session hooks of `UserManager`: rotating refresh
  tokens with reuse detection, `/logout`, `/logout-everywhere`, `GET /sessions` and `DELETE /sessions/<id>`.
- With sessions, turning two-factor on or off ends all other sessions and returns new `tokens`.
- JWT refresh tokens are turned into sessions on their next refresh once sessions are on.
- `RefreshResponse` has `refreshToken` and `refreshExpiresAt` when a session was rotated.
- New `startSession`, `SessionTokens`, `SessionInfo` and `AuthSession`.
- Logins are locked for a login after `maxFailedLogins` (10) wrong passwords within `failedLoginWindow` (15 minutes).

## 2.0.0

Breaking, see the migration below.

- `DartAuth` has three type parameters: `DartAuth<TUser, TRegister, TJwt>`.
- `UserManager` lookups return `AuthResult.ok(user)`, `AuthResult.notFound()` or `AuthResult.error(response)`.
- Users implement `AuthUser`. `UserData` is one implementation with final, non-null fields.
- `findByLogin` looks up the user for login and password reset, by default with `findById`.
- `createUser` gets the hash as `passwordHash`, `RegisterData.passwordHash` is gone.
- `onPasswordReset` is now `onPasswordChanged` and also runs for `/change-password`.
- `onEmailVerified` gets the user instead of the id.
- Only `findById` is required, the other hooks only for the features that use them.
- New hooks: `validateRegistration`, `validatePassword`, `canLogin`, `onLoginSucceeded`, `onLoginFailed`.
- New `POST /change-password`, and `enableRegistration`, `enablePasswordReset`, `enablePasswordChange`.
- `authMiddleware` puts the user into the request, read with `req.authUser<T>()` and `req.authJwt<T>()`.
- `authMiddleware(optional: true)`, `allowUnverifiedEmail` instead of `excludeEmailVerifiedPaths`.
- New `authorize`, `authenticate`, `createToken` and `issueTokens`.
- `jwtDataFor` replaces `jwtDataFromUser`, `refreshJwtDataFromUser` and `twoFactorJwtDataFromUser`.
- `hashRounds` is now `AuthSettings.passwordHashRounds`.
- `twoFactorUserContextKey` is now `accountContextKey`, the context keys start with `dart_auth.`.
- New `package:dart_auth/models.dart` for clients, without server code.

### Migration

1. Drop `TLogin` from `DartAuth<...>`. A custom login body stays with `fromLoginJson`, which returns a `LoginData`.
2. Let your user class `implements AuthUser` instead of `extends UserData`. `tokenVersion`, `emailVerified` and
   `twoFactorEnabled` are non-null, `toJson()` must leave out hash, token version and TOTP secret.
3. Return `AuthResult` from `findById` and `createUser`. Unknown users are `AuthResult.notFound()`, not an error.
4. If users log in with something other than their id, override `findByLogin` and return `findById` to ids only.
5. Rename `onPasswordReset` to `onPasswordChanged` (`passwordHash`, `tokenVersion`) and change `onEmailVerified`
   to take the user. Move validation from `createUser` into `validateRegistration`.
6. Replace the three `*JwtDataFromUser` callbacks with one `jwtDataFor: (user, type) => ...`.
7. Replace casts of `request.context[DartAuth.jwtContextKey]` with `request.authJwt<T>()` or `request.authUser<T>()`.
8. Replace `excludeEmailVerifiedPaths: [...]` with `allowUnverifiedEmail: (req) => ...`.
9. Move `hashRounds` to `AuthSettings(passwordHashRounds: ...)`.

## 1.1.0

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

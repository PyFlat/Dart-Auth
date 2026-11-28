<div align="center">
  <img src="https://raw.githubusercontent.com/PyFlat/Dart-Auth/main/doc/images/icon.svg" width="72" alt="" />
  <h1>dart_auth</h1>
  <p>Drop-in authentication for <a href="https://pub.dev/packages/shelf">shelf</a> servers</p>
  <p>
    <img src="https://img.shields.io/badge/Dart-3.12+-26527c?style=flat-square&logo=dart&logoColor=white" alt="Dart 3.12+" />
    <img src="https://img.shields.io/badge/JWT-HS256-26527c?style=flat-square" alt="JWT HS256" />
    <img src="https://img.shields.io/badge/2FA-TOTP-26527c?style=flat-square" alt="2FA TOTP" />
  </p>
</div>

You bring the user storage, dart_auth brings the routes, the tokens and the security details.

- 🔑 Login, registration, refresh tokens, password reset and email verification
- 🛡️ Middleware for protected routes, with `Bearer` header or `?token=` for browser WebSockets
- 📱 Optional two-factor authentication that works with any authenticator app
- 🚦 Rate limiting, bcrypt in an isolate and timing-safe logins out of the box
- 🔁 Token versions: raise one number and the user is signed out everywhere

## Quick start

```yaml
dependencies:
  dart_auth:
    git:
      url: https://github.com/PyFlat/Dart-Auth.git
      ref: main
```

Tell dart_auth how to read and write your users:

```dart
class MyUsers extends UserManager<UserData, RegisterData> {
  @override
  Future<UserOrError<UserData>> findById({required String id}) async =>
      (user: await db.findUser(id), error: null);

  @override
  Future<UserOrError<UserData>> createUser({required RegisterData registerData}) async =>
      (user: await db.insertUser(registerData.id, registerData.passwordHash!), error: null);

  @override
  Future<bool> onEmailVerified({required String id}) => db.markEmailVerified(id);

  @override
  Future<void> sendPasswordResetMessage({required UserData user}) => mailer.sendResetLink(user);

  @override
  Future<bool> onPasswordReset({
    required UserData user,
    required String newPasswordHash,
    required int newTokenVersion,
  }) => db.updatePassword(user.id, newPasswordHash, newTokenVersion);
}
```

Then mount the routes and protect the rest of your API:

```dart
final auth = DartAuth(
  userManager: MyUsers(),
  settings: const AuthSettings(),
  jwt: JwtCodec(secret: Platform.environment['JWT_SECRET']!, issuer: 'my-app'),
);

final public = Router()..mount('/auth/', auth.authRouter.call);
final protected = const Pipeline().addMiddleware(auth.authMiddleware()).addHandler(api.call);

await serve(Cascade().add(public.call).add(protected).handler, 'localhost', 8080);
```

Inside protected handlers, `request.context[DartAuth.jwtContextKey]` holds the token data with the user id.

> [!IMPORTANT]
> Return `(user: null, error: null)` from `findById` for unknown users, so the login can't tell them apart from a
> wrong password. Users need a `tokenVersion`, start it at `0`.

## How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant A as dart_auth
    participant U as Your UserManager
    participant API as Your API

    C->>A: POST /login {id, password}
    A->>U: findById(id)
    U-->>A: user
    A->>A: check password (bcrypt)
    opt two-factor enabled
        A-->>C: challengeToken
        C->>A: POST /2fa/verify {challengeToken, code}
    end
    A-->>C: access token + refresh token
    C->>API: request with Bearer access token
    Note over API: authMiddleware checks signature,<br/>expiry and token version
    C->>A: POST /refresh {refreshToken}
    A-->>C: new access token
```

## Reference

<details>
<summary><b>Endpoints</b></summary>
<br />

All bodies are JSON. Paths are relative to where you mount `authRouter`.

| Endpoint | Body | Returns |
|---|---|---|
| `POST /login` | `id`, `password` | Tokens and user, or a two-factor challenge |
| `POST /register` | `id`, `password` | The new user |
| `POST /refresh` | `refreshToken` | A new access token |
| `POST /request-password-reset` | `id` | Always `200` |
| `POST /reset-password` | `token`, `password` | Signs the user out everywhere |
| `GET /verify-email?token=` | | HTML page (with `enableEmailVerification`) |
| `POST /2fa/verify` | `challengeToken`, `code` | Tokens (with `enable2FA`) |
| `POST /2fa/setup` 🔒 | `password` | `secret` and `otpauthUri` for a QR code |
| `POST /2fa/enable` 🔒 | `code` | Recovery codes, shown once |
| `POST /2fa/disable` 🔒 | `password`, `code` | |

🔒 needs an access token.

</details>

<details>
<summary><b>Links for password reset and email verification</b></summary>
<br />

Create the token in `sendPasswordResetMessage` and put it into the link you mail:

```dart
final token = auth.jwt.createToken(
  data: JwtData(id: user.id, type: JwtType.passwordResetToken, tokenVersion: user.tokenVersion ?? 0),
  duration: auth.settings.passwordResetTokenTTL,
);
```

Verification links work the same with `JwtType.emailVerificationToken` and point to `GET /verify-email?token=...`.
Its success and failure pages can be replaced through `EmailVerificationSettings`.

</details>

<details>
<summary><b>Two-factor authentication</b></summary>
<br />

Turn it on with `AuthSettings(enable2FA: true)`, fill `twoFactorEnabled` and `totpSecret` in `findById` and implement
these hooks:

| Hook | Job |
|---|---|
| `onTwoFactorSetup` | Store the new secret, two-factor stays off for now |
| `onTwoFactorEnabled` | Turn two-factor on, store recovery code hashes and TOTP counter |
| `onTwoFactorDisabled` | Turn two-factor off |
| `consumeTotpCounter` | Atomically store the counter, `false` unless it is newer than the stored one |
| `consumeRecoveryCode` | Atomically remove the hash, `false` if it wasn't stored |

The two `consume` hooks are what stops a code from being used twice.

</details>

<details>
<summary><b>Configuration</b></summary>
<br />

| Setting | Default |
|---|---|
| `AuthSettings.accessTokenTTL` | 60 minutes |
| `AuthSettings.refreshTokenTTL` | 30 days |
| `AuthSettings.passwordResetTokenTTL` | 30 minutes |
| `TwoFactorSettings.challengeTokenTTL` | 5 minutes |
| `TwoFactorSettings.allowedDriftSteps` | 1 (30 seconds each way) |
| `TwoFactorSettings.recoveryCodeCount` | 10 |
| `DartAuth.hashRounds` | 12 |

`DartAuth` also takes your own rate limiters (`loginLimiter`, `registerLimiter`, `passwordResetLimiter`,
`twoFactorLimiter`) and error bodies:

```dart
errorResponses: ErrorResponses.defaults().override({
  ErrorType.invalidLoginCredentials: {'code': 'invalid_credentials'},
}),
```

Need extra fields? Extend `UserData`, `LoginData`, `RegisterData` or `JwtData` and pass the matching `fromLoginJson`,
`fromRegisterJson`, `jwtDataFromUser` (and its refresh and two-factor variants) and `JwtCodec.fromJson`.

</details>

A complete server is in [example/example.dart](example/example.dart).

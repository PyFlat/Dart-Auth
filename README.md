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

- 🔑 Login, registration, refresh tokens, password reset, password change and email verification
- 📋 Optional sessions with rotating refresh tokens, logout and a list of signed-in devices
- 🛡️ Middleware for protected routes and role checks, with the user ready in every handler
- 📱 Optional two-factor authentication that works with any authenticator app
- 🚦 Rate limiting, bcrypt in an isolate and logins that don't reveal which accounts exist
- 🔁 Token versions: raise one number and the user is signed out everywhere

## Quick start

```yaml
dependencies:
  dart_auth:
    git:
      url: https://github.com/PyFlat/Dart-Auth.git
      ref: main
```

Tell dart_auth how to find your users. `findById` is the only required hook:

```dart
class MyUsers extends UserManager<UserData, RegisterData> {
  @override
  Future<AuthResult<UserData>> findById({required String id}) async {
    final user = await db.findUser(id);
    return user == null ? AuthResult.notFound() : AuthResult.ok(user);
  }

  @override
  Future<AuthResult<UserData>> createUser({
    required RegisterData data,
    required String passwordHash,
  }) async => AuthResult.ok(await db.insertUser(data.id, passwordHash));

  @override
  Future<void> sendPasswordResetMessage({required UserData user}) =>
      mailer.sendResetLink(user, auth.createPasswordResetToken(user));

  @override
  Future<bool> onPasswordChanged({
    required UserData user,
    required String passwordHash,
    required int tokenVersion,
  }) => db.updatePassword(user.id, passwordHash, tokenVersion);
}
```

Then mount the routes and protect the rest of your API:

```dart
final auth = DartAuth<UserData, RegisterData, JwtData>(
  userManager: MyUsers(),
  settings: const AuthSettings(),
  jwt: JwtCodec(secret: Platform.environment['JWT_SECRET']!, issuer: 'my-app'),
);

final api = Router()..get('/me', (Request req) => JsonResponse.ok(req.authUser<UserData>().toJson()));

final app = Router()
  ..mount('/auth/', auth.authRouter.call)
  ..mount('/api/', const Pipeline().addMiddleware(auth.authMiddleware()).addHandler(api.call));

await serve(app.call, 'localhost', 8080);
```

> [!IMPORTANT]
> - Return `AuthResult.notFound()` for unknown users, so the login can't tell them apart from a wrong password.
>   `AuthResult.error(response)` is sent to the client as it is.
> - The JWT secret must be at least 32 bytes long, otherwise `JwtCodec` throws.
> - `toJson()` of your user ends up in the login response. Leave out the password hash, the token version and the
>   TOTP secret, `UserData` already does.

## How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant A as dart_auth
    participant U as Your UserManager
    participant API as Your API

    C->>A: POST /login {id, password}
    A->>U: findByLogin(id)
    U-->>A: user
    A->>A: check password (bcrypt)
    A->>U: canLogin(user)
    opt two-factor enabled
        A-->>C: challengeToken
        C->>A: POST /2fa/verify {challengeToken, code}
    end
    A-->>C: access token + refresh token
    C->>API: request with Bearer access token
    Note over API: authMiddleware checks signature, expiry<br/>and token version, then loads the user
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
| `POST /change-password` 🔒 | `currentPassword`, `newPassword` | New tokens, other sessions are signed out |
| `POST /url-token` 🔒 | | A 30 second `token` for `?token=` |
| `GET /verify-email?token=` | | HTML page (with `enableEmailVerification`) |
| `POST /2fa/verify` | `challengeToken`, `code` | Tokens (with `enable2FA`) |
| `POST /2fa/setup` 🔒 | `password` | `secret` and `otpauthUri` for a QR code |
| `POST /2fa/enable` 🔒 | `code` | Recovery codes, shown once |
| `POST /2fa/disable` 🔒 | `password`, `code` | |
| `POST /logout` | `refreshToken` | Ends this session (with `enableSessions`) |
| `POST /logout-everywhere` 🔒 | | Ends all sessions and access tokens |
| `GET /sessions` 🔒 | | `sessions` of the user |
| `DELETE /sessions/<id>` 🔒 | | Ends one of the user's sessions |

🔒 needs an access token, but no verified email.

Registration, password reset and password change can be turned off with `enableRegistration`, `enablePasswordReset`
and `enablePasswordChange` in `AuthSettings`. Their routes are gone then, and so is the need for their hooks.

</details>

<details>
<summary><b>Protecting routes</b></summary>
<br />

```dart
auth.authMiddleware()                          // valid access token and, if enabled, a verified email
auth.authMiddleware(optional: true)            // also lets requests without a token through
auth.authMiddleware(allowUrlToken: true)       // also reads a URL token from ?token=, see below
auth.authMiddleware(allowUnverifiedEmail: (req) => req.url.path == 'resend-verification')
auth.authorize((user, req) => user.isAdmin)    // after authMiddleware, 403 otherwise
```

Handlers read `req.authUser<MyUser>()` and `req.authJwt<MyJwt>()`, or `req.authUserOrNull<MyUser>()` behind an
optional middleware. `req.url.path` is relative to the mount point and has no leading slash.

For your own gates there is `auth.authenticate(request)`, which returns `Authenticated(user, jwt)`, `Anonymous()` or
`Rejected(response)`.

</details>

<details>
<summary><b>Hooks</b></summary>
<br />

| Hook | Needed for |
|---|---|
| `findById` | Always |
| `findByLogin` | Optional, defaults to `findById`. Override it to log in with an email address |
| `createUser` | `enableRegistration` |
| `onEmailVerified` | `enableEmailVerification` |
| `sendPasswordResetMessage` | `enablePasswordReset` |
| `onPasswordChanged` | `enablePasswordReset`, `enablePasswordChange`. Store hash and the new token version together |
| `validateRegistration`, `validatePassword` | Optional. Return a response to reject, runs before hashing |
| `canLogin` | Optional. Return a response to refuse a login with the correct password, e.g. locked accounts |
| `onLoginSucceeded`, `onLoginFailed` | Optional, e.g. for notifications or your own lockout |
| Two-factor hooks | `enable2FA`, see below |
| Session hooks | `enableSessions`, see below |

</details>

<details>
<summary><b>Tokens for links</b></summary>
<br />

```dart
auth.createPasswordResetToken(user)       // for sendPasswordResetMessage
auth.createEmailVerificationToken(user)   // for a link to GET /verify-email?token=...
auth.createToken(user, JwtType.accessToken, ttl: Duration(hours: 1))
auth.issueTokens(user)                    // the same LoginResponse a login returns
```

Both link tokens stop working once the user's `tokenVersion` changes, so raise it when the email address changes.
The success and failure pages of `/verify-email` can be replaced through `EmailVerificationSettings`.

`/request-password-reset` doesn't wait for `sendPasswordResetMessage` and ignores its errors, so the response time
doesn't reveal which users exist. Log failures inside the hook.

</details>

<details>
<summary><b>Browser WebSockets and downloads</b></summary>
<br />

Browsers can't set headers on WebSockets, links or `<img>` tags, so the token has to go into the URL, where it ends up
in logs and the browser history. Don't put the access token there. The client fetches a URL token right before, it
lives 30 seconds (`urlTokenTTL`) and only works where `allowUrlToken` is set:

```dart
// server
app.get('/ws', const Pipeline().addMiddleware(auth.authMiddleware(allowUrlToken: true)).addHandler(socket.handler));

// client
final res = await http.post(Uri.parse('$base/auth/url-token'), headers: {'authorization': 'Bearer $accessToken'});
final url = '$base/ws?token=${UrlTokenResponse.fromJson(jsonDecode(res.body)).token}';
```

A connection that stays open outlives its token, so check it now and then with
`auth.isCurrent(jwt, sessionId: req.authSessionId)`, which turns false once the user is deleted or signed out
everywhere, or the session is gone. URL tokens carry the session of the access token they were made with. [Roomsocket](https://github.com/PyFlat/Roomsocket) does both
for you with `queryTokenProvider` on the client and `revalidate` on the server.

`allowQueryToken` still takes the access token from the URL, but is deprecated.

</details>

<details>
<summary><b>Two-factor authentication</b></summary>
<br />

Turn it on with `AuthSettings(enable2FA: true)`, return `twoFactorEnabled` and `totpSecret` from your user and implement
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
<summary><b>Sessions</b></summary>
<br />

Without sessions, refresh tokens are JWTs: nothing to store, but they can't be revoked one by one. With
`AuthSettings(enableSessions: true)` every login starts a session you store, and the refresh token becomes
`<session id>.<secret>`:

- Every `/refresh` returns a new refresh token, the client has to keep the newest one.
- An older refresh token used again ends the session, it was copied. Parallel refreshes with the token that was just
  replaced only get a `401` for `sessionRotationGrace` (30 seconds).
- `/logout`, `/logout-everywhere`, `GET /sessions` and `DELETE /sessions/<id>` become available.
- A password change, a password reset and turning two-factor on or off end all other sessions. The current session
  keeps its id with a new refresh token, `/change-password` returns it like a login, `/2fa/enable` and `/2fa/disable`
  as `tokens`.
- JWT refresh tokens from before keep working once and are turned into a session.
- `GET /sessions` marks the session of the request with `current`, handlers read it with `req.authSessionId`.

Ending a session stops its refresh token, but its access token works until it expires. With
`AuthSettings(checkSessionOnRequest: true)` every request with a session token also loads the session and gets `401`
once it is gone, at the cost of one `findSession` per request.

| Hook | Job |
|---|---|
| `createSession` | Store the session |
| `findSession` | Load it by id, `null` if there is none |
| `rotateSession` | Atomically replace it, `false` unless the stored `tokenHash` still equals `fromTokenHash` |
| `revokeSession` | Delete it |
| `listSessions` | All sessions of the user, expired and outdated ones are filtered out for you |
| `onTokenVersionChanged` | Store the raised token version, which ends all sessions |

Only the SHA-256 hash of the secret is stored. `AuthSession` has `toJson` and `fromJson` for file or document storage.
Use `auth.startSession(user)` to start a session from your own code, `auth.issueTokens(user)` gives stateless tokens.

</details>

<details>
<summary><b>Configuration</b></summary>
<br />

| Setting | Default |
|---|---|
| `AuthSettings.accessTokenTTL` | 60 minutes |
| `AuthSettings.refreshTokenTTL` | 30 days |
| `AuthSettings.passwordResetTokenTTL` | 30 minutes |
| `AuthSettings.emailVerificationTokenTTL` | 1 hour |
| `AuthSettings.urlTokenTTL` | 30 seconds |
| `AuthSettings.maxBodyBytes` | 64 KiB |
| `AuthSettings.passwordHashRounds` | 12 |
| `AuthSettings.maxFailedLogins` | 10 per `failedLoginWindow` (15 minutes) and login, `0` turns it off |
| `AuthSettings.sessionRotationGrace` | 30 seconds |
| `AuthSettings.checkSessionOnRequest` | `false` |
| `TwoFactorSettings.challengeTokenTTL` | 5 minutes |
| `TwoFactorSettings.allowedDriftSteps` | 1 (30 seconds each way) |
| `TwoFactorSettings.recoveryCodeCount` | 10 |

`DartAuth` also takes your own rate limiters (`loginLimiter`, `registerLimiter`, `passwordResetLimiter`,
`passwordChangeLimiter`, `twoFactorLimiter`) and error bodies:

```dart
errorResponses: ErrorResponses.defaults().override({
  ErrorType.invalidLoginCredentials: {'code': 'invalid_credentials'},
}),
```

The login, register and reset limiters count per client IP and only trust `CF-Connecting-IP` and `X-Forwarded-For`
from proxies in loopback and private networks. If clients in your LAN reach the server directly, pass limiters with
`keyFromRequest: RateLimitKeys.ip(trustedProxies: const [])`, see
[pyflat_shared_utils](https://pub.dev/packages/pyflat_shared_utils).

After `maxFailedLogins` wrong passwords for one login, further logins with it get `429` until the window has passed,
for unknown logins too, so the lock doesn't reveal which accounts exist. The count lives in memory.

The password change and two-factor limiters count per account. Your own limiters for them find the user id under
`DartAuth.accountContextKey` in the request context.

</details>

<details>
<summary><b>Your own user, login and token classes</b></summary>
<br />

Implement `AuthUser` on your own user class instead of extending `UserData`. For extra fields in the register body,
extend `RegisterData` and pass `fromRegisterJson`. A login body with other keys, e.g. `email`, needs `fromLoginJson`
returning a `LoginData`. Extra claims in the token need a `JwtData` subclass, `jwtDataFor` and `JwtCodec.fromJson`:

```dart
final auth = DartAuth<User, SignUp, Claims>(
  userManager: Users(),
  settings: const AuthSettings(),
  jwt: JwtCodec(secret: secret, issuer: 'my-app', fromJson: Claims.fromJson),
  fromLoginJson: (json) => LoginData(id: json['email'], password: json['password']),
  fromRegisterJson: SignUp.fromJson,
  jwtDataFor: (user, type) => Claims(id: user.id, type: type, tokenVersion: user.tokenVersion, email: user.email),
);
```

Clients import `package:dart_auth/models.dart` for the request and response classes, without any server code.

</details>

A complete server is in [example/example.dart](example/example.dart).

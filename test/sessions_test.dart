import 'dart:convert';

import 'package:dart_auth/dart_auth.dart';
import 'package:pyflat_shared_utils/pyflat_shared_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

const _password = 'correct horse';

class _Stored {
  String passwordHash;
  int tokenVersion = 0;
  bool twoFactor = false;
  String? secret;
  int lastCounter = -1;

  _Stored(this.passwordHash);
}

class _Manager extends UserManager<UserData, RegisterData> {
  final Map<String, _Stored> users = {};
  final Map<String, AuthSession> sessions = {};

  @override
  Future<AuthResult<UserData>> findById({required String id}) async {
    final stored = users[id];
    if (stored == null) {
      return const AuthResult.notFound();
    }
    return AuthResult.ok(
      UserData(
        id: id,
        passwordHash: stored.passwordHash,
        tokenVersion: stored.tokenVersion,
        twoFactorEnabled: stored.twoFactor,
        totpSecret: stored.secret,
      ),
    );
  }

  @override
  Future<bool> onPasswordChanged({
    required UserData user,
    required String passwordHash,
    required int tokenVersion,
  }) async {
    users[user.id]!
      ..passwordHash = passwordHash
      ..tokenVersion = tokenVersion;
    return true;
  }

  @override
  Future<void> createSession({required AuthSession session}) async =>
      sessions[session.id] = session;

  @override
  Future<AuthSession?> findSession({required String id}) async => sessions[id];

  @override
  Future<bool> rotateSession({
    required AuthSession session,
    required String fromTokenHash,
  }) async {
    if (sessions[session.id]?.tokenHash != fromTokenHash) {
      return false;
    }
    sessions[session.id] = session;
    return true;
  }

  @override
  Future<void> revokeSession({required String id}) async => sessions.remove(id);

  @override
  Future<List<AuthSession>> listSessions({required UserData user}) async =>
      sessions.values.toList();

  @override
  Future<bool> onTokenVersionChanged({
    required UserData user,
    required int tokenVersion,
  }) async {
    users[user.id]!.tokenVersion = tokenVersion;
    return true;
  }

  @override
  Future<bool> onTwoFactorSetup({
    required UserData user,
    required String secret,
  }) async {
    users[user.id]!.secret = secret;
    return true;
  }

  @override
  Future<bool> onTwoFactorEnabled({
    required UserData user,
    required List<String> recoveryCodeHashes,
    required int totpCounter,
  }) async {
    users[user.id]!
      ..twoFactor = true
      ..lastCounter = totpCounter;
    return true;
  }
}

RateLimiter _openLimiter() => RateLimiter(
  minInterval: Duration.zero,
  maxPerWindow: 100000,
  window: const Duration(minutes: 1),
  keyFromRequest: (_) => 'test',
);

typedef _Auth = DartAuth<UserData, RegisterData, JwtData>;

Future<(_Auth, _Manager)> _setup({
  bool enableSessions = true,
  bool checkSessionOnRequest = false,
  Duration sessionRotationGrace = const Duration(seconds: 30),
  int maxFailedLogins = 10,
}) async {
  final manager = _Manager();
  final auth = _Auth(
    userManager: manager,
    settings: AuthSettings(
      enableSessions: enableSessions,
      checkSessionOnRequest: checkSessionOnRequest,
      enable2FA: true,
      sessionRotationGrace: sessionRotationGrace,
      maxFailedLogins: maxFailedLogins,
      passwordHashRounds: 4,
    ),
    jwt: JwtCodec(
      secret: 'test-secret-with-at-least-32-bytes',
      issuer: 'test-issuer',
    ),
    loginLimiter: _openLimiter(),
    passwordChangeLimiter: _openLimiter(),
    twoFactorLimiter: _openLimiter(),
  );
  for (final id in ['alice', 'bob']) {
    manager.users[id] = _Stored(await auth.hashPassword(_password));
  }
  return (auth, manager);
}

Future<(int, Map<String, dynamic>)> _call(
  _Auth auth,
  String method,
  String path, {
  Object? body,
  String? token,
}) async {
  final response = await auth.authRouter.call(
    Request(
      method,
      Uri.parse('http://localhost$path'),
      body: body == null ? null : jsonEncode(body),
      headers: {
        'user-agent': 'test-agent',
        if (token != null) 'authorization': 'Bearer $token',
      },
    ),
  );
  final text = await response.readAsString();
  return (
    response.statusCode,
    text.startsWith('{')
        ? jsonDecode(text) as Map<String, dynamic>
        : <String, dynamic>{},
  );
}

Future<Map<String, dynamic>> _login(
  _Auth auth, {
  String id = 'alice',
  String password = _password,
}) async {
  final (status, body) = await _call(
    auth,
    'POST',
    '/login',
    body: {'id': id, 'password': password},
  );
  expect(status, 200);
  return body;
}

Future<(int, Map<String, dynamic>)> _refresh(_Auth auth, String token) =>
    _call(auth, 'POST', '/refresh', body: {'refreshToken': token});

void main() {
  group('sessions', () {
    test('login starts a session and stores only a hash', () async {
      final (auth, manager) = await _setup();

      final body = await _login(auth);
      final refreshToken = body['refreshToken'] as String;
      final [id, secret] = refreshToken.split('.');
      final session = manager.sessions[id]!;

      expect(session.userId, 'alice');
      expect(session.userAgent, 'test-agent');
      expect(session.tokenHash, isNot(contains(secret)));
      expect(DateTime.parse(body['refreshExpiresAt']), session.expiresAt);
    });

    test('refresh rotates the refresh token', () async {
      final (auth, _) = await _setup();
      final first = (await _login(auth))['refreshToken'] as String;

      final (status, body) = await _refresh(auth, first);
      final second = body['refreshToken'] as String;

      expect(status, 200);
      expect(body['token'], isA<String>());
      expect(second, isNot(first));
      expect(second.split('.').first, first.split('.').first);
      expect((await _refresh(auth, second)).$1, 200);
    });

    test('a reused refresh token ends the session', () async {
      final (auth, manager) = await _setup(sessionRotationGrace: Duration.zero);
      final first = (await _login(auth))['refreshToken'] as String;
      final second = (await _refresh(auth, first)).$2['refreshToken'] as String;

      final (reused, _) = await _refresh(auth, first);

      expect(reused, 401);
      expect(manager.sessions, isEmpty);
      expect((await _refresh(auth, second)).$1, 401);
    });

    test('a parallel refresh within the grace period is harmless', () async {
      final (auth, manager) = await _setup();
      final first = (await _login(auth))['refreshToken'] as String;
      final second = (await _refresh(auth, first)).$2['refreshToken'] as String;

      final (parallel, _) = await _refresh(auth, first);

      expect(parallel, 401);
      expect(manager.sessions, hasLength(1));
      expect((await _refresh(auth, second)).$1, 200);
    });

    test('a wrong secret for a known session ends it', () async {
      final (auth, manager) = await _setup();
      final token = (await _login(auth))['refreshToken'] as String;

      final (status, _) = await _refresh(
        auth,
        '${token.split('.').first}.guessed',
      );

      expect(status, 401);
      expect(manager.sessions, isEmpty);
    });

    test('an expired session is rejected and removed', () async {
      final (auth, manager) = await _setup();
      final token = (await _login(auth))['refreshToken'] as String;
      final id = token.split('.').first;
      final session = manager.sessions[id]!;
      manager.sessions[id] = AuthSession(
        id: id,
        userId: session.userId,
        tokenHash: session.tokenHash,
        tokenVersion: session.tokenVersion,
        createdAt: session.createdAt,
        lastUsedAt: session.lastUsedAt,
        expiresAt: DateTime.now().toUtc().subtract(const Duration(seconds: 1)),
      );

      expect((await _refresh(auth, token)).$1, 401);
      expect(manager.sessions, isEmpty);
    });

    test('logout ends only this session', () async {
      final (auth, manager) = await _setup();
      final phone = (await _login(auth))['refreshToken'] as String;
      final laptop = (await _login(auth))['refreshToken'] as String;

      final (status, _) = await _call(
        auth,
        'POST',
        '/logout',
        body: {'refreshToken': phone},
      );

      expect(status, 200);
      expect((await _refresh(auth, phone)).$1, 401);
      expect((await _refresh(auth, laptop)).$1, 200);
      expect(manager.sessions, hasLength(1));
    });

    test('logout ignores unknown tokens', () async {
      final (auth, manager) = await _setup();
      final token = (await _login(auth))['refreshToken'] as String;

      for (final other in ['garbage', '${token.split('.').first}.wrong']) {
        final (status, _) = await _call(
          auth,
          'POST',
          '/logout',
          body: {'refreshToken': other},
        );
        expect(status, 200);
      }
      expect(manager.sessions, hasLength(1));
    });

    test('logout everywhere ends all sessions and access tokens', () async {
      final (auth, _) = await _setup();
      final phone = await _login(auth);
      final laptop = await _login(auth);

      final (status, _) = await _call(
        auth,
        'POST',
        '/logout-everywhere',
        token: phone['token'],
      );

      expect(status, 200);
      expect((await _refresh(auth, phone['refreshToken'])).$1, 401);
      expect((await _refresh(auth, laptop['refreshToken'])).$1, 401);
      expect(
        (await _call(auth, 'GET', '/sessions', token: laptop['token'])).$1,
        401,
      );
    });

    test('lists only the own, current sessions without secrets', () async {
      final (auth, _) = await _setup();
      await _login(auth, id: 'bob');
      await _login(auth);
      final current = await _login(auth);

      final (status, body) = await _call(
        auth,
        'GET',
        '/sessions',
        token: current['token'],
      );
      final sessions = (body['sessions'] as List).cast<Map<String, dynamic>>();

      expect(status, 200);
      expect(sessions, hasLength(2));
      expect(
        sessions.map((s) => s.keys.toSet()),
        everyElement({
          'id',
          'createdAt',
          'lastUsedAt',
          'expiresAt',
          'userAgent',
          'current',
        }),
      );
      expect(sessions.where((s) => s['current'] == true).map((s) => s['id']), [
        (current['refreshToken'] as String).split('.').first,
      ]);
    });

    test('revokes an own session but not a foreign one', () async {
      final (auth, manager) = await _setup();
      final bob = (await _login(auth, id: 'bob'))['refreshToken'] as String;
      final other = (await _login(auth))['refreshToken'] as String;
      final current = await _login(auth);
      final otherId = other.split('.').first;
      final bobId = bob.split('.').first;

      final (foreign, _) = await _call(
        auth,
        'DELETE',
        '/sessions/$bobId',
        token: current['token'],
      );
      final (own, _) = await _call(
        auth,
        'DELETE',
        '/sessions/$otherId',
        token: current['token'],
      );

      expect(foreign, 404);
      expect(own, 200);
      expect(manager.sessions.keys, isNot(contains(otherId)));
      expect(manager.sessions.keys, contains(bobId));
    });

    test(
      'a password change ends the other sessions and keeps this one',
      () async {
        final (auth, manager) = await _setup();
        final other = await _login(auth);
        final current = await _login(auth);
        final currentId = (current['refreshToken'] as String).split('.').first;

        final (status, body) = await _call(
          auth,
          'POST',
          '/change-password',
          token: current['token'],
          body: {'currentPassword': _password, 'newPassword': 'new password'},
        );
        final renewed = body['refreshToken'] as String;

        expect(status, 200);
        expect(renewed.split('.').first, currentId);
        expect(renewed, isNot(current['refreshToken']));
        expect(manager.sessions[currentId]!.tokenVersion, 1);
        expect((await _refresh(auth, other['refreshToken'])).$1, 401);
        expect((await _refresh(auth, renewed)).$1, 200);
        expect(manager.sessions.keys, [currentId]);
      },
    );

    test('a password change with a stateless token starts a session', () async {
      final (auth, manager) = await _setup();
      final stateless = auth.issueTokens(
        (await manager.findById(id: 'alice')).userOrNull!,
      );

      final (status, body) = await _call(
        auth,
        'POST',
        '/change-password',
        token: stateless.token,
        body: {'currentPassword': _password, 'newPassword': 'new password'},
      );

      expect(status, 200);
      expect(manager.sessions.keys, [
        (body['refreshToken'] as String).split('.').first,
      ]);
    });

    test(
      'enabling 2FA ends the other sessions and returns new tokens',
      () async {
        final (auth, manager) = await _setup();
        final other = await _login(auth);
        final current = await _login(auth);
        final (_, setup) = await _call(
          auth,
          'POST',
          '/2fa/setup',
          token: current['token'],
          body: {'password': _password},
        );

        final (status, body) = await _call(
          auth,
          'POST',
          '/2fa/enable',
          token: current['token'],
          body: {
            'code': Totp.generateCode(
              secret: setup['secret'] as String,
              counter: Totp.counterAt(DateTime.now()),
            ),
          },
        );
        final tokens = SessionTokens.fromJson(body['tokens']);
        final currentId = (current['refreshToken'] as String).split('.').first;

        expect(status, 200);
        expect(manager.users['alice']!.tokenVersion, 1);
        expect(tokens.refreshToken.split('.').first, currentId);
        expect(
          auth.jwt
              .verifyWithClaims(token: tokens.token, type: JwtType.accessToken)!
              .claims['sid'],
          currentId,
        );
        expect((await _refresh(auth, other['refreshToken'])).$1, 401);
        expect((await _refresh(auth, tokens.refreshToken)).$1, 200);
      },
    );

    test('old JWT refresh tokens are turned into sessions', () async {
      final (stateless, _) = await _setup(enableSessions: false);
      final legacy = (await _login(stateless))['refreshToken'] as String;
      final (auth, manager) = await _setup();

      final (status, body) = await _refresh(auth, legacy);
      final upgraded = body['refreshToken'] as String;

      expect(status, 200);
      expect(upgraded.split('.'), hasLength(2));
      expect(manager.sessions.keys, [upgraded.split('.').first]);
      expect((await _refresh(auth, upgraded)).$1, 200);
    });

    test('routes do not exist unless enableSessions is set', () async {
      final (auth, _) = await _setup(enableSessions: false);

      expect((await _call(auth, 'POST', '/logout', body: {})).$1, 404);
      expect((await _call(auth, 'POST', '/logout-everywhere')).$1, 404);
      expect((await _call(auth, 'GET', '/sessions')).$1, 404);
      expect((await _call(auth, 'DELETE', '/sessions/x')).$1, 404);
    });

    test('without sessions the refresh token stays a JWT', () async {
      final (auth, manager) = await _setup(enableSessions: false);

      final token = (await _login(auth))['refreshToken'] as String;
      final (status, body) = await _refresh(auth, token);

      expect(token.split('.'), hasLength(3));
      expect(status, 200);
      expect(body.containsKey('refreshToken'), isFalse);
      expect(manager.sessions, isEmpty);
    });
  });

  group('checkSessionOnRequest', () {
    Future<int> me(_Auth auth, String token) async =>
        (await _call(auth, 'GET', '/sessions', token: token)).$1;

    Future<int> withUrlToken(_Auth auth, String token) async {
      final handler = auth
          .authMiddleware(allowUrlToken: true)
          .call((req) => Response.ok('ok'));
      return (await handler(
        Request('GET', Uri.parse('http://localhost/ws?token=$token')),
      )).statusCode;
    }

    test('a revoked session ends its access token right away', () async {
      final (auth, _) = await _setup(checkSessionOnRequest: true);
      final phone = await _login(auth);
      final laptop = await _login(auth);
      final phoneId = (phone['refreshToken'] as String).split('.').first;

      await _call(auth, 'DELETE', '/sessions/$phoneId', token: laptop['token']);

      expect(await me(auth, phone['token']), 401);
      expect(await me(auth, laptop['token']), 200);
    });

    test('logout ends the access token too', () async {
      final (auth, _) = await _setup(checkSessionOnRequest: true);
      final login = await _login(auth);

      await _call(
        auth,
        'POST',
        '/logout',
        body: {'refreshToken': login['refreshToken']},
      );

      expect(await me(auth, login['token']), 401);
    });

    test('url tokens belong to the session of their access token', () async {
      final (auth, manager) = await _setup(checkSessionOnRequest: true);
      final login = await _login(auth);
      final (_, body) = await _call(
        auth,
        'POST',
        '/url-token',
        token: login['token'],
      );
      final urlToken = body['token'] as String;
      final verified = auth.jwt.verifyWithClaims(
        token: urlToken,
        type: JwtType.urlToken,
      )!;
      final sessionId = verified.claims['sid'] as String;

      expect(await withUrlToken(auth, urlToken), 200);
      expect(await auth.isCurrent(verified.data, sessionId: sessionId), isTrue);

      manager.sessions.clear();

      expect(await withUrlToken(auth, urlToken), 401);
      expect(
        await auth.isCurrent(verified.data, sessionId: sessionId),
        isFalse,
      );
    });

    test('handlers know the session of the request', () async {
      final (auth, _) = await _setup(checkSessionOnRequest: true);
      final login = await _login(auth);
      String? seen;
      final handler = auth.authMiddleware().call((req) {
        seen = req.authSessionId;
        return Response.ok('ok');
      });

      await handler(
        Request(
          'GET',
          Uri.parse('http://localhost/api'),
          headers: {'authorization': 'Bearer ${login['token']}'},
        ),
      );

      expect(seen, (login['refreshToken'] as String).split('.').first);
    });

    test('refreshed access tokens keep the session', () async {
      final (auth, manager) = await _setup(checkSessionOnRequest: true);
      final login = await _login(auth);
      final (_, refreshed) = await _refresh(auth, login['refreshToken']);

      expect(await me(auth, refreshed['token']), 200);
      manager.sessions.clear();
      expect(await me(auth, refreshed['token']), 401);
    });

    test('without it a revoked session keeps its access token', () async {
      final (auth, _) = await _setup();
      final login = await _login(auth);

      await _call(
        auth,
        'POST',
        '/logout',
        body: {'refreshToken': login['refreshToken']},
      );

      expect(await me(auth, login['token']), 200);
    });

    test('stateless tokens are not affected', () async {
      final (auth, _) = await _setup(checkSessionOnRequest: true);
      final user = UserData(id: 'alice');

      final token = auth.issueTokens(user).token;
      final verified = auth.jwt.verifyWithClaims(
        token: token,
        type: JwtType.accessToken,
      )!;

      expect(verified.claims.containsKey('sid'), isFalse);
      expect(await me(auth, token), 200);
    });
  });

  group('failed logins', () {
    Future<int> attempt(_Auth auth, String id, String password) async =>
        (await _call(
          auth,
          'POST',
          '/login',
          body: {'id': id, 'password': password},
        )).$1;

    test('lock the account after too many wrong passwords', () async {
      final (auth, _) = await _setup(maxFailedLogins: 3);

      for (var i = 0; i < 3; i++) {
        expect(await attempt(auth, 'alice', 'wrong'), 403);
      }

      expect(await attempt(auth, 'ALICE ', _password), 429);
      expect(await attempt(auth, 'bob', _password), 200);
    });

    test('lock unknown accounts the same way', () async {
      final (auth, _) = await _setup(maxFailedLogins: 3);

      for (var i = 0; i < 3; i++) {
        expect(await attempt(auth, 'nobody', 'wrong'), 403);
      }

      expect(await attempt(auth, 'nobody', 'wrong'), 429);
    });

    test('a successful login resets the count', () async {
      final (auth, _) = await _setup(maxFailedLogins: 3);

      await attempt(auth, 'alice', 'wrong');
      await attempt(auth, 'alice', 'wrong');
      expect(await attempt(auth, 'alice', _password), 200);
      await attempt(auth, 'alice', 'wrong');
      await attempt(auth, 'alice', 'wrong');

      expect(await attempt(auth, 'alice', _password), 200);
    });

    test('0 turns the lock off', () async {
      final (auth, _) = await _setup(maxFailedLogins: 0);

      for (var i = 0; i < 12; i++) {
        expect(await attempt(auth, 'alice', 'wrong'), 403);
      }
    });
  });
}

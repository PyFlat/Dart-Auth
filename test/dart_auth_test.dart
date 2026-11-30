import 'dart:async';
import 'dart:convert';

import 'package:dart_auth/dart_auth.dart';
import 'package:pyflat_shared_utils/pyflat_shared_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

const _password = 'correct horse';

class _Stored {
  String passwordHash;
  int tokenVersion = 0;
  bool emailVerified = false;
  bool locked = false;

  _Stored(this.passwordHash);
}

class _Manager extends UserManager<UserData, RegisterData> {
  final Map<String, _Stored> users = {};
  Response? unknownUserError;
  Future<void> Function(UserData user)? onSendPasswordReset;
  final List<String> passwordResetsSent = [];
  final List<String> created = [];
  final List<String> succeeded = [];
  final List<String> failed = [];

  @override
  Future<AuthResult<UserData>> findById({required String id}) async {
    final stored = users[id];
    if (stored == null) {
      final error = unknownUserError;
      return error == null
          ? const AuthResult.notFound()
          : AuthResult.error(error);
    }
    return AuthResult.ok(
      UserData(
        id: id,
        passwordHash: stored.passwordHash,
        tokenVersion: stored.tokenVersion,
        emailVerified: stored.emailVerified,
      ),
    );
  }

  @override
  Future<AuthResult<UserData>> findByLogin({required String login}) =>
      findById(id: login.replaceFirst('@example.com', ''));

  @override
  Future<AuthResult<UserData>> createUser({
    required RegisterData data,
    required String passwordHash,
  }) async {
    if (users.containsKey(data.id)) {
      return AuthResult.error(JsonResponse.conflict({'error': 'exists'}));
    }
    created.add(data.id);
    users[data.id] = _Stored(passwordHash);
    return findById(id: data.id);
  }

  @override
  Future<Response?> validatePassword({required String password}) async =>
      password.length < 8 ? JsonResponse.badRequest({'error': 'short'}) : null;

  @override
  Future<Response?> canLogin({
    required UserData user,
    required Request request,
  }) async => users[user.id]!.locked
      ? JsonResponse.forbidden({'error': 'locked'})
      : null;

  @override
  Future<void> onLoginSucceeded({
    required UserData user,
    required Request request,
  }) async => succeeded.add(user.id);

  @override
  Future<void> onLoginFailed({
    required String login,
    required Request request,
  }) async => failed.add(login);

  @override
  Future<bool> onEmailVerified({required UserData user}) async {
    users[user.id]!.emailVerified = true;
    return true;
  }

  @override
  Future<void> sendPasswordResetMessage({required UserData user}) async {
    passwordResetsSent.add(user.id);
    await onSendPasswordReset?.call(user);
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
}

RateLimiter _openLimiter() => RateLimiter(
  minInterval: Duration.zero,
  maxPerWindow: 100000,
  window: const Duration(minutes: 1),
  getIpFromRequest: (_) => 'test',
);

typedef _Auth = DartAuth<UserData, RegisterData, JwtData>;

Future<(_Auth, _Manager)> _setup({
  AuthSettings settings = const AuthSettings(
    enableEmailVerification: true,
    passwordHashRounds: 4,
  ),
}) async {
  final manager = _Manager();
  final auth = _Auth(
    userManager: manager,
    settings: settings,
    jwt: JwtCodec(
      secret: 'test-secret-with-at-least-32-bytes',
      issuer: 'test-issuer',
    ),
    loginLimiter: _openLimiter(),
    registerLimiter: _openLimiter(),
    passwordResetLimiter: _openLimiter(),
    passwordChangeLimiter: _openLimiter(),
  );
  manager.users['alice'] = _Stored(await auth.hashPassword(_password));
  return (auth, manager);
}

Future<(int, Map<String, dynamic>)> _read(Response response) async {
  final text = await response.readAsString();
  return (
    response.statusCode,
    text.startsWith('{')
        ? jsonDecode(text) as Map<String, dynamic>
        : <String, dynamic>{},
  );
}

Future<(int, Map<String, dynamic>)> _post(
  _Auth auth,
  String path,
  Object body, {
  String? token,
}) async => _read(
  await auth.authRouter.call(
    Request(
      'POST',
      Uri.parse('http://localhost$path'),
      body: body is String ? body : jsonEncode(body),
      headers: {if (token != null) 'authorization': 'Bearer $token'},
    ),
  ),
);

Future<Response> _get(_Auth auth, String path) =>
    auth.authRouter.call(Request('GET', Uri.parse('http://localhost$path')));

Request _apiRequest({String? header, String? query, String path = 'me'}) =>
    Request(
      'GET',
      Uri.parse(
        'http://localhost/api/$path${query == null ? '' : '?token=$query'}',
      ),
      headers: {'authorization': ?header},
    );

Future<int> _protected(
  _Auth auth, {
  String? header,
  String? query,
  bool allowQueryToken = false,
}) async {
  final handler = auth
      .authMiddleware(allowQueryToken: allowQueryToken)
      .call((req) => Response.ok('ok'));
  final response = await handler(_apiRequest(header: header, query: query));
  return response.statusCode;
}

Future<Map<String, dynamic>> _login(_Auth auth, {String id = 'alice'}) async {
  final (status, body) = await _post(auth, '/login', {
    'id': id,
    'password': _password,
  });
  expect(status, 200);
  return body;
}

Future<UserData> _user(_Manager manager) async =>
    (await manager.findById(id: 'alice')).userOrNull!;

void main() {
  group('login', () {
    test('returns tokens without leaking the password hash', () async {
      final (auth, _) = await _setup();

      final body = await _login(auth);

      expect(body['token'], isA<String>());
      expect(body['refreshToken'], isA<String>());
      expect(body['user'], {
        'id': 'alice',
        'emailVerified': false,
        'twoFactorEnabled': false,
      });
    });

    test('returns timestamps in UTC', () async {
      final (auth, _) = await _setup();

      final body = await _login(auth);

      for (final key in ['issuedAt', 'expiresAt', 'refreshExpiresAt']) {
        expect(body[key], endsWith('Z'));
      }
    });

    test('looks the user up with findByLogin', () async {
      final (auth, _) = await _setup();

      final body = await _login(auth, id: 'alice@example.com');

      expect(body['user']['id'], 'alice');
    });

    test('unknown user looks like a wrong password', () async {
      final (auth, manager) = await _setup();

      final wrongPassword = await _post(auth, '/login', {
        'id': 'alice',
        'password': 'wrong',
      });
      final unknownUser = await _post(auth, '/login', {
        'id': 'bob',
        'password': 'wrong',
      });

      expect(wrongPassword.$1, 403);
      expect(unknownUser.$1, wrongPassword.$1);
      expect(unknownUser.$2, wrongPassword.$2);
      expect(manager.failed, ['alice', 'bob']);
      expect(manager.succeeded, isEmpty);
    });

    test('passes errors from the UserManager through', () async {
      final (auth, manager) = await _setup();
      manager.unknownUserError = JsonResponse.internalServerError({
        'error': 'db down',
      });

      final (status, body) = await _post(auth, '/login', {
        'id': 'bob',
        'password': 'wrong',
      });

      expect(status, 500);
      expect(body['error'], 'db down');
    });

    test('canLogin can refuse a correct password', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.locked = true;

      final (status, body) = await _post(auth, '/login', {
        'id': 'alice',
        'password': _password,
      });

      expect(status, 403);
      expect(body, {'error': 'locked'});
      expect(manager.succeeded, isEmpty);
    });

    test('reports a successful login', () async {
      final (auth, manager) = await _setup();

      await _login(auth);

      expect(manager.succeeded, ['alice']);
    });

    test('rejects bodies above maxBodyBytes', () async {
      final (auth, _) = await _setup(
        settings: const AuthSettings(maxBodyBytes: 100, passwordHashRounds: 4),
      );

      final (status, _) = await _post(auth, '/login', {
        'id': 'alice',
        'password': 'x' * 200,
      });

      expect(status, 400);
    });
  });

  group('register', () {
    test('creates the user with a hashed password', () async {
      final (auth, manager) = await _setup();

      final (status, body) = await _post(auth, '/register', {
        'id': 'bob',
        'password': 'long enough',
      });

      expect(status, 200);
      expect(body, {
        'id': 'bob',
        'emailVerified': false,
        'twoFactorEnabled': false,
      });
      expect(
        await auth.verifyPassword(
          password: 'long enough',
          hash: manager.users['bob']!.passwordHash,
        ),
        isTrue,
      );
    });

    test('validates before creating the user', () async {
      final (auth, manager) = await _setup();

      final (status, body) = await _post(auth, '/register', {
        'id': 'bob',
        'password': 'short',
      });

      expect(status, 400);
      expect(body, {'error': 'short'});
      expect(manager.created, isEmpty);
    });

    test('passes errors from createUser through', () async {
      final (auth, _) = await _setup();

      final (status, body) = await _post(auth, '/register', {
        'id': 'alice',
        'password': 'long enough',
      });

      expect(status, 409);
      expect(body, {'error': 'exists'});
    });
  });

  group('settings', () {
    test('disabled features have no routes', () async {
      final (auth, _) = await _setup(
        settings: const AuthSettings(
          enableRegistration: false,
          enablePasswordReset: false,
          enablePasswordChange: false,
          passwordHashRounds: 4,
        ),
      );

      for (final path in [
        '/register',
        '/request-password-reset',
        '/reset-password',
        '/change-password',
      ]) {
        expect((await _post(auth, path, {})).$1, 404, reason: path);
      }
      expect((await _get(auth, '/verify-email?token=x')).statusCode, 404);
    });
  });

  group('authMiddleware', () {
    test('puts user and token into the request', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.emailVerified = true;
      final token = (await _login(auth))['token'];

      late UserData user;
      late JwtData jwt;
      final handler = auth.authMiddleware().call((req) {
        user = req.authUser<UserData>();
        jwt = req.authJwt<JwtData>();
        return Response.ok('ok');
      });
      final response = await handler(_apiRequest(header: 'Bearer $token'));

      expect(response.statusCode, 200);
      expect(user.id, 'alice');
      expect(jwt.type, JwtType.accessToken);
    });

    test('ignores ?token= unless allowed', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.emailVerified = true;
      final token = (await _login(auth))['token'] as String;

      expect(await _protected(auth, query: token), 401);
      expect(await _protected(auth, query: token, allowQueryToken: true), 200);
    });

    test('an invalid header is not overruled by ?token=', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.emailVerified = true;
      final token = (await _login(auth))['token'] as String;

      for (final header in ['Bearer invalid', 'Basic abc']) {
        expect(
          await _protected(
            auth,
            header: header,
            query: token,
            allowQueryToken: true,
          ),
          401,
          reason: header,
        );
      }
    });

    test('rejects tokens after the token version changed', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.emailVerified = true;
      final token = (await _login(auth))['token'];

      manager.users['alice']!.tokenVersion++;

      expect(await _protected(auth, header: 'Bearer $token'), 401);
    });

    test('requires a verified email unless allowed', () async {
      final (auth, _) = await _setup();
      final token = (await _login(auth))['token'];
      final handler = auth
          .authMiddleware(
            allowUnverifiedEmail: (req) => req.url.path == 'api/resend',
          )
          .call((req) => Response.ok('ok'));

      final blocked = await handler(_apiRequest(header: 'Bearer $token'));
      final allowed = await handler(
        _apiRequest(header: 'Bearer $token', path: 'resend'),
      );

      expect(blocked.statusCode, 403);
      expect(allowed.statusCode, 200);
    });

    test('optional lets anonymous requests through', () async {
      final (auth, _) = await _setup();
      final handler = auth
          .authMiddleware(optional: true)
          .call(
            (req) => Response.ok(req.authUserOrNull<UserData>()?.id ?? 'anon'),
          );

      final anonymous = await handler(_apiRequest());
      final invalid = await handler(_apiRequest(header: 'Bearer invalid'));

      expect(await anonymous.readAsString(), 'anon');
      expect(invalid.statusCode, 401);
    });
  });

  group('url tokens', () {
    Future<int> withUrlToken(
      _Auth auth, {
      String? header,
      String? query,
    }) async {
      final handler = auth
          .authMiddleware(allowUrlToken: true)
          .call((req) => Response.ok('ok'));
      return (await handler(
        _apiRequest(header: header, query: query),
      )).statusCode;
    }

    Future<(String, String)> tokens(_Auth auth, _Manager manager) async {
      manager.users['alice']!.emailVerified = true;
      final access = (await _login(auth))['token'] as String;
      final (status, body) = await _post(auth, '/url-token', {}, token: access);
      expect(status, 200);
      return (access, body['token'] as String);
    }

    test('are short-lived and need an access token', () async {
      final (auth, manager) = await _setup();
      final (access, _) = await tokens(auth, manager);

      final (status, body) = await _post(auth, '/url-token', {}, token: access);
      final expiresIn = DateTime.parse(
        body['expiresAt'],
      ).difference(DateTime.now());

      expect(status, 200);
      expect(expiresIn, lessThanOrEqualTo(const Duration(seconds: 30)));
      expect((await _post(auth, '/url-token', {})).$1, 401);
    });

    test('work in the query with allowUrlToken', () async {
      final (auth, manager) = await _setup();
      final (access, url) = await tokens(auth, manager);

      expect(await withUrlToken(auth, query: url), 200);
      expect(await withUrlToken(auth, query: access), 401);
      expect(await _protected(auth, query: url), 401);
    });

    test('are no access tokens', () async {
      final (auth, manager) = await _setup();
      final (_, url) = await tokens(auth, manager);

      expect(await _protected(auth, header: 'Bearer $url'), 401);
      expect(await withUrlToken(auth, header: 'Bearer $url'), 401);
    });

    test('die with the token version', () async {
      final (auth, manager) = await _setup();
      final (_, url) = await tokens(auth, manager);

      manager.users['alice']!.tokenVersion++;

      expect(await withUrlToken(auth, query: url), 401);
    });

    test('isCurrent notices sign outs and deleted users', () async {
      final (auth, manager) = await _setup();
      final (_, url) = await tokens(auth, manager);
      final jwt = auth.jwt.verify(token: url, type: JwtType.urlToken)!;

      expect(await auth.isCurrent(jwt), isTrue);
      manager.users['alice']!.tokenVersion++;
      expect(await auth.isCurrent(jwt), isFalse);
      manager.users.remove('alice');
      expect(await auth.isCurrent(jwt), isFalse);
    });
  });

  group('authenticate', () {
    test('tells anonymous, rejected and authenticated apart', () async {
      final (auth, _) = await _setup();
      final token = (await _login(auth))['token'];

      expect(await auth.authenticate(_apiRequest()), isA<Anonymous>());
      expect(
        await auth.authenticate(_apiRequest(header: 'Bearer invalid')),
        isA<Rejected>(),
      );
      final result = await auth.authenticate(
        _apiRequest(header: 'Bearer $token'),
      );
      expect(result, isA<Authenticated<UserData, JwtData>>());
      expect((result as Authenticated<UserData, JwtData>).user.id, 'alice');
    });
  });

  group('authorize', () {
    test('lets only matching users through', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.emailVerified = true;
      final token = (await _login(auth))['token'];

      Future<int> call(bool allowed) async {
        final handler = const Pipeline()
            .addMiddleware(auth.authMiddleware())
            .addMiddleware(auth.authorize((user, _) => allowed))
            .addHandler((_) => Response.ok('ok'));
        return (await handler(_apiRequest(header: 'Bearer $token'))).statusCode;
      }

      expect(await call(true), 200);
      expect(await call(false), 403);
    });

    test('needs authMiddleware in front of it', () async {
      final (auth, _) = await _setup();
      final handler = auth
          .authorize((user, _) => true)
          .call((_) => Response.ok('ok'));

      expect((await handler(_apiRequest())).statusCode, 401);
    });
  });

  group('refresh', () {
    test('issues a new access token', () async {
      final (auth, _) = await _setup();
      final login = await _login(auth);

      final (status, body) = await _post(auth, '/refresh', {
        'refreshToken': login['refreshToken'],
      });

      expect(status, 200);
      expect(
        auth.jwt.verify(token: body['token'], type: JwtType.accessToken)?.id,
        'alice',
      );
    });

    test('does not accept an access token', () async {
      final (auth, _) = await _setup();
      final login = await _login(auth);

      final (status, _) = await _post(auth, '/refresh', {
        'refreshToken': login['token'],
      });

      expect(status, 401);
    });
  });

  group('change password', () {
    test('needs the current password', () async {
      final (auth, _) = await _setup();
      final token = (await _login(auth))['token'];

      final (status, _) = await _post(auth, '/change-password', {
        'currentPassword': 'wrong',
        'newPassword': 'new password',
      }, token: token);

      expect(status, 403);
    });

    test('validates the new password', () async {
      final (auth, _) = await _setup();
      final token = (await _login(auth))['token'];

      final (status, body) = await _post(auth, '/change-password', {
        'currentPassword': _password,
        'newPassword': 'short',
      }, token: token);

      expect(status, 400);
      expect(body, {'error': 'short'});
    });

    test('signs out other sessions and returns new tokens', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.emailVerified = true;
      final oldToken = (await _login(auth))['token'];

      final (status, body) = await _post(auth, '/change-password', {
        'currentPassword': _password,
        'newPassword': 'new password',
      }, token: oldToken);

      expect(status, 200);
      expect(manager.users['alice']!.tokenVersion, 1);
      expect(await _protected(auth, header: 'Bearer $oldToken'), 401);
      expect(await _protected(auth, header: 'Bearer ${body['token']}'), 200);
    });
  });

  group('password reset', () {
    test('answers the same for unknown users', () async {
      final (auth, manager) = await _setup();

      final known = await _post(auth, '/request-password-reset', {
        'id': 'alice@example.com',
      });
      final unknown = await _post(auth, '/request-password-reset', {
        'id': 'bob',
      });

      expect(known.$1, unknown.$1);
      expect(known.$2, unknown.$2);
      await Future<void>.delayed(Duration.zero);
      expect(manager.passwordResetsSent, ['alice']);
    });

    test('does not wait for the message to be sent', () async {
      final (auth, manager) = await _setup();
      final sending = Completer<void>();
      manager.onSendPasswordReset = (_) => sending.future;

      final (status, _) = await _post(auth, '/request-password-reset', {
        'id': 'alice',
      });

      expect(status, 200);
      expect(sending.isCompleted, isFalse);
    });

    test('a failing message does not break the request', () async {
      final (auth, manager) = await _setup();
      manager.onSendPasswordReset = (_) => throw StateError('smtp down');

      final (status, _) = await _post(auth, '/request-password-reset', {
        'id': 'alice',
      });

      expect(status, 200);
    });

    test('resets the password once and signs out everywhere', () async {
      final (auth, manager) = await _setup();
      final oldAccess = (await _login(auth))['token'];
      final token = auth.createPasswordResetToken(await _user(manager));

      final first = await _post(auth, '/reset-password', {
        'token': token,
        'password': 'new password',
      });
      final second = await _post(auth, '/reset-password', {
        'token': token,
        'password': 'other password',
      });

      expect(first.$1, 200);
      expect(second.$1, 401);
      expect(manager.users['alice']!.tokenVersion, 1);
      expect(await _protected(auth, header: 'Bearer $oldAccess'), 401);
      expect(
        (await _post(auth, '/login', {
          'id': 'alice',
          'password': 'new password',
        })).$1,
        200,
      );
    });

    test('validates the new password', () async {
      final (auth, manager) = await _setup();
      final token = auth.createPasswordResetToken(await _user(manager));

      final (status, _) = await _post(auth, '/reset-password', {
        'token': token,
        'password': 'short',
      });

      expect(status, 400);
      expect(manager.users['alice']!.tokenVersion, 0);
    });
  });

  group('tokens', () {
    Map<String, dynamic> payloadOf(String token) => jsonDecode(
      utf8.decode(base64Url.decode(base64Url.normalize(token.split('.')[1]))),
    );

    test('use the TTL from the settings', () async {
      final (auth, manager) = await _setup(
        settings: const AuthSettings(
          passwordResetTokenTTL: Duration(minutes: 7),
          passwordHashRounds: 4,
        ),
      );

      final payload = payloadOf(
        auth.createPasswordResetToken(await _user(manager)),
      );

      expect(payload['type'], 'passwordResetToken');
      expect(payload['exp'] - payload['iat'], 7 * 60);
    });

    test('createToken takes its own TTL', () async {
      final (auth, manager) = await _setup();

      final payload = payloadOf(
        auth.createToken(
          await _user(manager),
          JwtType.accessToken,
          ttl: const Duration(seconds: 42),
        ),
      );

      expect(payload['exp'] - payload['iat'], 42);
    });
  });

  group('verify-email', () {
    test('verifies with a fresh token', () async {
      final (auth, manager) = await _setup();
      final token = auth.createEmailVerificationToken(await _user(manager));

      final response = await _get(auth, '/verify-email?token=$token');

      expect(response.statusCode, 200);
      expect(manager.users['alice']!.emailVerified, isTrue);
    });

    test('rejects a token from before a token version change', () async {
      final (auth, manager) = await _setup();
      final token = auth.createEmailVerificationToken(await _user(manager));

      manager.users['alice']!.tokenVersion++;
      final response = await _get(auth, '/verify-email?token=$token');

      expect(response.statusCode, 401);
      expect(manager.users['alice']!.emailVerified, isFalse);
    });

    test('rejects a token of a deleted user', () async {
      final (auth, manager) = await _setup();
      final token = auth.createEmailVerificationToken(await _user(manager));

      manager.users.remove('alice');
      final response = await _get(auth, '/verify-email?token=$token');

      expect(response.statusCode, 401);
    });

    test('rejects other token types', () async {
      final (auth, _) = await _setup();
      final token = (await _login(auth))['token'];

      final response = await _get(auth, '/verify-email?token=$token');

      expect(response.statusCode, 401);
    });
  });
}

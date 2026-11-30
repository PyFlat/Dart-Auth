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

  _Stored(this.passwordHash);
}

class _Manager extends UserManager<UserData, RegisterData> {
  final Map<String, _Stored> users = {};
  Response? unknownUserError;
  Future<void> Function(UserData user)? onSendPasswordReset;
  final List<String> passwordResetsSent = [];

  @override
  Future<UserOrError<UserData>> findById({required String id}) async {
    final stored = users[id];
    if (stored == null) {
      return (user: null, error: unknownUserError);
    }
    return (
      user: UserData(
        id: id,
        passwordHash: stored.passwordHash,
        tokenVersion: stored.tokenVersion,
        emailVerified: stored.emailVerified,
      ),
      error: null,
    );
  }

  @override
  Future<UserOrError<UserData>> createUser({
    required RegisterData registerData,
  }) async {
    users[registerData.id] = _Stored(registerData.passwordHash!);
    return findById(id: registerData.id);
  }

  @override
  Future<bool> onEmailVerified({required String id}) async {
    users[id]!.emailVerified = true;
    return true;
  }

  @override
  Future<void> sendPasswordResetMessage({required UserData user}) async {
    passwordResetsSent.add(user.id);
    await onSendPasswordReset?.call(user);
  }

  @override
  Future<bool> onPasswordReset({
    required UserData user,
    required String newPasswordHash,
    required int newTokenVersion,
  }) async {
    users[user.id]!
      ..passwordHash = newPasswordHash
      ..tokenVersion = newTokenVersion;
    return true;
  }
}

RateLimiter _openLimiter() => RateLimiter(
  minInterval: Duration.zero,
  maxPerWindow: 100000,
  window: const Duration(minutes: 1),
  getIpFromRequest: (_) => 'test',
);

typedef _Auth = DartAuth<UserData, LoginData, RegisterData, JwtData>;

Future<(_Auth, _Manager)> _setup({
  AuthSettings settings = const AuthSettings(enableEmailVerification: true),
}) async {
  final manager = _Manager();
  final auth = _Auth(
    userManager: manager,
    settings: settings,
    jwt: JwtCodec(
      secret: 'test-secret-with-at-least-32-bytes',
      issuer: 'test-issuer',
    ),
    hashRounds: 4,
    loginLimiter: _openLimiter(),
    registerLimiter: _openLimiter(),
    passwordResetLimiter: _openLimiter(),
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
  Object body,
) async => _read(
  await auth.authRouter.call(
    Request(
      'POST',
      Uri.parse('http://localhost$path'),
      body: body is String ? body : jsonEncode(body),
    ),
  ),
);

Future<Response> _get(_Auth auth, String path) =>
    auth.authRouter.call(Request('GET', Uri.parse('http://localhost$path')));

Future<int> _protected(
  _Auth auth, {
  String? header,
  String? query,
  bool allowQueryToken = false,
}) async {
  final handler = auth
      .authMiddleware(allowQueryToken: allowQueryToken)
      .call((req) => Response.ok('ok'));
  final response = await handler(
    Request(
      'GET',
      Uri.parse(
        'http://localhost/api/me${query == null ? '' : '?token=$query'}',
      ),
      headers: {'authorization': ?header},
    ),
  );
  return response.statusCode;
}

Future<Map<String, dynamic>> _login(_Auth auth) async {
  final (status, body) = await _post(auth, '/login', {
    'id': 'alice',
    'password': _password,
  });
  expect(status, 200);
  return body;
}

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
        'twoFactorEnabled': null,
      });
    });

    test('returns timestamps in UTC', () async {
      final (auth, _) = await _setup();

      final body = await _login(auth);

      for (final key in ['issuedAt', 'expiresAt', 'refreshExpiresAt']) {
        expect(body[key], endsWith('Z'));
      }
    });

    test('unknown user looks like a wrong password', () async {
      final (auth, manager) = await _setup();
      manager.unknownUserError = JsonResponse.unauthorized({'error': 'nope'});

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
    });

    test('passes server errors from findById through', () async {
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

    test('rejects bodies above maxBodyBytes', () async {
      final (auth, _) = await _setup(
        settings: const AuthSettings(maxBodyBytes: 100),
      );

      final (status, _) = await _post(auth, '/login', {
        'id': 'alice',
        'password': 'x' * 200,
      });

      expect(status, 400);
    });
  });

  group('authMiddleware', () {
    test('accepts a bearer token', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.emailVerified = true;
      final token = (await _login(auth))['token'];

      expect(await _protected(auth, header: 'Bearer $token'), 200);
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

      expect(
        await _protected(
          auth,
          header: 'Bearer invalid',
          query: token,
          allowQueryToken: true,
        ),
        401,
      );
      expect(
        await _protected(
          auth,
          header: 'Basic abc',
          query: token,
          allowQueryToken: true,
        ),
        401,
      );
    });

    test('rejects tokens after the token version changed', () async {
      final (auth, manager) = await _setup();
      manager.users['alice']!.emailVerified = true;
      final token = (await _login(auth))['token'];

      manager.users['alice']!.tokenVersion++;

      expect(await _protected(auth, header: 'Bearer $token'), 401);
    });

    test('requires a verified email', () async {
      final (auth, _) = await _setup();
      final token = (await _login(auth))['token'];

      expect(await _protected(auth, header: 'Bearer $token'), 403);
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

  group('password reset', () {
    test('answers the same for unknown users', () async {
      final (auth, manager) = await _setup();

      final known = await _post(auth, '/request-password-reset', {
        'id': 'alice',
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
      final user = (await manager.findById(id: 'alice')).user!;
      final token = auth.createPasswordResetToken(user);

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

    test('reset tokens live for passwordResetTokenTTL', () async {
      final (auth, manager) = await _setup(
        settings: const AuthSettings(
          passwordResetTokenTTL: Duration(minutes: 7),
        ),
      );
      final user = (await manager.findById(id: 'alice')).user!;
      final parts = auth.createPasswordResetToken(user).split('.');
      final payload = jsonDecode(
        utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))),
      );

      expect(payload['type'], 'passwordResetToken');
      expect(payload['exp'] - payload['iat'], 7 * 60);
    });
  });

  group('verify-email', () {
    test('verifies with a fresh token', () async {
      final (auth, manager) = await _setup();
      final user = (await manager.findById(id: 'alice')).user!;
      final token = auth.createEmailVerificationToken(user);

      final response = await _get(auth, '/verify-email?token=$token');

      expect(response.statusCode, 200);
      expect(manager.users['alice']!.emailVerified, isTrue);
    });

    test('rejects a token from before a token version change', () async {
      final (auth, manager) = await _setup();
      final user = (await manager.findById(id: 'alice')).user!;
      final token = auth.createEmailVerificationToken(user);

      manager.users['alice']!.tokenVersion++;
      final response = await _get(auth, '/verify-email?token=$token');

      expect(response.statusCode, 401);
      expect(manager.users['alice']!.emailVerified, isFalse);
    });

    test('rejects a token of a deleted user', () async {
      final (auth, manager) = await _setup();
      final user = (await manager.findById(id: 'alice')).user!;
      final token = auth.createEmailVerificationToken(user);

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

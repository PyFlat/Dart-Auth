import 'dart:convert';

import 'package:dart_auth/dart_auth.dart';
import 'package:pyflat_shared_utils/pyflat_shared_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

const _rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const _password = 'correct horse';

class _Stored {
  String passwordHash;
  int tokenVersion = 0;
  bool enabled = false;
  String? secret;
  int lastCounter = -1;
  Set<String> recoveryHashes = {};

  _Stored(this.passwordHash);
}

class _LegacyManager extends UserManager<UserData, RegisterData> {
  @override
  Future<UserOrError<UserData>> findById({required String id}) async =>
      (user: null, error: null);

  @override
  Future<UserOrError<UserData>> createUser({
    required RegisterData registerData,
  }) => throw UnimplementedError();

  @override
  Future<bool> onEmailVerified({required String id}) async => false;

  @override
  Future<void> sendPasswordResetMessage({required UserData user}) async {}

  @override
  Future<bool> onPasswordReset({
    required UserData user,
    required String newPasswordHash,
    required int newTokenVersion,
  }) async => false;
}

class _Manager extends _LegacyManager {
  final Map<String, _Stored> users = {};

  @override
  Future<UserOrError<UserData>> findById({required String id}) async {
    final stored = users[id];
    if (stored == null) {
      return (user: null, error: null);
    }
    return (
      user: UserData(
        id: id,
        passwordHash: stored.passwordHash,
        tokenVersion: stored.tokenVersion,
        twoFactorEnabled: stored.enabled,
        totpSecret: stored.secret,
      ),
      error: null,
    );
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
      ..enabled = true
      ..lastCounter = totpCounter
      ..recoveryHashes = recoveryCodeHashes.toSet();
    return true;
  }

  @override
  Future<bool> onTwoFactorDisabled({required UserData user}) async {
    users[user.id]!
      ..enabled = false
      ..secret = null
      ..lastCounter = -1
      ..recoveryHashes = {};
    return true;
  }

  @override
  Future<bool> consumeTotpCounter({
    required UserData user,
    required int counter,
  }) async {
    final stored = users[user.id]!;
    if (counter <= stored.lastCounter) {
      return false;
    }
    stored.lastCounter = counter;
    return true;
  }

  @override
  Future<bool> consumeRecoveryCode({
    required UserData user,
    required String codeHash,
  }) async => users[user.id]!.recoveryHashes.remove(codeHash);
}

RateLimiter _openLimiter() => RateLimiter(
  minInterval: Duration.zero,
  maxPerWindow: 100000,
  window: const Duration(minutes: 1),
  getIpFromRequest: (_) => 'test',
);

typedef _Auth = DartAuth<UserData, LoginData, RegisterData, JwtData>;

_Auth _buildAuth(
  _Manager manager, {
  bool enable2FA = true,
  RateLimiter? twoFactorLimiter,
}) => _Auth(
  userManager: manager,
  settings: AuthSettings(enable2FA: enable2FA),
  jwt: JwtCodec(
    secret: 'test-secret-with-at-least-32-bytes',
    issuer: 'test-issuer',
  ),
  hashRounds: 4,
  loginLimiter: _openLimiter(),
  twoFactorLimiter: twoFactorLimiter ?? _openLimiter(),
);

Future<(int, Map<String, dynamic>)> _post(
  _Auth auth,
  String path,
  Map<String, dynamic> body, {
  String? token,
}) async {
  final response = await auth.authRouter.call(
    Request(
      'POST',
      Uri.parse('http://localhost$path'),
      body: jsonEncode(body),
      headers: {if (token != null) 'authorization': 'Bearer $token'},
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

String _currentCode(String secret, {int offset = 0}) => Totp.generateCode(
  secret: secret,
  counter: Totp.counterAt(DateTime.now()) + offset,
);

void main() {
  group('Totp', () {
    test('matches the RFC 6238 SHA-1 vectors', () {
      final vectors = {
        59: '287082',
        1111111109: '081804',
        1234567890: '005924',
        2000000000: '279037',
      };
      vectors.forEach((seconds, code) {
        expect(
          Totp.generateCode(secret: _rfcSecret, counter: seconds ~/ 30),
          code,
        );
      });
    });

    test('generated secrets are valid base32 of 160 bits', () {
      final secret = Totp.generateSecret();
      expect(secret, matches(RegExp(r'^[A-Z2-7]{32}$')));
      expect(Totp.generateCode(secret: secret, counter: 1), hasLength(6));
    });

    test('accepts the drift window and nothing beyond it', () {
      final now = DateTime.fromMillisecondsSinceEpoch(1000 * 30 * 1000);
      final counter = Totp.counterAt(now);
      int? match(int offset) => Totp.matchCounter(
        secret: _rfcSecret,
        code: Totp.generateCode(secret: _rfcSecret, counter: counter + offset),
        driftSteps: 1,
        now: now,
      );

      expect(match(-1), counter - 1);
      expect(match(0), counter);
      expect(match(1), counter + 1);
      expect(match(2), isNull);
      expect(match(-2), isNull);
    });

    test('otpauth uri encodes issuer and account', () {
      final uri = Uri.parse(
        Totp.otpauthUri(issuer: 'My App', account: 'a@b.c', secret: 'ABC'),
      );
      expect(uri.scheme, 'otpauth');
      expect(uri.host, 'totp');
      expect(Uri.decodeComponent(uri.path), '/My App:a@b.c');
      expect(uri.queryParameters['secret'], 'ABC');
      expect(uri.queryParameters['issuer'], 'My App');
    });

    test('recovery code hash ignores case and separators', () {
      final code = Totp.generateRecoveryCode();
      expect(code, matches(RegExp(r'^([a-z2-7]{4}-){3}[a-z2-7]{4}$')));
      expect(
        Totp.hashRecoveryCode(code.toUpperCase().replaceAll('-', ' ')),
        Totp.hashRecoveryCode(code),
      );
    });
  });

  group('UserData', () {
    test('never serializes the TOTP secret', () {
      final json = UserData(
        id: 'a',
        totpSecret: 'SECRET',
        twoFactorEnabled: true,
      ).toJson();
      expect(json.containsKey('totpSecret'), isFalse);
      expect(json['twoFactorEnabled'], isTrue);
    });
  });

  group('two-factor flow', () {
    late _Manager manager;
    late _Auth auth;

    setUp(() async {
      manager = _Manager();
      auth = _buildAuth(manager);
      manager.users['alice'] = _Stored(await auth.hashPassword(_password));
    });

    Future<String> login() async {
      final (status, body) = await _post(auth, '/login', {
        'id': 'alice',
        'password': _password,
      });
      expect(status, 200);
      return (body['token'] ?? body['challengeToken']) as String;
    }

    Future<List<String>> enable() async {
      final token = await login();
      final (_, setup) = await _post(auth, '/2fa/setup', {
        'password': _password,
      }, token: token);
      final (status, body) = await _post(auth, '/2fa/enable', {
        'code': _currentCode(setup['secret'] as String, offset: -1),
      }, token: token);
      expect(status, 200);
      return (body['recoveryCodes'] as List).cast<String>();
    }

    test('routes do not exist unless enable2FA is set', () async {
      final disabled = _buildAuth(manager, enable2FA: false);
      for (final path in ['verify', 'setup', 'enable', 'disable']) {
        final (status, _) = await _post(disabled, '/2fa/$path', {});
        expect(status, 404);
      }
    });

    test('login is unchanged for users without 2FA', () async {
      final (status, body) = await _post(auth, '/login', {
        'id': 'alice',
        'password': _password,
      });
      expect(status, 200);
      expect(body['token'], isA<String>());
      expect(body.containsKey('twoFactorRequired'), isFalse);
    });

    test('a pending setup does not affect login', () async {
      final token = await login();
      await _post(auth, '/2fa/setup', {'password': _password}, token: token);

      final (_, body) = await _post(auth, '/login', {
        'id': 'alice',
        'password': _password,
      });
      expect(body['token'], isA<String>());
    });

    test('global switch overrides enabled users', () async {
      await enable();
      final (_, body) = await _post(
        _buildAuth(manager, enable2FA: false),
        '/login',
        {'id': 'alice', 'password': _password},
      );
      expect(body['token'], isA<String>());
    });

    test('management routes require an access token', () async {
      for (final path in ['setup', 'enable', 'disable']) {
        final (status, _) = await _post(auth, '/2fa/$path', {
          'password': _password,
          'code': '000000',
        });
        expect(status, 401);
      }
    });

    test('setup requires the password', () async {
      final token = await login();
      final (status, _) = await _post(auth, '/2fa/setup', {
        'password': 'wrong',
      }, token: token);
      expect(status, 403);
      expect(manager.users['alice']!.secret, isNull);
    });

    test('enable rejects a wrong code and a missing setup', () async {
      final token = await login();
      final (missing, _) = await _post(auth, '/2fa/enable', {
        'code': '000000',
      }, token: token);
      expect(missing, 409);

      await _post(auth, '/2fa/setup', {'password': _password}, token: token);
      final (status, _) = await _post(auth, '/2fa/enable', {
        'code': 'abcdef',
      }, token: token);
      expect(status, 403);
      expect(manager.users['alice']!.enabled, isFalse);
    });

    test('login needs the second factor once enabled', () async {
      final recoveryCodes = await enable();
      expect(recoveryCodes, hasLength(10));

      final (status, body) = await _post(auth, '/login', {
        'id': 'alice',
        'password': _password,
      });
      expect(status, 200);
      expect(body['twoFactorRequired'], isTrue);
      expect(body.containsKey('token'), isFalse);
      expect(body.containsKey('refreshToken'), isFalse);

      final (verified, tokens) = await _post(auth, '/2fa/verify', {
        'challengeToken': body['challengeToken'],
        'code': _currentCode(manager.users['alice']!.secret!),
      });
      expect(verified, 200);
      expect(tokens['token'], isA<String>());
      expect(tokens['refreshToken'], isA<String>());
    });

    test('wrong password never yields a challenge', () async {
      await enable();
      final (status, body) = await _post(auth, '/login', {
        'id': 'alice',
        'password': 'wrong',
      });
      expect(status, 403);
      expect(body.containsKey('challengeToken'), isFalse);
    });

    test('a challenge token is not an access or refresh token', () async {
      await enable();
      final challenge = await login();
      final (status, _) = await _post(auth, '/2fa/disable', {
        'password': _password,
        'code': '000000',
      }, token: challenge);
      expect(status, 401);

      final (refresh, _) = await _post(auth, '/refresh', {
        'refreshToken': challenge,
      });
      expect(refresh, 401);
    });

    test('an access token is not a challenge token', () async {
      final token = await login();
      final (status, _) = await _post(auth, '/2fa/verify', {
        'challengeToken': token,
        'code': '000000',
      });
      expect(status, 401);
    });

    test('a code cannot be used twice', () async {
      await enable();
      final code = _currentCode(manager.users['alice']!.secret!);

      final (first, _) = await _post(auth, '/2fa/verify', {
        'challengeToken': await login(),
        'code': code,
      });
      final (second, _) = await _post(auth, '/2fa/verify', {
        'challengeToken': await login(),
        'code': code,
      });
      expect(first, 200);
      expect(second, 403);
    });

    test('the code used to enable cannot log in', () async {
      final token = await login();
      final (_, setup) = await _post(auth, '/2fa/setup', {
        'password': _password,
      }, token: token);
      final code = _currentCode(setup['secret'] as String);
      await _post(auth, '/2fa/enable', {'code': code}, token: token);

      final (status, _) = await _post(auth, '/2fa/verify', {
        'challengeToken': await login(),
        'code': code,
      });
      expect(status, 403);
    });

    test('recovery codes work exactly once', () async {
      final recoveryCodes = await enable();

      final (first, _) = await _post(auth, '/2fa/verify', {
        'challengeToken': await login(),
        'code': recoveryCodes.first.toUpperCase(),
      });
      final (second, _) = await _post(auth, '/2fa/verify', {
        'challengeToken': await login(),
        'code': recoveryCodes.first,
      });
      expect(first, 200);
      expect(second, 403);
      expect(manager.users['alice']!.recoveryHashes, hasLength(9));
    });

    test('a bumped token version invalidates open challenges', () async {
      await enable();
      final challenge = await login();
      manager.users['alice']!.tokenVersion++;

      final (status, _) = await _post(auth, '/2fa/verify', {
        'challengeToken': challenge,
        'code': _currentCode(manager.users['alice']!.secret!),
      });
      expect(status, 401);
    });

    test('a password reset does not remove 2FA', () async {
      await enable();
      final resetToken = auth.jwt.createToken(
        data: JwtData(id: 'alice', type: JwtType.passwordResetToken),
        duration: const Duration(minutes: 5),
      );
      final (reset, _) = await _post(auth, '/reset-password', {
        'token': resetToken,
        'password': 'new password',
      });
      expect(reset, 200);

      final (_, body) = await _post(auth, '/login', {
        'id': 'alice',
        'password': 'new password',
      });
      expect(body['twoFactorRequired'], isTrue);
    });

    test('disable needs password and code', () async {
      final token = await login();
      final (_, setup) = await _post(auth, '/2fa/setup', {
        'password': _password,
      }, token: token);
      final secret = setup['secret'] as String;
      await _post(auth, '/2fa/enable', {
        'code': _currentCode(secret, offset: -1),
      }, token: token);

      final (badPassword, _) = await _post(auth, '/2fa/disable', {
        'password': 'wrong',
        'code': _currentCode(secret),
      }, token: token);
      expect(badPassword, 403);

      final (badCode, _) = await _post(auth, '/2fa/disable', {
        'password': _password,
        'code': 'not-a-real-code',
      }, token: token);
      expect(badCode, 403);
      expect(manager.users['alice']!.enabled, isTrue);

      final (status, _) = await _post(auth, '/2fa/disable', {
        'password': _password,
        'code': _currentCode(secret),
      }, token: token);
      expect(status, 200);
      expect(manager.users['alice']!.enabled, isFalse);
      expect(manager.users['alice']!.secret, isNull);
    });

    test('default limiter counts per account across IPs', () async {
      await enable();
      final limited = _Auth(
        userManager: manager,
        settings: const AuthSettings(enable2FA: true),
        jwt: JwtCodec(
          secret: 'test-secret-with-at-least-32-bytes',
          issuer: 'test-issuer',
        ),
        hashRounds: 4,
      );
      final challenge = await login();

      Future<int> attempt(String ip) async {
        final response = await limited.authRouter.call(
          Request(
            'POST',
            Uri.parse('http://localhost/2fa/verify'),
            headers: {'x-forwarded-for': ip},
            body: jsonEncode({
              'challengeToken': challenge,
              'code': 'not-a-real-code',
            }),
          ),
        );
        return response.statusCode;
      }

      expect(await attempt('1.1.1.1'), 403);
      expect(await attempt('2.2.2.2'), 429);
    });
  });

  test('hooks stay optional for existing UserManager implementations', () {
    expect(
      () => _LegacyManager().consumeTotpCounter(
        user: UserData(id: 'a'),
        counter: 1,
      ),
      throwsUnimplementedError,
    );
  });
}

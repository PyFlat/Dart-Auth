import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:pyflat_shared_utils/pyflat_shared_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf_router/shelf_router.dart';

import 'auth_result.dart';
import 'auth_settings.dart';
import 'failed_logins.dart';
import 'jwt_codec.dart';
import 'models/data/auth_session.dart';
import 'models/data/jwt_data.dart';
import 'models/data/login_data.dart';
import 'models/data/register_data.dart';
import 'models/data/user_data.dart';
import 'models/responses/login_response.dart';
import 'models/responses/refresh_response.dart';
import 'models/responses/session_tokens.dart';
import 'models/responses/two_factor_responses.dart';
import 'models/responses/url_token_response.dart';
import 'password_hasher.dart';
import 'totp.dart';
import 'user_manager.dart';

typedef ErrorPayload = Object;

class ErrorResponses {
  final Map<ErrorType, ErrorPayload> _responses;

  ErrorResponses._(this._responses);

  factory ErrorResponses.defaults() {
    return ErrorResponses._({
      ErrorType.missingToken: const {'error': 'Missing token'},
      ErrorType.invalidPayload: const {'error': 'Invalid token'},
      ErrorType.invalidUser: const {'error': 'Invalid token'},
      ErrorType.invalidTokenVersion: const {'error': 'Invalid token'},
      ErrorType.invalidBody: const {'error': 'Invalid request body'},
      ErrorType.invalidLoginCredentials: const {
        'error': 'Invalid username or password',
      },
      ErrorType.forbidden: const {'error': 'Forbidden'},
      ErrorType.internalServerError: const {'error': 'Internal server error'},
      ErrorType.tooManyRegistrationAttempts: const {
        'error': 'Too many registration attempts. Please try again later.',
      },
      ErrorType.tooManyPasswordResetAttempts: const {
        'error': 'Too many password reset attempts. Please try again later.',
      },
      ErrorType.tooManyPasswordChangeAttempts: const {
        'error': 'Too many password change attempts. Please try again later.',
      },
      ErrorType.tooManyLoginAttempts: const {
        'error': 'Too many login attempts. Please try again later.',
      },
      ErrorType.emailNotVerified: const {
        'error':
            'Email not verified. Please verify your email before logging in.',
      },
      ErrorType.invalidTwoFactorCode: const {
        'error': 'Invalid two-factor code',
      },
      ErrorType.tooManyTwoFactorAttempts: const {
        'error': 'Too many two-factor attempts. Please try again later.',
      },
      ErrorType.twoFactorAlreadyEnabled: const {
        'error': 'Two-factor authentication is already enabled',
      },
      ErrorType.twoFactorNotEnabled: const {
        'error': 'Two-factor authentication is not enabled',
      },
      ErrorType.sessionNotFound: const {'error': 'Session not found'},
    });
  }

  ErrorResponses override(Map<ErrorType, ErrorPayload> overrides) {
    return ErrorResponses._({..._responses, ...overrides});
  }

  ErrorPayload operator [](ErrorType type) => _responses[type]!;
}

enum ErrorType {
  missingToken,
  invalidPayload,
  invalidUser,
  invalidTokenVersion,
  invalidBody,
  invalidLoginCredentials,
  forbidden,
  internalServerError,
  tooManyRegistrationAttempts,
  tooManyPasswordResetAttempts,
  tooManyPasswordChangeAttempts,
  tooManyLoginAttempts,
  emailNotVerified,
  invalidTwoFactorCode,
  tooManyTwoFactorAttempts,
  twoFactorAlreadyEnabled,
  twoFactorNotEnabled,
  sessionNotFound,
}

extension AuthRequest on Request {
  T authUser<T extends AuthUser>() => _authValue(DartAuth.userContextKey);

  T authJwt<T extends JwtData>() => _authValue(DartAuth.jwtContextKey);

  T? authUserOrNull<T extends AuthUser>() =>
      context[DartAuth.userContextKey] as T?;

  String? get authSessionId => context[DartAuth.sessionContextKey] as String?;

  T _authValue<T>(String key) {
    final value = context[key];
    if (value is T) {
      return value;
    }
    throw StateError('No authenticated request, add authMiddleware first.');
  }
}

class DartAuth<
  TUser extends AuthUser,
  TRegister extends RegisterData,
  TJwt extends JwtData
> {
  final UserManager<TUser, TRegister> userManager;
  final AuthSettings settings;
  final JwtCodec<TJwt> jwt;

  final ErrorResponses _errors;
  final LoginData Function(Map<String, dynamic>) _fromLoginJson;
  final TRegister Function(Map<String, dynamic>) _fromRegisterJson;
  final TJwt Function(TUser user, JwtType type) _jwtDataFor;
  final PasswordHasher _passwordHasher;
  late final Future<String> _dummyPasswordHash;

  final RateLimiter _loginLimiter;
  final RateLimiter _registerLimiter;
  final RateLimiter _passwordResetLimiter;
  final RateLimiter _passwordChangeLimiter;
  final RateLimiter _twoFactorLimiter;
  final FailedLogins _failedLogins;

  static const jwtContextKey = 'dart_auth.jwt';
  static const userContextKey = 'dart_auth.user';
  static const sessionContextKey = 'dart_auth.session';

  static const accountContextKey = 'dart_auth.account';

  DartAuth({
    required this.userManager,
    required this.settings,
    required this.jwt,
    ErrorResponses? errorResponses,
    LoginData Function(Map<String, dynamic>)? fromLoginJson,
    TRegister Function(Map<String, dynamic>)? fromRegisterJson,
    TJwt Function(TUser user, JwtType type)? jwtDataFor,
    RateLimiter? loginLimiter,
    RateLimiter? registerLimiter,
    RateLimiter? passwordResetLimiter,
    RateLimiter? passwordChangeLimiter,
    RateLimiter? twoFactorLimiter,
  }) : _errors = errorResponses ?? ErrorResponses.defaults(),
       _fromLoginJson = fromLoginJson ?? LoginData.fromJson,
       _fromRegisterJson =
           fromRegisterJson ??
           ((json) => RegisterData.fromJson(json) as TRegister),
       _jwtDataFor =
           jwtDataFor ??
           ((user, type) =>
               JwtData(id: user.id, type: type, tokenVersion: user.tokenVersion)
                   as TJwt),
       _passwordHasher = PasswordHasher(
         hashRounds: settings.passwordHashRounds,
       ),
       _loginLimiter =
           loginLimiter ??
           RateLimiter(
             minInterval: Duration(seconds: 1),
             maxPerWindow: 10,
             window: Duration(minutes: 15),
           ),
       _registerLimiter =
           registerLimiter ??
           RateLimiter(
             minInterval: Duration(seconds: 10),
             maxPerWindow: 5,
             window: Duration(hours: 1),
           ),
       _passwordResetLimiter =
           passwordResetLimiter ??
           RateLimiter(
             minInterval: Duration(seconds: 30),
             maxPerWindow: 5,
             window: Duration(hours: 1),
           ),
       _passwordChangeLimiter =
           passwordChangeLimiter ?? _accountLimiter(maxPerWindow: 5),
       _twoFactorLimiter =
           twoFactorLimiter ?? _accountLimiter(maxPerWindow: 10),
       _failedLogins = FailedLogins(
         max: settings.maxFailedLogins,
         window: settings.failedLoginWindow,
       ) {
    _dummyPasswordHash = _passwordHasher.hash(
      'dart_auth-timing-safety-dummy-password',
    );
  }

  static RateLimiter _accountLimiter({required int maxPerWindow}) =>
      RateLimiter(
        minInterval: Duration(seconds: 1),
        maxPerWindow: maxPerWindow,
        window: Duration(minutes: 15),
        keyFromRequest: RateLimitKeys.context(accountContextKey),
      );

  Future<Authentication<TUser, TJwt>> authenticate(
    Request request, {
    bool allowUrlToken = false,
    @Deprecated('Use allowUrlToken with tokens from POST /url-token')
    bool allowQueryToken = false,
  }) async {
    final header = request.headers['authorization'];
    final query = request.url.queryParameters['token'];
    final ({TJwt data, Map<String, dynamic> claims})? verified;
    if (header != null) {
      if (!header.startsWith('Bearer ')) {
        return Rejected(_unauthorized(ErrorType.missingToken));
      }
      verified = jwt.verifyWithClaims(
        token: header.substring(7),
        type: JwtType.accessToken,
      );
    } else if (query != null && (allowUrlToken || allowQueryToken)) {
      verified =
          (allowUrlToken
              ? jwt.verifyWithClaims(token: query, type: JwtType.urlToken)
              : null) ??
          (allowQueryToken
              ? jwt.verifyWithClaims(token: query, type: JwtType.accessToken)
              : null);
    } else {
      return const Anonymous();
    }

    if (verified == null) {
      return Rejected(_unauthorized(ErrorType.invalidPayload));
    }
    final payload = verified.data;
    final sessionId = verified.claims['sid'] as String?;

    switch (await userManager.findById(id: payload.id)) {
      case AuthError(:final response):
        return Rejected(response);
      case AuthNotFound():
        return Rejected(_unauthorized(ErrorType.invalidUser));
      case AuthOk(:final user) when user.tokenVersion != payload.tokenVersion:
        return Rejected(_unauthorized(ErrorType.invalidTokenVersion));
      case AuthOk(:final user):
        if (settings.checkSessionOnRequest &&
            !await _isSessionActive(sessionId, user.id)) {
          return Rejected(_unauthorized(ErrorType.invalidPayload));
        }
        return Authenticated(user, payload, sessionId: sessionId);
    }
  }

  Future<bool> _isSessionActive(String? sessionId, String userId) async {
    if (!settings.enableSessions || sessionId == null) {
      return true;
    }
    final session = await userManager.findSession(id: sessionId);
    return session != null &&
        session.userId == userId &&
        DateTime.now().toUtc().isBefore(session.expiresAt);
  }

  Middleware authMiddleware({
    bool allowUrlToken = false,
    @Deprecated('Use allowUrlToken with tokens from POST /url-token')
    bool allowQueryToken = false,
    bool optional = false,
    bool Function(Request request)? allowUnverifiedEmail,
  }) {
    return (Handler innerHandler) {
      return (Request request) async {
        switch (await authenticate(
          request,
          allowUrlToken: allowUrlToken,
          allowQueryToken: allowQueryToken,
        )) {
          case Rejected(:final response):
            return response;
          case Anonymous():
            return optional
                ? innerHandler(request)
                : _unauthorized(ErrorType.missingToken);
          case Authenticated(:final user, :final jwt, :final sessionId):
            if (settings.enableEmailVerification &&
                !user.emailVerified &&
                !(allowUnverifiedEmail?.call(request) ?? false)) {
              return JsonResponse.forbidden(
                _errors[ErrorType.emailNotVerified],
              );
            }
            return innerHandler(
              request.change(
                context: {
                  jwtContextKey: jwt,
                  userContextKey: user,
                  sessionContextKey: ?sessionId,
                },
              ),
            );
        }
      };
    };
  }

  Middleware authorize(
    FutureOr<bool> Function(TUser user, Request request) check,
  ) {
    return (Handler innerHandler) {
      return (Request request) async {
        final user = request.context[userContextKey];
        if (user is! TUser) {
          return _unauthorized(ErrorType.missingToken);
        }
        if (!await check(user, request)) {
          return JsonResponse.forbidden(_errors[ErrorType.forbidden]);
        }
        return innerHandler(request);
      };
    };
  }

  Router get authRouter {
    final r = Router()
      ..post('/login', _login)
      ..post('/refresh', _refresh);

    if (settings.enableRegistration) {
      r.post('/register', _register);
    }

    if (settings.enableEmailVerification) {
      r.get('/verify-email', _verifyEmail);
    }

    if (settings.enablePasswordReset) {
      r.post('/request-password-reset', _requestPasswordReset);
      r.post('/reset-password', _resetPassword);
    }

    final protected = authMiddleware(allowUnverifiedEmail: (_) => true);

    r.post('/url-token', protected(_urlToken));

    if (settings.enablePasswordChange) {
      r.post('/change-password', protected(_changePassword));
    }

    if (settings.enableSessions) {
      r.post('/logout', _logout);
      r.post('/logout-everywhere', protected(_logoutEverywhere));
      r.get('/sessions', protected(_listSessions));
      r.delete('/sessions/<id>', protected(_revokeOwnSession));
    }

    if (settings.enable2FA) {
      r.post('/2fa/verify', _verifyTwoFactor);
      r.post('/2fa/setup', protected(_setupTwoFactor));
      r.post('/2fa/enable', protected(_enableTwoFactor));
      r.post('/2fa/disable', protected(_disableTwoFactor));
    }

    return r;
  }

  String createToken(
    TUser user,
    JwtType type, {
    Duration? ttl,
    String? sessionId,
  }) => jwt.createToken(
    data: _jwtDataFor(user, type),
    duration: ttl ?? _ttlOf(type),
    claims: {'sid': ?sessionId},
  );

  String createEmailVerificationToken(TUser user) =>
      createToken(user, JwtType.emailVerificationToken);

  String createPasswordResetToken(TUser user) =>
      createToken(user, JwtType.passwordResetToken);

  String createUrlToken(TUser user, {String? sessionId}) =>
      createToken(user, JwtType.urlToken, sessionId: sessionId);

  Future<bool> isCurrent(TJwt jwt, {String? sessionId}) async =>
      switch (await userManager.findById(id: jwt.id)) {
        AuthOk(:final user) =>
          user.tokenVersion == jwt.tokenVersion &&
              await _isSessionActive(sessionId, user.id),
        _ => false,
      };

  LoginResponse<TUser> issueTokens(TUser user) =>
      _loginResponse(_statelessTokens(user), user);

  Future<SessionTokens> startSession(TUser user, {String? userAgent}) async {
    final now = DateTime.now().toUtc();
    final secret = _randomToken(32);
    final session = AuthSession(
      id: _randomToken(16),
      userId: user.id,
      tokenHash: _hashSecret(secret),
      tokenVersion: user.tokenVersion,
      createdAt: now,
      lastUsedAt: now,
      expiresAt: now.add(settings.refreshTokenTTL),
      userAgent: userAgent,
    );
    await userManager.createSession(session: session);
    return SessionTokens(
      token: createToken(user, JwtType.accessToken, sessionId: session.id),
      issuedAt: now,
      expiresAt: now.add(settings.accessTokenTTL),
      refreshToken: '${session.id}.$secret',
      refreshExpiresAt: session.expiresAt,
    );
  }

  SessionTokens _statelessTokens(TUser user) {
    final now = DateTime.now().toUtc();
    return SessionTokens(
      token: createToken(user, JwtType.accessToken),
      issuedAt: now,
      expiresAt: now.add(settings.accessTokenTTL),
      refreshToken: createToken(user, JwtType.refreshToken),
      refreshExpiresAt: now.add(settings.refreshTokenTTL),
    );
  }

  Future<SessionTokens> _tokensFor(TUser user, Request req) async {
    if (!settings.enableSessions) {
      return _statelessTokens(user);
    }
    return await _renewSession(user, req.authSessionId) ??
        await startSession(user, userAgent: _userAgent(req));
  }

  Future<SessionTokens?> _renewSession(TUser user, String? sessionId) async {
    final session = sessionId == null
        ? null
        : await userManager.findSession(id: sessionId);
    if (session == null || session.userId != user.id) {
      return null;
    }
    final now = DateTime.now().toUtc();
    final secret = _randomToken(32);
    final renewed = session.rotate(
      tokenHash: _hashSecret(secret),
      now: now,
      expiresAt: now.add(settings.refreshTokenTTL),
      tokenVersion: user.tokenVersion,
    );
    final ok = await userManager.rotateSession(
      session: renewed,
      fromTokenHash: session.tokenHash,
    );
    if (!ok) {
      return null;
    }
    return SessionTokens(
      token: createToken(user, JwtType.accessToken, sessionId: session.id),
      issuedAt: now,
      expiresAt: now.add(settings.accessTokenTTL),
      refreshToken: '${session.id}.$secret',
      refreshExpiresAt: renewed.expiresAt,
    );
  }

  LoginResponse<TUser> _loginResponse(SessionTokens tokens, TUser user) =>
      LoginResponse<TUser>(
        token: tokens.token,
        issuedAt: tokens.issuedAt,
        expiresAt: tokens.expiresAt,
        refreshToken: tokens.refreshToken,
        refreshExpiresAt: tokens.refreshExpiresAt,
        user: user,
      );

  static String? _userAgent(Request req) {
    final agent = req.headers['user-agent'];
    return agent != null && agent.length > 256
        ? agent.substring(0, 256)
        : agent;
  }

  static final _random = Random.secure();

  static String _randomToken(int bytes) => base64Url
      .encode(List.generate(bytes, (_) => _random.nextInt(256)))
      .replaceAll('=', '');

  static String _hashSecret(String secret) =>
      sha256.convert(utf8.encode(secret)).toString();

  static bool _constantTimeEquals(String a, String b) {
    if (a.length != b.length) {
      return false;
    }
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
    }
    return diff == 0;
  }

  static (String, String)? _splitSessionToken(String token) {
    final parts = token.split('.');
    return parts.length == 2 && parts[0].isNotEmpty && parts[1].isNotEmpty
        ? (parts[0], parts[1])
        : null;
  }

  Future<bool> verifyPassword({
    required String password,
    required String hash,
  }) {
    return _passwordHasher.verify(password, hash);
  }

  Future<String> hashPassword(String password) {
    return _passwordHasher.hash(password);
  }

  Duration _ttlOf(JwtType type) => switch (type) {
    JwtType.accessToken => settings.accessTokenTTL,
    JwtType.refreshToken => settings.refreshTokenTTL,
    JwtType.emailVerificationToken => settings.emailVerificationTokenTTL,
    JwtType.passwordResetToken => settings.passwordResetTokenTTL,
    JwtType.twoFactorChallengeToken =>
      settings.twoFactorSettings.challengeTokenTTL,
    JwtType.urlToken => settings.urlTokenTTL,
  };

  Response _unauthorized(ErrorType type) =>
      JsonResponse.unauthorized(_errors[type]);

  Response _invalidBody() =>
      JsonResponse.badRequest(_errors[ErrorType.invalidBody]);

  Response _internalError() =>
      JsonResponse.internalServerError(_errors[ErrorType.internalServerError]);

  Future<Response> _tokensResponse(TUser user, Request req) async =>
      JsonResponse.ok(
        _loginResponse(
          await _tokensFor(user, req),
          user,
        ).toJson((user) => user.toJson()),
      );

  Response _refreshResponse(SessionTokens tokens) => JsonResponse.ok(
    RefreshResponse(
      token: tokens.token,
      issuedAt: tokens.issuedAt,
      expiresAt: tokens.expiresAt,
      refreshToken: tokens.refreshToken,
      refreshExpiresAt: tokens.refreshExpiresAt,
    ).toJson(),
  );

  Future<Object?> _readJson(Request req) async {
    final limit = settings.maxBodyBytes;
    if ((req.contentLength ?? 0) > limit) {
      return null;
    }
    final bytes = BytesBuilder(copy: false);
    await for (final chunk in req.read()) {
      bytes.add(chunk);
      if (bytes.length > limit) {
        return null;
      }
    }
    return jsonDecode(utf8.decode(bytes.takeBytes()));
  }

  Future<T?> _parseBody<T>(
    Request req,
    T Function(Map<String, dynamic>) fromJson,
  ) async {
    try {
      final data = await _readJson(req);
      return data is Map<String, dynamic> ? fromJson(data) : null;
    } catch (e) {
      return null;
    }
  }

  Future<Map<String, String>?> _parseStringFields(
    Request req,
    List<String> fields,
  ) => _parseBody(req, (data) {
    final result = <String, String>{};
    for (final field in fields) {
      final value = data[field];
      if (value is! String) {
        throw FormatException('Missing field $field');
      }
      result[field] = value;
    }
    return result;
  });

  Future<({TUser? user, Response? error})> _userOfToken(
    String token,
    JwtType type,
  ) async {
    final payload = jwt.verify(token: token, type: type);
    if (payload == null) {
      return (user: null, error: _unauthorized(ErrorType.invalidPayload));
    }
    return switch (await userManager.findById(id: payload.id)) {
      AuthError(:final response) => (user: null, error: response),
      AuthNotFound() => (
        user: null,
        error: _unauthorized(ErrorType.invalidUser),
      ),
      AuthOk(:final user) when user.tokenVersion != payload.tokenVersion => (
        user: null,
        error: _unauthorized(ErrorType.invalidTokenVersion),
      ),
      AuthOk(:final user) => (user: user, error: null),
    };
  }

  bool _allowForAccount(RateLimiter limiter, Request req, String userId) {
    return limiter.allow(req.change(context: {accountContextKey: userId}));
  }

  Future<bool> _isPasswordCorrect(TUser user, String password) async {
    final hash = user.passwordHash;
    return hash != null && await verifyPassword(password: password, hash: hash);
  }

  Future<Response> _login(Request req) async {
    if (!_loginLimiter.allow(req)) {
      return JsonResponse.tooManyRequests(
        _errors[ErrorType.tooManyLoginAttempts],
      );
    }

    final login = await _parseBody(req, _fromLoginJson);
    if (login == null) {
      return _invalidBody();
    }

    if (_failedLogins.isLocked(login.id)) {
      return JsonResponse.tooManyRequests(
        _errors[ErrorType.tooManyLoginAttempts],
      );
    }

    final result = await userManager.findByLogin(login: login.id);
    final user = result.userOrNull;

    final ok = await verifyPassword(
      password: login.password,
      hash: user?.passwordHash ?? await _dummyPasswordHash,
    );

    if (result case AuthError(:final response)) {
      return response;
    }

    if (!ok || user == null || user.passwordHash == null) {
      _failedLogins.add(login.id);
      await userManager.onLoginFailed(login: login.id, request: req);
      return JsonResponse.forbidden(_errors[ErrorType.invalidLoginCredentials]);
    }
    _failedLogins.clear(login.id);

    final refused = await userManager.canLogin(user: user, request: req);
    if (refused != null) {
      return refused;
    }

    if (settings.enable2FA && user.twoFactorEnabled) {
      final ttl = settings.twoFactorSettings.challengeTokenTTL;
      return JsonResponse.ok(
        TwoFactorChallengeResponse(
          challengeToken: createToken(user, JwtType.twoFactorChallengeToken),
          expiresAt: DateTime.now().toUtc().add(ttl),
        ).toJson(),
      );
    }

    await userManager.onLoginSucceeded(user: user, request: req);
    return _tokensResponse(user, req);
  }

  Future<Response> _refresh(Request req) async {
    final fields = await _parseStringFields(req, ['refreshToken']);
    if (fields == null) {
      return _invalidBody();
    }

    final token = fields['refreshToken']!;
    final sessionToken = _splitSessionToken(token);
    if (settings.enableSessions && sessionToken != null) {
      return _refreshSession(sessionToken.$1, sessionToken.$2);
    }

    final (:user, :error) = await _userOfToken(token, JwtType.refreshToken);
    if (user == null) {
      return error!;
    }

    if (settings.enableSessions) {
      return _refreshResponse(
        await startSession(user, userAgent: _userAgent(req)),
      );
    }

    final now = DateTime.now().toUtc();
    return JsonResponse.ok(
      RefreshResponse(
        token: createToken(user, JwtType.accessToken),
        issuedAt: now,
        expiresAt: now.add(settings.accessTokenTTL),
      ).toJson(),
    );
  }

  Future<Response> _refreshSession(String id, String secret) async {
    final session = await userManager.findSession(id: id);
    if (session == null) {
      return _unauthorized(ErrorType.invalidPayload);
    }

    final now = DateTime.now().toUtc();
    final hash = _hashSecret(secret);
    if (!_constantTimeEquals(hash, session.tokenHash)) {
      final justRotated =
          _constantTimeEquals(hash, session.previousTokenHash ?? '') &&
          now.difference(session.lastUsedAt) < settings.sessionRotationGrace;
      // An older token used again means it was copied, so end the session.
      if (!justRotated) {
        await userManager.revokeSession(id: id);
      }
      return _unauthorized(ErrorType.invalidPayload);
    }

    if (!now.isBefore(session.expiresAt)) {
      await userManager.revokeSession(id: id);
      return _unauthorized(ErrorType.invalidPayload);
    }

    switch (await userManager.findById(id: session.userId)) {
      case AuthError(:final response):
        return response;
      case AuthNotFound():
        await userManager.revokeSession(id: id);
        return _unauthorized(ErrorType.invalidUser);
      case AuthOk(:final user) when user.tokenVersion != session.tokenVersion:
        await userManager.revokeSession(id: id);
        return _unauthorized(ErrorType.invalidTokenVersion);
      case AuthOk(:final user):
        final next = _randomToken(32);
        final rotated = session.rotate(
          tokenHash: _hashSecret(next),
          now: now,
          expiresAt: now.add(settings.refreshTokenTTL),
        );
        final ok = await userManager.rotateSession(
          session: rotated,
          fromTokenHash: session.tokenHash,
        );
        if (!ok) {
          return _unauthorized(ErrorType.invalidPayload);
        }
        return _refreshResponse(
          SessionTokens(
            token: createToken(user, JwtType.accessToken, sessionId: id),
            issuedAt: now,
            expiresAt: now.add(settings.accessTokenTTL),
            refreshToken: '$id.$next',
            refreshExpiresAt: rotated.expiresAt,
          ),
        );
    }
  }

  Future<Response> _urlToken(Request req) async {
    final now = DateTime.now().toUtc();
    return JsonResponse.ok(
      UrlTokenResponse(
        token: createUrlToken(
          req.authUser<TUser>(),
          sessionId: req.authSessionId,
        ),
        expiresAt: now.add(settings.urlTokenTTL),
      ).toJson(),
    );
  }

  Future<Response> _logout(Request req) async {
    final fields = await _parseStringFields(req, ['refreshToken']);
    if (fields == null) {
      return _invalidBody();
    }

    final parts = _splitSessionToken(fields['refreshToken']!);
    if (parts != null) {
      final session = await userManager.findSession(id: parts.$1);
      final hash = _hashSecret(parts.$2);
      if (session != null &&
          (_constantTimeEquals(hash, session.tokenHash) ||
              _constantTimeEquals(hash, session.previousTokenHash ?? ''))) {
        await userManager.revokeSession(id: session.id);
      }
    }

    return JsonResponse.ok({'message': 'Signed out'});
  }

  Future<Response> _logoutEverywhere(Request req) async {
    final user = req.authUser<TUser>();
    final ok = await userManager.onTokenVersionChanged(
      user: user,
      tokenVersion: user.tokenVersion + 1,
    );
    if (!ok) {
      return _internalError();
    }
    return JsonResponse.ok({'message': 'Signed out everywhere'});
  }

  Future<Response> _listSessions(Request req) async {
    final user = req.authUser<TUser>();
    final now = DateTime.now().toUtc();
    final sessions = await userManager.listSessions(user: user);
    return JsonResponse.ok({
      'sessions': [
        for (final session in sessions)
          if (session.userId == user.id &&
              session.tokenVersion == user.tokenVersion &&
              now.isBefore(session.expiresAt))
            session.toInfo(current: session.id == req.authSessionId).toJson(),
      ],
    });
  }

  Future<Response> _revokeOwnSession(Request req) async {
    final user = req.authUser<TUser>();
    final session = await userManager.findSession(id: req.params['id']!);
    if (session == null || session.userId != user.id) {
      return JsonResponse.notFound(_errors[ErrorType.sessionNotFound]);
    }
    await userManager.revokeSession(id: session.id);
    return JsonResponse.ok({'message': 'Session revoked'});
  }

  Future<SessionTokens?> _restartSessions(TUser user, Request req) async {
    final ok = await userManager.onTokenVersionChanged(
      user: user,
      tokenVersion: user.tokenVersion + 1,
    );
    final reloaded = ok
        ? (await userManager.findById(id: user.id)).userOrNull
        : null;
    return reloaded == null ? null : _tokensFor(reloaded, req);
  }

  Future<Response> _register(Request req) async {
    if (!_registerLimiter.allow(req)) {
      return JsonResponse.tooManyRequests(
        _errors[ErrorType.tooManyRegistrationAttempts],
      );
    }

    final data = await _parseBody(req, _fromRegisterJson);
    if (data == null) {
      return _invalidBody();
    }

    final invalid = await userManager.validateRegistration(data: data);
    if (invalid != null) {
      return invalid;
    }

    final created = await userManager.createUser(
      data: data,
      passwordHash: await hashPassword(data.password),
    );

    return switch (created) {
      AuthOk(:final user) => JsonResponse.ok(user.toJson()),
      AuthError(:final response) => response,
      AuthNotFound() => _internalError(),
    };
  }

  Future<Response> _verifyEmail(Request req) async {
    final token = req.url.queryParameters['token'];
    if (token == null) {
      return JsonResponse.badRequest(_errors[ErrorType.missingToken]);
    }

    final (:user, error: _) = await _userOfToken(
      token,
      JwtType.emailVerificationToken,
    );

    if (user == null || !await userManager.onEmailVerified(user: user)) {
      return Response.unauthorized(
        settings.emailVerificationSettings.failureHtml,
        headers: {'Content-Type': 'text/html'},
      );
    }
    return Response.ok(
      settings.emailVerificationSettings.successHtml,
      headers: {'Content-Type': 'text/html'},
    );
  }

  Future<Response> _requestPasswordReset(Request req) async {
    if (!_passwordResetLimiter.allow(req)) {
      return JsonResponse.tooManyRequests(
        _errors[ErrorType.tooManyPasswordResetAttempts],
      );
    }

    final fields = await _parseStringFields(req, ['id']);
    if (fields == null) {
      return _invalidBody();
    }

    final user = (await userManager.findByLogin(
      login: fields['id']!,
    )).userOrNull;

    if (user != null) {
      // Not awaited, so the response time doesn't reveal whether the user exists.
      unawaited(
        Future(
          () => userManager.sendPasswordResetMessage(user: user),
        ).catchError((Object _) {}),
      );
    }

    return JsonResponse.ok({'message': 'Password reset requested'});
  }

  Future<Response> _resetPassword(Request req) async {
    final fields = await _parseStringFields(req, ['token', 'password']);
    if (fields == null) {
      return _invalidBody();
    }

    final (:user, :error) = await _userOfToken(
      fields['token']!,
      JwtType.passwordResetToken,
    );
    if (user == null) {
      return error!;
    }

    final saved = await _savePassword(user, fields['password']!);
    if (saved != null) {
      return saved;
    }
    return JsonResponse.ok({'message': 'Password reset successful'});
  }

  Future<Response> _changePassword(Request req) async {
    final fields = await _parseStringFields(req, [
      'currentPassword',
      'newPassword',
    ]);
    if (fields == null) {
      return _invalidBody();
    }

    final user = req.authUser<TUser>();

    if (!_allowForAccount(_passwordChangeLimiter, req, user.id)) {
      return JsonResponse.tooManyRequests(
        _errors[ErrorType.tooManyPasswordChangeAttempts],
      );
    }

    if (!await _isPasswordCorrect(user, fields['currentPassword']!)) {
      return JsonResponse.forbidden(_errors[ErrorType.invalidLoginCredentials]);
    }

    final saved = await _savePassword(user, fields['newPassword']!);
    if (saved != null) {
      return saved;
    }

    return switch (await userManager.findById(id: user.id)) {
      AuthOk(:final user) => await _tokensResponse(user, req),
      AuthError(:final response) => response,
      AuthNotFound() => _unauthorized(ErrorType.invalidUser),
    };
  }

  Future<Response?> _savePassword(TUser user, String password) async {
    final invalid = await userManager.validatePassword(password: password);
    if (invalid != null) {
      return invalid;
    }

    final ok = await userManager.onPasswordChanged(
      user: user,
      passwordHash: await hashPassword(password),
      tokenVersion: user.tokenVersion + 1,
    );
    return ok ? null : _internalError();
  }

  Response _tooManyTwoFactorAttempts() =>
      JsonResponse.tooManyRequests(_errors[ErrorType.tooManyTwoFactorAttempts]);

  int? _matchTotp(TUser user, String code) {
    final secret = user.totpSecret;
    if (secret == null) {
      return null;
    }
    return Totp.matchCounter(
      secret: secret,
      code: code,
      driftSteps: settings.twoFactorSettings.allowedDriftSteps,
    );
  }

  Future<bool> _verifySecondFactor(TUser user, String code) async {
    final normalized = Totp.normalizeCode(code);

    if (normalized.length != Totp.digits) {
      return userManager.consumeRecoveryCode(
        user: user,
        codeHash: Totp.hashRecoveryCode(normalized),
      );
    }

    final counter = _matchTotp(user, normalized);
    if (counter == null) {
      return false;
    }
    return userManager.consumeTotpCounter(user: user, counter: counter);
  }

  Future<Response> _verifyTwoFactor(Request req) async {
    final fields = await _parseStringFields(req, ['challengeToken', 'code']);
    if (fields == null) {
      return _invalidBody();
    }

    final challenge = jwt.verify(
      token: fields['challengeToken']!,
      type: JwtType.twoFactorChallengeToken,
    );
    if (challenge == null) {
      return _unauthorized(ErrorType.invalidPayload);
    }

    if (!_allowForAccount(_twoFactorLimiter, req, challenge.id)) {
      return _tooManyTwoFactorAttempts();
    }

    final (:user, :error) = await _userOfToken(
      fields['challengeToken']!,
      JwtType.twoFactorChallengeToken,
    );
    if (user == null) {
      return error!;
    }

    if (!user.twoFactorEnabled) {
      return JsonResponse.conflict(_errors[ErrorType.twoFactorNotEnabled]);
    }

    if (!await _verifySecondFactor(user, fields['code']!)) {
      await userManager.onLoginFailed(login: user.id, request: req);
      return JsonResponse.forbidden(_errors[ErrorType.invalidTwoFactorCode]);
    }

    await userManager.onLoginSucceeded(user: user, request: req);
    return _tokensResponse(user, req);
  }

  Future<Response> _setupTwoFactor(Request req) async {
    final fields = await _parseStringFields(req, ['password']);
    if (fields == null) {
      return _invalidBody();
    }

    final user = req.authUser<TUser>();

    if (!_allowForAccount(_twoFactorLimiter, req, user.id)) {
      return _tooManyTwoFactorAttempts();
    }

    if (user.twoFactorEnabled) {
      return JsonResponse.conflict(_errors[ErrorType.twoFactorAlreadyEnabled]);
    }

    if (!await _isPasswordCorrect(user, fields['password']!)) {
      return JsonResponse.forbidden(_errors[ErrorType.invalidLoginCredentials]);
    }

    final secret = Totp.generateSecret();

    if (!await userManager.onTwoFactorSetup(user: user, secret: secret)) {
      return _internalError();
    }

    return JsonResponse.ok(
      TwoFactorSetupResponse(
        secret: secret,
        otpauthUri: Totp.otpauthUri(
          issuer: settings.twoFactorSettings.issuer ?? jwt.issuer,
          account: user.id,
          secret: secret,
        ),
      ).toJson(),
    );
  }

  Future<Response> _enableTwoFactor(Request req) async {
    final fields = await _parseStringFields(req, ['code']);
    if (fields == null) {
      return _invalidBody();
    }

    final user = req.authUser<TUser>();

    if (!_allowForAccount(_twoFactorLimiter, req, user.id)) {
      return _tooManyTwoFactorAttempts();
    }

    if (user.twoFactorEnabled) {
      return JsonResponse.conflict(_errors[ErrorType.twoFactorAlreadyEnabled]);
    }

    if (user.totpSecret == null) {
      return JsonResponse.conflict(_errors[ErrorType.twoFactorNotEnabled]);
    }

    final counter = _matchTotp(user, Totp.normalizeCode(fields['code']!));
    if (counter == null) {
      return JsonResponse.forbidden(_errors[ErrorType.invalidTwoFactorCode]);
    }

    final recoveryCodes = List.generate(
      settings.twoFactorSettings.recoveryCodeCount,
      (_) => Totp.generateRecoveryCode(),
    );

    final ok = await userManager.onTwoFactorEnabled(
      user: user,
      recoveryCodeHashes: recoveryCodes.map(Totp.hashRecoveryCode).toList(),
      totpCounter: counter,
    );

    if (!ok) {
      return _internalError();
    }

    SessionTokens? tokens;
    if (settings.enableSessions) {
      tokens = await _restartSessions(user, req);
      if (tokens == null) {
        return _internalError();
      }
    }

    return JsonResponse.ok(
      TwoFactorEnableResponse(
        recoveryCodes: recoveryCodes,
        tokens: tokens,
      ).toJson(),
    );
  }

  Future<Response> _disableTwoFactor(Request req) async {
    final fields = await _parseStringFields(req, ['password', 'code']);
    if (fields == null) {
      return _invalidBody();
    }

    final user = req.authUser<TUser>();

    if (!_allowForAccount(_twoFactorLimiter, req, user.id)) {
      return _tooManyTwoFactorAttempts();
    }

    if (!user.twoFactorEnabled) {
      return JsonResponse.conflict(_errors[ErrorType.twoFactorNotEnabled]);
    }

    if (!await _isPasswordCorrect(user, fields['password']!)) {
      return JsonResponse.forbidden(_errors[ErrorType.invalidLoginCredentials]);
    }

    if (!await _verifySecondFactor(user, fields['code']!)) {
      return JsonResponse.forbidden(_errors[ErrorType.invalidTwoFactorCode]);
    }

    if (!await userManager.onTwoFactorDisabled(user: user)) {
      return _internalError();
    }

    SessionTokens? tokens;
    if (settings.enableSessions) {
      tokens = await _restartSessions(user, req);
      if (tokens == null) {
        return _internalError();
      }
    }

    return JsonResponse.ok({
      'message': 'Two-factor authentication disabled',
      'tokens': ?tokens?.toJson(),
    });
  }
}

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:pyflat_shared_utils/pyflat_shared_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf_router/shelf_router.dart';

import 'auth_settings.dart';
import 'jwt_codec.dart';
import 'models/data/login_data.dart';
import 'models/data/register_data.dart';
import 'models/data/jwt_data.dart';
import 'models/data/user_data.dart';
import 'models/responses/login_response.dart';
import 'models/responses/refresh_response.dart';
import 'models/responses/two_factor_responses.dart';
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
      ErrorType.internalServerError: const {'error': 'Internal server error'},
      ErrorType.tooManyRegistrationAttempts: const {
        'error': 'Too many registration attempts. Please try again later.',
      },
      ErrorType.tooManyPasswordResetAttempts: const {
        'error': 'Too many password reset attempts. Please try again later.',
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
  internalServerError,
  tooManyRegistrationAttempts,
  tooManyPasswordResetAttempts,
  tooManyLoginAttempts,
  emailNotVerified,
  invalidTwoFactorCode,
  tooManyTwoFactorAttempts,
  twoFactorAlreadyEnabled,
  twoFactorNotEnabled,
}

class DartAuth<
  TUser extends UserData,
  TLogin extends LoginData,
  TRegister extends RegisterData,
  TJwt extends JwtData
> {
  final int hashRounds;
  final UserManager<TUser, TRegister> userManager;
  final AuthSettings settings;
  final JwtCodec<TJwt> jwt;
  late PasswordHasher _passwordHasher;

  late Future<String> _dummyPasswordHashFuture;

  late ErrorResponses _errorResponses;

  late TLogin Function(Map<String, dynamic>) fromLoginJson;
  late TRegister Function(Map<String, dynamic>) fromRegisterJson;

  late TJwt Function(TUser user, JwtType type) jwtDataFor;
  late TJwt Function(TUser user) jwtDataFromUser;
  late TJwt Function(TUser user) refreshJwtDataFromUser;
  late TJwt Function(TUser user) twoFactorJwtDataFromUser;

  final RateLimiter _loginLimiter;
  final RateLimiter _registerLimiter;
  final RateLimiter _passwordResetLimiter;
  final RateLimiter _twoFactorLimiter;

  static const jwtContextKey = 'jwt';
  static const twoFactorUserContextKey = 'dart_auth.two_factor_user';

  DartAuth({
    required this.userManager,
    required this.settings,
    required this.jwt,
    this.hashRounds = 12,
    ErrorResponses? errorResponses,
    TLogin Function(Map<String, dynamic>)? fromLoginJson,
    TRegister Function(Map<String, dynamic>)? fromRegisterJson,
    TJwt Function(TUser user, JwtType type)? jwtDataFor,
    TJwt Function(TUser user)? jwtDataFromUser,
    TJwt Function(TUser user)? refreshJwtDataFromUser,
    TJwt Function(TUser user)? twoFactorJwtDataFromUser,
    RateLimiter? loginLimiter,
    RateLimiter? registerLimiter,
    RateLimiter? passwordResetLimiter,
    RateLimiter? twoFactorLimiter,
  }) : _loginLimiter =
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
       _twoFactorLimiter =
           twoFactorLimiter ??
           RateLimiter(
             minInterval: Duration(seconds: 1),
             maxPerWindow: 10,
             window: Duration(minutes: 15),
             getIpFromRequest: (req) =>
                 req.context[twoFactorUserContextKey] as String?,
           ) {
    _errorResponses = errorResponses ?? ErrorResponses.defaults();
    this.fromLoginJson =
        fromLoginJson ?? (json) => LoginData.fromJson(json) as TLogin;
    this.fromRegisterJson =
        fromRegisterJson ?? (json) => RegisterData.fromJson(json) as TRegister;
    this.jwtDataFor =
        jwtDataFor ??
        (user, type) =>
            JwtData(id: user.id, type: type, tokenVersion: user.tokenVersion!)
                as TJwt;
    this.jwtDataFromUser =
        jwtDataFromUser ?? (user) => this.jwtDataFor(user, JwtType.accessToken);
    this.refreshJwtDataFromUser =
        refreshJwtDataFromUser ??
        (user) => this.jwtDataFor(user, JwtType.refreshToken);
    this.twoFactorJwtDataFromUser =
        twoFactorJwtDataFromUser ??
        (user) => this.jwtDataFor(user, JwtType.twoFactorChallengeToken);
    _passwordHasher = PasswordHasher(hashRounds: hashRounds);
    _dummyPasswordHashFuture = _passwordHasher.hash(
      'dart_auth-timing-safety-dummy-password',
    );
  }

  /// [allowQueryToken] also accepts the token as `?token=`, for browser
  /// WebSockets and links. Only enable it where a header is impossible, URLs
  /// end up in logs and browser history.
  Middleware authMiddleware({
    List<String> excludeEmailVerifiedPaths = const [],
    bool allowQueryToken = false,
  }) {
    return (Handler innerHandler) {
      return (Request request) async {
        final token = _extractToken(request, allowQueryToken: allowQueryToken);
        if (token == null) {
          return JsonResponse.unauthorized(
            _errorResponses[ErrorType.missingToken],
          );
        }

        final payload = jwt.verify(token: token, type: JwtType.accessToken);
        if (payload == null) {
          return JsonResponse.unauthorized(
            _errorResponses[ErrorType.invalidPayload],
          );
        }

        final findResult = await userManager.findById(id: payload.id);

        if (findResult.error != null) {
          return findResult.error!;
        }

        if (findResult.user == null) {
          return JsonResponse.unauthorized(
            _errorResponses[ErrorType.invalidUser],
          );
        }

        if (findResult.user!.tokenVersion != payload.tokenVersion) {
          return JsonResponse.unauthorized(
            _errorResponses[ErrorType.invalidTokenVersion],
          );
        }

        if (settings.enableEmailVerification &&
            findResult.user!.emailVerified != true &&
            !excludeEmailVerifiedPaths.contains(request.url.path)) {
          return JsonResponse.forbidden(
            _errorResponses[ErrorType.emailNotVerified],
          );
        }

        return await innerHandler(
          request.change(context: {jwtContextKey: payload}),
        );
      };
    };
  }

  String? _extractToken(Request request, {required bool allowQueryToken}) {
    final header = request.headers['authorization'];
    if (header != null) {
      return header.startsWith('Bearer ') ? header.substring(7) : null;
    }
    return allowQueryToken ? request.url.queryParameters['token'] : null;
  }

  String createEmailVerificationToken(TUser user) => jwt.createToken(
    data: jwtDataFor(user, JwtType.emailVerificationToken),
    duration: settings.emailVerificationTokenTTL,
  );

  String createPasswordResetToken(TUser user) => jwt.createToken(
    data: jwtDataFor(user, JwtType.passwordResetToken),
    duration: settings.passwordResetTokenTTL,
  );

  Router get authRouter {
    final r = Router();
    r.post('/login', _login);
    r.post('/register', _register);
    r.post('/refresh', _refresh);

    if (settings.enableEmailVerification) {
      r.get('/verify-email', _verifyEmail);
    }

    r.post('/request-password-reset', _requestPasswordReset);
    r.post('/reset-password', _resetPassword);

    if (settings.enable2FA) {
      final protected = authMiddleware();
      r.post('/2fa/verify', _verifyTwoFactor);
      r.post('/2fa/setup', protected(_setupTwoFactor));
      r.post('/2fa/enable', protected(_enableTwoFactor));
      r.post('/2fa/disable', protected(_disableTwoFactor));
    }

    return r;
  }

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

  Future<TLogin?> parseLoginData(Request req) async {
    try {
      final data = await _readJson(req);
      return data is Map<String, dynamic> ? fromLoginJson(data) : null;
    } catch (e) {
      return null;
    }
  }

  Future<TRegister?> parseRegisterData(Request req) async {
    try {
      final data = await _readJson(req);
      return data is Map<String, dynamic> ? fromRegisterJson(data) : null;
    } catch (e) {
      return null;
    }
  }

  Future<Map<String, String>?> _parseStringFields(
    Request req,
    List<String> fields,
  ) async {
    try {
      final data = await _readJson(req);
      if (data is! Map<String, dynamic>) {
        return null;
      }

      final result = <String, String>{};
      for (final field in fields) {
        final value = data[field];
        if (value is! String) {
          return null;
        }
        result[field] = value;
      }
      return result;
    } catch (e) {
      return null;
    }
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

  Future<Response> _login(Request req) async {
    if (!_loginLimiter.allow(req)) {
      return JsonResponse.tooManyRequests(
        _errorResponses[ErrorType.tooManyLoginAttempts],
      );
    }

    final login = await parseLoginData(req);

    if (login == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final findResult = await userManager.findById(id: login.id);
    final error = findResult.error;

    final ok = await verifyPassword(
      password: login.password,
      hash: findResult.user?.passwordHash ?? await _dummyPasswordHashFuture,
    );

    // Only server errors pass through, "not found" must look like a wrong password.
    if (findResult.user == null && error != null && error.statusCode >= 500) {
      return error;
    }

    if (!ok ||
        findResult.user == null ||
        findResult.user!.passwordHash == null) {
      return JsonResponse.forbidden(
        _errorResponses[ErrorType.invalidLoginCredentials],
      );
    }

    if (findResult.user!.tokenVersion == null) {
      return JsonResponse.internalServerError(
        _errorResponses[ErrorType.internalServerError],
      );
    }

    if (settings.enable2FA && findResult.user!.twoFactorEnabled == true) {
      final ttl = settings.twoFactorSettings.challengeTokenTTL;
      return JsonResponse.ok(
        TwoFactorChallengeResponse(
          challengeToken: jwt.createToken(
            data: twoFactorJwtDataFromUser(findResult.user!),
            duration: ttl,
          ),
          expiresAt: DateTime.now().toUtc().add(ttl),
        ).toJson(),
      );
    }

    return _issueTokens(findResult.user!);
  }

  Response _issueTokens(TUser user) {
    final jwtData = jwtDataFromUser(user);
    final refreshData = refreshJwtDataFromUser(user);

    final token = jwt.createToken(
      data: jwtData,
      duration: settings.accessTokenTTL,
    );
    final refreshToken = jwt.createToken(
      data: refreshData,
      duration: settings.refreshTokenTTL,
    );

    final now = DateTime.now().toUtc();
    return JsonResponse.ok(
      LoginResponse<TUser>(
        token: token,
        issuedAt: now,
        expiresAt: now.add(settings.accessTokenTTL),
        refreshToken: refreshToken,
        refreshExpiresAt: now.add(settings.refreshTokenTTL),
        user: user,
      ).toJson((user) => user.toJson()),
    );
  }

  bool _allowTwoFactorAttempt(Request req, String userId) {
    return _twoFactorLimiter.allow(
      req.change(context: {twoFactorUserContextKey: userId}),
    );
  }

  Response _tooManyTwoFactorAttempts() {
    return JsonResponse.tooManyRequests(
      _errorResponses[ErrorType.tooManyTwoFactorAttempts],
    );
  }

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

  Future<UserOrError<TUser>> _authenticatedUser(Request req) async {
    final payload = req.context[jwtContextKey] as TJwt;
    final result = await userManager.findById(id: payload.id);

    if (result.error != null || result.user != null) {
      return result;
    }
    return (
      user: null,
      error: JsonResponse.unauthorized(_errorResponses[ErrorType.invalidUser]),
    );
  }

  Future<bool> _isPasswordCorrect(TUser user, String password) async {
    final hash = user.passwordHash;
    return hash != null && await verifyPassword(password: password, hash: hash);
  }

  Future<Response> _verifyTwoFactor(Request req) async {
    final fields = await _parseStringFields(req, ['challengeToken', 'code']);
    if (fields == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final jwtData = jwt.verify(
      token: fields['challengeToken']!,
      type: JwtType.twoFactorChallengeToken,
    );

    if (jwtData == null) {
      return JsonResponse.unauthorized(
        _errorResponses[ErrorType.invalidPayload],
      );
    }

    if (!_allowTwoFactorAttempt(req, jwtData.id)) {
      return _tooManyTwoFactorAttempts();
    }

    final result = await userManager.findById(id: jwtData.id);

    if (result.error != null) {
      return result.error!;
    }

    if (result.user == null) {
      return JsonResponse.unauthorized(_errorResponses[ErrorType.invalidUser]);
    }

    final user = result.user!;

    if (user.tokenVersion != jwtData.tokenVersion) {
      return JsonResponse.unauthorized(
        _errorResponses[ErrorType.invalidTokenVersion],
      );
    }

    if (user.twoFactorEnabled != true) {
      return JsonResponse.conflict(
        _errorResponses[ErrorType.twoFactorNotEnabled],
      );
    }

    if (!await _verifySecondFactor(user, fields['code']!)) {
      return JsonResponse.forbidden(
        _errorResponses[ErrorType.invalidTwoFactorCode],
      );
    }

    return _issueTokens(user);
  }

  Future<Response> _setupTwoFactor(Request req) async {
    final fields = await _parseStringFields(req, ['password']);
    if (fields == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final result = await _authenticatedUser(req);
    if (result.error != null) {
      return result.error!;
    }
    final user = result.user!;

    if (!_allowTwoFactorAttempt(req, user.id)) {
      return _tooManyTwoFactorAttempts();
    }

    if (user.twoFactorEnabled == true) {
      return JsonResponse.conflict(
        _errorResponses[ErrorType.twoFactorAlreadyEnabled],
      );
    }

    if (!await _isPasswordCorrect(user, fields['password']!)) {
      return JsonResponse.forbidden(
        _errorResponses[ErrorType.invalidLoginCredentials],
      );
    }

    final secret = Totp.generateSecret();

    if (!await userManager.onTwoFactorSetup(user: user, secret: secret)) {
      return JsonResponse.internalServerError(
        _errorResponses[ErrorType.internalServerError],
      );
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
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final result = await _authenticatedUser(req);
    if (result.error != null) {
      return result.error!;
    }
    final user = result.user!;

    if (!_allowTwoFactorAttempt(req, user.id)) {
      return _tooManyTwoFactorAttempts();
    }

    if (user.twoFactorEnabled == true) {
      return JsonResponse.conflict(
        _errorResponses[ErrorType.twoFactorAlreadyEnabled],
      );
    }

    if (user.totpSecret == null) {
      return JsonResponse.conflict(
        _errorResponses[ErrorType.twoFactorNotEnabled],
      );
    }

    final counter = _matchTotp(user, Totp.normalizeCode(fields['code']!));
    if (counter == null) {
      return JsonResponse.forbidden(
        _errorResponses[ErrorType.invalidTwoFactorCode],
      );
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
      return JsonResponse.internalServerError(
        _errorResponses[ErrorType.internalServerError],
      );
    }

    return JsonResponse.ok(
      TwoFactorEnableResponse(recoveryCodes: recoveryCodes).toJson(),
    );
  }

  Future<Response> _disableTwoFactor(Request req) async {
    final fields = await _parseStringFields(req, ['password', 'code']);
    if (fields == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final result = await _authenticatedUser(req);
    if (result.error != null) {
      return result.error!;
    }
    final user = result.user!;

    if (!_allowTwoFactorAttempt(req, user.id)) {
      return _tooManyTwoFactorAttempts();
    }

    if (user.twoFactorEnabled != true) {
      return JsonResponse.conflict(
        _errorResponses[ErrorType.twoFactorNotEnabled],
      );
    }

    if (!await _isPasswordCorrect(user, fields['password']!)) {
      return JsonResponse.forbidden(
        _errorResponses[ErrorType.invalidLoginCredentials],
      );
    }

    if (!await _verifySecondFactor(user, fields['code']!)) {
      return JsonResponse.forbidden(
        _errorResponses[ErrorType.invalidTwoFactorCode],
      );
    }

    if (!await userManager.onTwoFactorDisabled(user: user)) {
      return JsonResponse.internalServerError(
        _errorResponses[ErrorType.internalServerError],
      );
    }

    return JsonResponse.ok({'message': 'Two-factor authentication disabled'});
  }

  Future<Response> _refresh(Request req) async {
    final fields = await _parseStringFields(req, ['refreshToken']);
    if (fields == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final jwtData = jwt.verify(
      token: fields['refreshToken']!,
      type: JwtType.refreshToken,
    );

    if (jwtData == null) {
      return JsonResponse.unauthorized(
        _errorResponses[ErrorType.invalidPayload],
      );
    }

    final findResult = await userManager.findById(id: jwtData.id);

    if (findResult.error != null && findResult.user == null) {
      return findResult.error!;
    }

    if (findResult.user == null) {
      return JsonResponse.unauthorized(_errorResponses[ErrorType.invalidUser]);
    }

    if (findResult.user!.tokenVersion != jwtData.tokenVersion) {
      return JsonResponse.unauthorized(
        _errorResponses[ErrorType.invalidTokenVersion],
      );
    }

    final newAccessData = jwtDataFromUser(findResult.user!);
    final newAccessToken = jwt.createToken(
      data: newAccessData,
      duration: settings.accessTokenTTL,
    );

    final now = DateTime.now().toUtc();
    return JsonResponse.ok(
      RefreshResponse(
        token: newAccessToken,
        issuedAt: now,
        expiresAt: now.add(settings.accessTokenTTL),
      ).toJson(),
    );
  }

  Future<Response> _register(Request req) async {
    if (!_registerLimiter.allow(req)) {
      return JsonResponse.tooManyRequests(
        _errorResponses[ErrorType.tooManyRegistrationAttempts],
      );
    }

    final register = await parseRegisterData(req);
    if (register == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final hash = await _passwordHasher.hash(register.password);
    register.passwordHash = hash;

    final user = await userManager.createUser(registerData: register);

    if (user.error != null) {
      return user.error!;
    }

    return JsonResponse.ok(user.user!.toJson());
  }

  Future<Response> _verifyEmail(Request req) async {
    final token = req.url.queryParameters['token'];
    if (token == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.missingToken]);
    }

    final jwtData = jwt.verify(
      token: token,
      type: JwtType.emailVerificationToken,
    );

    if (jwtData == null) {
      return _emailVerificationFailed();
    }

    final user = (await userManager.findById(id: jwtData.id)).user;
    if (user == null || user.tokenVersion != jwtData.tokenVersion) {
      return _emailVerificationFailed();
    }

    if (!await userManager.onEmailVerified(id: jwtData.id)) {
      return _emailVerificationFailed();
    }
    return Response.ok(
      settings.emailVerificationSettings.successHtml,
      headers: {'Content-Type': 'text/html'},
    );
  }

  Response _emailVerificationFailed() => Response.unauthorized(
    settings.emailVerificationSettings.failureHtml,
    headers: {'Content-Type': 'text/html'},
  );

  Future<Response> _requestPasswordReset(Request req) async {
    if (!_passwordResetLimiter.allow(req)) {
      return JsonResponse.tooManyRequests(
        _errorResponses[ErrorType.tooManyPasswordResetAttempts],
      );
    }

    final fields = await _parseStringFields(req, ['id']);
    if (fields == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final user = (await userManager.findById(id: fields['id']!)).user;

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
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final token = fields['token']!;
    final newPassword = fields['password']!;

    final jwtData = jwt.verify(token: token, type: JwtType.passwordResetToken);

    if (jwtData == null) {
      return JsonResponse.unauthorized(
        _errorResponses[ErrorType.invalidPayload],
      );
    }

    final result = await userManager.findById(id: jwtData.id);

    if (result.error != null) {
      return result.error!;
    }

    if (result.user == null) {
      return JsonResponse.unauthorized(_errorResponses[ErrorType.invalidUser]);
    }

    if (jwtData.tokenVersion != result.user!.tokenVersion) {
      return JsonResponse.unauthorized(
        _errorResponses[ErrorType.invalidTokenVersion],
      );
    }

    final hash = await _passwordHasher.hash(newPassword);

    final ok = await userManager.onPasswordReset(
      user: result.user!,
      newPasswordHash: hash,
      newTokenVersion: (result.user!.tokenVersion ?? 0) + 1,
    );

    if (!ok) {
      return JsonResponse.unauthorized(_errorResponses[ErrorType.invalidUser]);
    }

    return JsonResponse.ok({'message': 'Password reset successful'});
  }
}

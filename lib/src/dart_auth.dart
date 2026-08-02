import 'dart:convert';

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
import 'password_hasher.dart';
import 'rate_limiter.dart';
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

  late TJwt Function(TUser user) jwtDataFromUser;
  late TJwt Function(TUser user) refreshJwtDataFromUser;

  final RateLimiter _loginLimiter;
  final RateLimiter _registerLimiter;
  final RateLimiter _passwordResetLimiter;

  static const jwtContextKey = 'jwt';

  DartAuth({
    required this.userManager,
    required this.settings,
    required this.jwt,
    this.hashRounds = 12,
    ErrorResponses? errorResponses,
    TLogin Function(Map<String, dynamic>)? fromLoginJson,
    TRegister Function(Map<String, dynamic>)? fromRegisterJson,
    TJwt Function(TUser user)? jwtDataFromUser,
    TJwt Function(TUser user)? refreshJwtDataFromUser,
    RateLimiter? loginLimiter,
    RateLimiter? registerLimiter,
    RateLimiter? passwordResetLimiter,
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
           ) {
    _errorResponses = errorResponses ?? ErrorResponses.defaults();
    this.fromLoginJson =
        fromLoginJson ?? (json) => LoginData.fromJson(json) as TLogin;
    this.fromRegisterJson =
        fromRegisterJson ?? (json) => RegisterData.fromJson(json) as TRegister;
    this.jwtDataFromUser =
        jwtDataFromUser ??
        (user) =>
            JwtData(id: user.id, tokenVersion: user.tokenVersion!) as TJwt;
    this.refreshJwtDataFromUser =
        refreshJwtDataFromUser ??
        (user) =>
            JwtData(
                  id: user.id,
                  type: JwtType.refreshToken,
                  tokenVersion: user.tokenVersion!,
                )
                as TJwt;
    _passwordHasher = PasswordHasher(hashRounds: hashRounds);
    _dummyPasswordHashFuture = _passwordHasher.hash(
      'dart_auth-timing-safety-dummy-password',
    );
  }

  Middleware authMiddleware({
    List<String> excludeEmailVerifiedPaths = const [],
  }) {
    return (Handler innerHandler) {
      return (Request request) async {
        String? token = request.url.queryParameters['token'];
        if (token == null) {
          final header = request.headers['authorization'];
          if (header == null || !header.startsWith('Bearer ')) {
            return JsonResponse.unauthorized(
              _errorResponses[ErrorType.missingToken],
            );
          }
          token = header.substring(7);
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

    return r;
  }

  Future<TLogin?> parseLoginData(Request req) async {
    try {
      final body = await req.readAsString();
      final data = jsonDecode(body);
      return fromLoginJson(data);
    } catch (e) {
      return null;
    }
  }

  Future<TRegister?> parseRegisterData(Request req) async {
    try {
      final body = await req.readAsString();
      final data = jsonDecode(body);
      return fromRegisterJson(data);
    } catch (e) {
      return null;
    }
  }

  Future<Map<String, String>?> _parseStringFields(
    Request req,
    List<String> fields,
  ) async {
    try {
      final body = await req.readAsString();
      final data = jsonDecode(body);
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

    if (findResult.error != null && findResult.user == null) {
      return findResult.error!;
    }

    final ok = await verifyPassword(
      password: login.password,
      hash: findResult.user?.passwordHash ?? await _dummyPasswordHashFuture,
    );

    if (!ok ||
        findResult.user == null ||
        findResult.user!.passwordHash == null) {
      return JsonResponse.forbidden(
        _errorResponses[ErrorType.invalidLoginCredentials],
      );
    }

    if (findResult.user!.tokenVersion == null) {
      return JsonResponse.internalServerError(
        _errorResponses[ErrorType.invalidTokenVersion],
      );
    }

    final jwtData = jwtDataFromUser(findResult.user!);
    final refreshData = refreshJwtDataFromUser(findResult.user!);

    final token = jwt.createToken(
      data: jwtData,
      duration: settings.accessTokenTTL,
    );
    final refreshToken = jwt.createToken(
      data: refreshData,
      duration: settings.refreshTokenTTL,
    );

    return JsonResponse.ok(
      LoginResponse<TUser>(
        token: token,
        issuedAt: DateTime.now(),
        expiresAt: DateTime.now().add(settings.accessTokenTTL),
        refreshToken: refreshToken,
        refreshExpiresAt: DateTime.now().add(settings.refreshTokenTTL),
        user: findResult.user!,
      ).toJson((user) => user.toJson()),
    );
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

    return JsonResponse.ok(
      RefreshResponse(
        token: newAccessToken,
        issuedAt: DateTime.now(),
        expiresAt: DateTime.now().add(settings.accessTokenTTL),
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
      return Response.unauthorized(
        settings.emailVerificationSettings.failureHtml,
        headers: {'Content-Type': 'text/html'},
      );
    }

    final ok = await userManager.onEmailVerified(id: jwtData.id);

    if (!ok) {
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
        _errorResponses[ErrorType.tooManyPasswordResetAttempts],
      );
    }

    final fields = await _parseStringFields(req, ['id']);
    if (fields == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final result = await userManager.findById(id: fields['id']!);

    if (result.user == null) {
      return JsonResponse.ok({'message': 'Password reset requested'});
    }

    await userManager.sendPasswordResetMessage(user: result.user!);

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

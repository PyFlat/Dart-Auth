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
  emailNotVerified,
}

final registerLimiter = RateLimiter(
  minInterval: Duration(seconds: 10),
  maxPerWindow: 5,
  window: Duration(hours: 1),
);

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

  late ErrorResponses _errorResponses;

  late TLogin Function(Map<String, dynamic>) fromLoginJson;
  late TRegister Function(Map<String, dynamic>) fromRegisterJson;

  late TJwt Function(TUser user) jwtDataFromUser;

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
  }) {
    _errorResponses = errorResponses ?? ErrorResponses.defaults();
    this.fromLoginJson =
        fromLoginJson ?? (json) => LoginData.fromJson(json) as TLogin;
    this.fromRegisterJson =
        fromRegisterJson ?? (json) => RegisterData.fromJson(json) as TRegister;
    this.jwtDataFromUser =
        jwtDataFromUser ??
        (user) =>
            JwtData(id: user.id, tokenVersion: user.tokenVersion!) as TJwt;
    _passwordHasher = PasswordHasher(hashRounds: hashRounds);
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

    if (settings.enableEmailVerification) {
      r.get('/verify-email', _verifyEmail);
    }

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
      print(e);
      return null;
    }
  }

  bool verifyPassword({required String password, required String hash}) {
    return _passwordHasher.verify(password, hash);
  }

  String hashPassword(String password) {
    return _passwordHasher.hash(password);
  }

  Future<Response> _login(Request req) async {
    final login = await parseLoginData(req);

    if (login == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final findResult = await userManager.findById(id: login.id);

    if (findResult.error != null && findResult.user == null) {
      return findResult.error!;
    }

    if (findResult.user == null || findResult.user!.passwordHash == null) {
      return JsonResponse.forbidden(
        _errorResponses[ErrorType.invalidLoginCredentials],
      );
    }

    final ok = verifyPassword(
      password: login.password,
      hash: findResult.user!.passwordHash!,
    );

    if (!ok) {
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

    final token = jwt.createToken(
      data: jwtData,
      duration: settings.accessTokenTTL,
    );

    return JsonResponse.ok(
      LoginResponse<TUser>(
        token: token,
        issuedAt: DateTime.now(),
        expiresAt: DateTime.now().add(settings.accessTokenTTL),
        user: findResult.user!,
      ).toJson((user) => user.toJson()),
    );
  }

  Future<Response> _register(Request req) async {
    if (!registerLimiter.allow(req)) {
      return JsonResponse.tooManyRequests(
        _errorResponses[ErrorType.tooManyRegistrationAttempts],
      );
    }

    final register = await parseRegisterData(req);
    if (register == null) {
      return JsonResponse.badRequest(_errorResponses[ErrorType.invalidBody]);
    }

    final hash = _passwordHasher.hash(register.password);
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
      return JsonResponse.unauthorized(
        _errorResponses[ErrorType.invalidPayload],
      );
    }

    final ok = await userManager.onEmailVerified(id: jwtData.id);

    if (!ok) {
      return Response.unauthorized(
        EmailVerificationSettings.failureHtml,
        headers: {'Content-Type': 'text/html'},
      );
    }
    return Response.ok(
      EmailVerificationSettings.successHtml,
      headers: {'Content-Type': 'text/html'},
    );
  }
}

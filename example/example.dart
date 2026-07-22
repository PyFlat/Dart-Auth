import 'dart:async';

import 'package:dart_auth/dart_auth.dart';
import 'package:pyflat_shared_utils/pyflat_shared_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart';
import 'package:shelf_router/shelf_router.dart';

List<UserData> _users = [];

class UserManagerImpl extends UserManager<UserData, RegisterData> {
  @override
  Future<UserOrError<UserData>> findById({required String id}) async {
    for (final user in _users) {
      if (user.id == id) {
        return (user: user, error: null);
      }
    }
    return (user: null, error: Response.notFound("User not found"));
  }

  @override
  Future<UserOrError<UserData>> createUser({
    required RegisterData registerData,
  }) async {
    final user = UserData(
      id: registerData.id,
      passwordHash: registerData.passwordHash!,
      tokenVersion: 0,
    );
    _users.add(user);
    return (user: user, error: null);
  }

  @override
  Future<bool> onEmailVerified({required String id}) async {
    final findResult = await findById(id: id);
    if (findResult.user == null) {
      return false;
    }
    return true;
  }

  @override
  Future<void> sendPasswordResetMessage({required UserData user}) async {
    print('Password reset requested for user ${user.id}.');
  }

  @override
  Future<bool> onPasswordReset({
    required UserData user,
    required String newPasswordHash,
    required int newTokenVersion,
  }) async {
    final index = _users.indexWhere((u) => u.id == user.id);
    if (index == -1) {
      return false;
    }
    _users[index] = UserData(
      id: user.id,
      passwordHash: newPasswordHash,
      tokenVersion: newTokenVersion,
      emailVerified: user.emailVerified,
    );
    return true;
  }
}

extension RequestJWTPayload on Request {
  JwtData get jwtPayload {
    final payload = context[DartAuth.jwtContextKey];
    if (payload is JwtData) {
      return payload;
    }
    throw StateError('JWT payload is not of type JwtData');
  }
}

void main() async {
  final userManager = UserManagerImpl();

  final auth = DartAuth(
    userManager: userManager,
    settings: AuthSettings(enableEmailVerification: true),
    jwt: JwtCodec(secret: "asdf", issuer: "fsda", fromJson: JwtData.fromJson),
  );

  Router buildPublicApiRouter() {
    final router = Router();

    router.mount('/api/v1/auth/', auth.authRouter.call);

    return router;
  }

  Router buildProtectedApiRouter() {
    final router = Router();

    router.mount(
      '/test',
      (Router()..get('/', (Request request) async {
            final jwtData = request.jwtPayload;
            final user = (await userManager.findById(id: jwtData.id)).user;

            user?.tokenVersion = (user.tokenVersion ?? 0) + 1;

            return JsonResponse.ok({
              'message': 'Hello, ${jwtData.id}!',
              'tokenVersion': user?.tokenVersion,
            });
          }))
          .call,
    );

    router.mount(
      '/get-verification-link',
      (Router()..get('/', (Request request) async {
            final jwtData = request.jwtPayload;

            final verificationToken = auth.jwt.createToken(
              data: JwtData(
                id: jwtData.id,
                type: JwtType.emailVerificationToken,
                tokenVersion: -1,
              ),
              duration: const Duration(hours: 24),
            );

            final verificationLink =
                'http://localhost:8080/api/v1/auth/verify-email?token=$verificationToken';

            return JsonResponse.ok({'verificationLink': verificationLink});
          }))
          .call,
    );

    return router;
  }

  final basePipeline = const Pipeline().addMiddleware(logRequests());

  final publicHandler = basePipeline.addHandler(buildPublicApiRouter().call);

  final protectedHandler = basePipeline
      .addMiddleware(auth.authMiddleware())
      .addHandler(buildProtectedApiRouter().call);

  final cascade = Cascade().add(publicHandler).add(protectedHandler).handler;

  final server = await serve(cascade, 'localhost', 8080);

  print('Serving at http://${server.address.host}:${server.port}');
}

import 'dart:io';

import 'package:dart_auth/dart_auth.dart';
import 'package:pyflat_shared_utils/pyflat_shared_utils.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart';
import 'package:shelf_router/shelf_router.dart';

class User implements AuthUser {
  @override
  final String id;
  @override
  final String? passwordHash;
  @override
  final int tokenVersion;
  @override
  final bool emailVerified;
  final bool isAdmin;

  User({
    required this.id,
    this.passwordHash,
    this.tokenVersion = 0,
    this.emailVerified = false,
    this.isAdmin = false,
  });

  @override
  bool get twoFactorEnabled => false;

  @override
  String? get totpSecret => null;

  @override
  Map<String, dynamic> toJson() => {'id': id, 'isAdmin': isAdmin};
}

final _users = <String, User>{};

class Users extends UserManager<User, RegisterData> {
  @override
  Future<AuthResult<User>> findById({required String id}) async {
    final user = _users[id];
    return user == null ? AuthResult.notFound() : AuthResult.ok(user);
  }

  @override
  Future<AuthResult<User>> createUser({
    required RegisterData data,
    required String passwordHash,
  }) async {
    if (_users.containsKey(data.id)) {
      return AuthResult.error(
        JsonResponse.conflict({'error': 'User already exists'}),
      );
    }
    final user = User(id: data.id, passwordHash: passwordHash);
    _users[user.id] = user;
    return AuthResult.ok(user);
  }

  @override
  Future<Response?> validatePassword({required String password}) async =>
      password.length < 10
      ? JsonResponse.badRequest({'error': 'Password too short'})
      : null;

  @override
  Future<bool> onEmailVerified({required User user}) async {
    _users[user.id] = User(
      id: user.id,
      passwordHash: user.passwordHash,
      tokenVersion: user.tokenVersion,
      emailVerified: true,
      isAdmin: user.isAdmin,
    );
    return true;
  }

  @override
  Future<void> sendPasswordResetMessage({required User user}) async {
    print('Reset link: ${auth.createPasswordResetToken(user)}');
  }

  @override
  Future<bool> onPasswordChanged({
    required User user,
    required String passwordHash,
    required int tokenVersion,
  }) async {
    _users[user.id] = User(
      id: user.id,
      passwordHash: passwordHash,
      tokenVersion: tokenVersion,
      emailVerified: user.emailVerified,
      isAdmin: user.isAdmin,
    );
    return true;
  }
}

final auth = DartAuth<User, RegisterData, JwtData>(
  userManager: Users(),
  settings: AuthSettings(enableEmailVerification: true),
  jwt: JwtCodec(
    secret: Platform.environment['JWT_SECRET']!,
    issuer: 'dart_auth-example',
  ),
);

void main() async {
  final api = Router()
    ..get('/me', (Request request) {
      final user = request.authUser<User>();
      return JsonResponse.ok(user.toJson());
    })
    ..get('/verification-link', (Request request) {
      final token = auth.createEmailVerificationToken(request.authUser<User>());
      return JsonResponse.ok({
        'link': 'http://localhost:8080/auth/verify-email?token=$token',
      });
    })
    ..mount(
      '/admin/',
      const Pipeline()
          .addMiddleware(auth.authorize((user, _) => user.isAdmin))
          .addHandler((Request request) => JsonResponse.ok({'admin': true})),
    );

  final handler = Router()
    ..mount('/auth/', auth.authRouter.call)
    ..mount(
      '/api/',
      const Pipeline()
          .addMiddleware(
            auth.authMiddleware(
              allowUnverifiedEmail: (req) =>
                  req.url.path == 'verification-link',
            ),
          )
          .addHandler(api.call),
    );

  final server = await serve(
    const Pipeline().addMiddleware(logRequests()).addHandler(handler.call),
    'localhost',
    8080,
  );
  print('Serving at http://${server.address.host}:${server.port}');
}

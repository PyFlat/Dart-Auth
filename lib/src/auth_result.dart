import 'package:shelf/shelf.dart';

sealed class AuthResult<T> {
  const AuthResult();

  const factory AuthResult.ok(T user) = AuthOk<T>;

  /// For unknown users, the login then answers like for a wrong password.
  const factory AuthResult.notFound() = AuthNotFound<T>;

  const factory AuthResult.error(Response response) = AuthError<T>;

  T? get userOrNull => switch (this) {
    AuthOk(:final user) => user,
    _ => null,
  };
}

final class AuthOk<T> extends AuthResult<T> {
  final T user;

  const AuthOk(this.user);
}

final class AuthNotFound<T> extends AuthResult<T> {
  const AuthNotFound();
}

final class AuthError<T> extends AuthResult<T> {
  final Response response;

  const AuthError(this.response);
}

sealed class Authentication<TUser, TJwt> {
  const Authentication();
}

final class Authenticated<TUser, TJwt> extends Authentication<TUser, TJwt> {
  final TUser user;
  final TJwt jwt;

  const Authenticated(this.user, this.jwt);
}

final class Anonymous<TUser, TJwt> extends Authentication<TUser, TJwt> {
  const Anonymous();
}

final class Rejected<TUser, TJwt> extends Authentication<TUser, TJwt> {
  final Response response;

  const Rejected(this.response);
}

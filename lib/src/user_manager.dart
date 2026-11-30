import 'package:shelf/shelf.dart';

import 'auth_result.dart';
import 'models/data/auth_session.dart';
import 'models/data/register_data.dart';
import 'models/data/user_data.dart';

abstract class UserManager<
  TUser extends AuthUser,
  TRegister extends RegisterData
> {
  Future<AuthResult<TUser>> findById({required String id});

  Future<AuthResult<TUser>> findByLogin({required String login}) =>
      findById(id: login);

  Future<AuthResult<TUser>> createUser({
    required TRegister data,
    required String passwordHash,
  }) => _hookMissing('AuthSettings.enableRegistration');

  Future<bool> onEmailVerified({required TUser user}) =>
      _hookMissing('AuthSettings.enableEmailVerification');

  Future<void> sendPasswordResetMessage({required TUser user}) =>
      _hookMissing('AuthSettings.enablePasswordReset');

  Future<bool> onPasswordChanged({
    required TUser user,
    required String passwordHash,
    required int tokenVersion,
  }) =>
      _hookMissing('AuthSettings.enablePasswordReset and enablePasswordChange');

  Future<Response?> validateRegistration({required TRegister data}) =>
      validatePassword(password: data.password);

  Future<Response?> validatePassword({required String password}) async => null;

  Future<Response?> canLogin({
    required TUser user,
    required Request request,
  }) async => null;

  Future<void> onLoginSucceeded({
    required TUser user,
    required Request request,
  }) async {}

  Future<void> onLoginFailed({
    required String login,
    required Request request,
  }) async {}

  Future<void> createSession({required AuthSession session}) =>
      _hookMissing('AuthSettings.enableSessions');

  Future<AuthSession?> findSession({required String id}) =>
      _hookMissing('AuthSettings.enableSessions');

  /// Must be atomic: false unless the stored tokenHash equals [fromTokenHash].
  Future<bool> rotateSession({
    required AuthSession session,
    required String fromTokenHash,
  }) => _hookMissing('AuthSettings.enableSessions');

  Future<void> revokeSession({required String id}) =>
      _hookMissing('AuthSettings.enableSessions');

  Future<List<AuthSession>> listSessions({required TUser user}) =>
      _hookMissing('AuthSettings.enableSessions');

  Future<bool> onTokenVersionChanged({
    required TUser user,
    required int tokenVersion,
  }) => _hookMissing('AuthSettings.enableSessions');

  Future<bool> onTwoFactorSetup({
    required TUser user,
    required String secret,
  }) => _hookMissing('AuthSettings.enable2FA');

  Future<bool> onTwoFactorEnabled({
    required TUser user,
    required List<String> recoveryCodeHashes,
    required int totpCounter,
  }) => _hookMissing('AuthSettings.enable2FA');

  Future<bool> onTwoFactorDisabled({required TUser user}) =>
      _hookMissing('AuthSettings.enable2FA');

  /// Must atomically store [counter] and return false unless it is greater
  /// than the last stored one, otherwise codes can be replayed.
  Future<bool> consumeTotpCounter({
    required TUser user,
    required int counter,
  }) => _hookMissing('AuthSettings.enable2FA');

  /// Must atomically remove [codeHash] and return false if it was not stored.
  Future<bool> consumeRecoveryCode({
    required TUser user,
    required String codeHash,
  }) => _hookMissing('AuthSettings.enable2FA');

  Never _hookMissing(String setting) =>
      throw UnimplementedError('$setting requires this hook of UserManager.');
}

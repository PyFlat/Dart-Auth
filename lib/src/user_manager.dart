import 'package:shelf/shelf.dart';

import 'models/data/register_data.dart';
import 'models/data/user_data.dart';

typedef UserOrError<T> = ({T? user, Response? error});

abstract class UserManager<
  TUser extends UserData,
  TRegister extends RegisterData
> {
  Future<UserOrError<TUser>> findById({required String id});

  Future<UserOrError<TUser>> createUser({required TRegister registerData});

  Future<bool> onEmailVerified({required String id});

  Future<void> sendPasswordResetMessage({required TUser user});

  Future<bool> onPasswordReset({
    required TUser user,
    required String newPasswordHash,
    required int newTokenVersion,
  });

  Future<bool> onTwoFactorSetup({
    required TUser user,
    required String secret,
  }) => _twoFactorHookMissing();

  Future<bool> onTwoFactorEnabled({
    required TUser user,
    required List<String> recoveryCodeHashes,
    required int totpCounter,
  }) => _twoFactorHookMissing();

  Future<bool> onTwoFactorDisabled({required TUser user}) =>
      _twoFactorHookMissing();

  /// Must atomically store [counter] and return false unless it is greater
  /// than the last stored one, otherwise codes can be replayed.
  Future<bool> consumeTotpCounter({
    required TUser user,
    required int counter,
  }) => _twoFactorHookMissing();

  /// Must atomically remove [codeHash] and return false if it was not stored.
  Future<bool> consumeRecoveryCode({
    required TUser user,
    required String codeHash,
  }) => _twoFactorHookMissing();

  Never _twoFactorHookMissing() => throw UnimplementedError(
    'AuthSettings.enable2FA requires the two-factor hooks of UserManager.',
  );
}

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
}

import 'models/data/register_data.dart';
import 'models/data/user_data.dart';

abstract class UserManager<
  TUser extends UserData,
  TRegister extends RegisterData
> {
  Future<TUser?> findById({required String id});

  Future<TUser?> createUser({required TRegister registerData});

  Future<bool> onEmailVerified({required String id});
}

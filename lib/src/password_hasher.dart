import 'package:bcrypt/bcrypt.dart';

class PasswordHasher {
  final int hashRounds;

  PasswordHasher({this.hashRounds = 12});

  bool verify(String password, String hash) {
    return BCrypt.checkpw(password, hash);
  }

  String hash(String password) {
    return BCrypt.hashpw(password, BCrypt.gensalt(logRounds: hashRounds));
  }
}

import 'dart:isolate';

import 'package:bcrypt/bcrypt.dart';

class PasswordHasher {
  final int hashRounds;

  PasswordHasher({this.hashRounds = 12});

  Future<bool> verify(String password, String hash) {
    return Isolate.run(() => BCrypt.checkpw(password, hash));
  }

  Future<String> hash(String password) {
    final rounds = hashRounds;
    return Isolate.run(
      () => BCrypt.hashpw(password, BCrypt.gensalt(logRounds: rounds)),
    );
  }
}

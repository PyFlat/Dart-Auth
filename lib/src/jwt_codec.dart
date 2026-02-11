import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';

import 'models/data/jwt_data.dart';

class JwtCodec<TJwtData extends JwtData> {
  final String secret;
  final String issuer;
  late TJwtData Function(Map<String, dynamic>) fromJson;

  JwtCodec({
    required this.secret,
    required this.issuer,
    TJwtData Function(Map<String, dynamic>)? fromJson,
  }) {
    this.fromJson = fromJson ?? (json) => JwtData.fromJson(json) as TJwtData;
  }

  String createToken({required TJwtData data, required Duration duration}) {
    final jwt = JWT(data.toJson(), issuer: issuer);

    return jwt.sign(SecretKey(secret), expiresIn: duration);
  }

  TJwtData? verify({required String token, required JwtType type}) {
    try {
      final jwt = JWT.verify(token, SecretKey(secret), issuer: issuer);

      final data = fromJson(jwt.payload);

      if (data.type != type) {
        return null;
      }

      return data;
    } catch (e) {
      return null;
    }
  }
}

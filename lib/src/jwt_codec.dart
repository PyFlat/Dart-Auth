import 'dart:convert';

import 'package:crypto/crypto.dart';

import 'models/data/jwt_data.dart';

class JwtCodec<TJwtData extends JwtData> {
  final String secret;
  final String issuer;
  late TJwtData Function(Map<String, dynamic>) fromJson;

  static final _header = _encode(utf8.encode('{"alg":"HS256","typ":"JWT"}'));
  static const minSecretBytes = 32;

  JwtCodec({
    required this.secret,
    required this.issuer,
    TJwtData Function(Map<String, dynamic>)? fromJson,
  }) {
    if (utf8.encode(secret).length < minSecretBytes) {
      throw ArgumentError.value(
        '<hidden>',
        'secret',
        'must be at least $minSecretBytes bytes long',
      );
    }
    this.fromJson = fromJson ?? (json) => JwtData.fromJson(json) as TJwtData;
  }

  String createToken({
    required TJwtData data,
    required Duration duration,
    Map<String, Object?> claims = const {},
  }) {
    final now = DateTime.now().toUtc();
    final payload = {
      ...data.toJson(),
      ...claims,
      'iat': _seconds(now),
      'exp': _seconds(now.add(duration)),
      'iss': issuer,
    };

    final signingInput =
        '$_header.${_encode(utf8.encode(jsonEncode(payload)))}';
    return '$signingInput.${_encode(_sign(signingInput))}';
  }

  TJwtData? verify({required String token, required JwtType type}) =>
      verifyWithClaims(token: token, type: type)?.data;

  ({TJwtData data, Map<String, dynamic> claims})? verifyWithClaims({
    required String token,
    required JwtType type,
  }) {
    try {
      final parts = token.split('.');
      if (parts.length != 3) return null;

      final header = jsonDecode(utf8.decode(_decode(parts[0])));
      if (header is! Map ||
          header['alg'] != 'HS256' ||
          header['typ'] != 'JWT') {
        return null;
      }

      final expected = _sign('${parts[0]}.${parts[1]}');
      if (!_constantTimeEquals(_decode(parts[2]), expected)) return null;

      final payload = jsonDecode(utf8.decode(_decode(parts[1])));
      if (payload is! Map<String, dynamic>) return null;

      final now = _seconds(DateTime.now().toUtc());
      final exp = payload['exp'];
      if (exp is! num || exp < now) return null;
      final nbf = payload['nbf'];
      if (nbf != null && (nbf is! num || nbf > now)) return null;
      if (payload['iss'] != issuer) return null;

      final data = fromJson(payload);
      if (data.type != type) return null;

      return (data: data, claims: payload);
    } catch (e) {
      return null;
    }
  }

  List<int> _sign(String input) =>
      Hmac(sha256, utf8.encode(secret)).convert(utf8.encode(input)).bytes;

  static int _seconds(DateTime time) => time.millisecondsSinceEpoch ~/ 1000;

  static String _encode(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  static List<int> _decode(String input) =>
      base64Url.decode(base64Url.normalize(input));

  static bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }
}

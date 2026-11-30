import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:dart_auth/dart_auth.dart';
import 'package:test/test.dart';

const _secret = 'test-secret-with-at-least-32-bytes';
const _issuer = 'test-issuer';

// Signed by dart_jsonwebtoken 3.4.1, expires in 2126.
const _legacyToken =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
    'eyJpZCI6InVzZXItMSIsInR5cGUiOiJyZWZyZXNoVG9rZW4iLCJ0b2tlblZlcnNpb24iOjMsImlhdCI6MTc5NTg3NjQxOCwiZXhwIjo0OTQ5NDc2NDE4LCJpc3MiOiJ0ZXN0LWlzc3VlciJ9.'
    'NJVM0q7KOjFBBVQk6-5kHDkUhENU9Ic3gFzgMCm65XY';

String _b64(Object json) =>
    base64Url.encode(utf8.encode(jsonEncode(json))).replaceAll('=', '');

String _token(
  Map<String, dynamic> payload, {
  Map<String, dynamic> header = const {'alg': 'HS256', 'typ': 'JWT'},
  String secret = _secret,
}) {
  final input = '${_b64(header)}.${_b64(payload)}';
  final signature = Hmac(
    sha256,
    utf8.encode(secret),
  ).convert(utf8.encode(input)).bytes;
  return '$input.${base64Url.encode(signature).replaceAll('=', '')}';
}

Map<String, dynamic> _payload({int expOffset = 300, String iss = _issuer}) {
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  return {
    'id': 'user-1',
    'type': 'accessToken',
    'tokenVersion': 0,
    'iat': now,
    'exp': now + expOffset,
    'iss': iss,
  };
}

void main() {
  final codec = JwtCodec(secret: _secret, issuer: _issuer);

  test('round trip keeps the data', () {
    final token = codec.createToken(
      data: JwtData(id: 'user-1', type: JwtType.refreshToken, tokenVersion: 7),
      duration: const Duration(minutes: 5),
    );

    final data = codec.verify(token: token, type: JwtType.refreshToken);

    expect(data?.id, 'user-1');
    expect(data?.tokenVersion, 7);
  });

  test('token has the standard HS256 header and claims', () {
    final token = codec.createToken(
      data: JwtData(id: 'user-1'),
      duration: const Duration(minutes: 5),
    );
    final parts = token.split('.');
    final header = jsonDecode(
      utf8.decode(base64Url.decode(base64Url.normalize(parts[0]))),
    );
    final payload = jsonDecode(
      utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))),
    );

    expect(token, isNot(contains('=')));
    expect(header, {'alg': 'HS256', 'typ': 'JWT'});
    expect(payload['iss'], _issuer);
    expect(payload['exp'] - payload['iat'], 300);
  });

  test('accepts tokens signed by dart_jsonwebtoken', () {
    final data = codec.verify(token: _legacyToken, type: JwtType.refreshToken);

    expect(data?.id, 'user-1');
    expect(data?.tokenVersion, 3);
  });

  test('rejects a wrong token type', () {
    expect(
      codec.verify(token: _token(_payload()), type: JwtType.refreshToken),
      isNull,
    );
  });

  test('rejects an expired token', () {
    expect(
      codec.verify(
        token: _token(_payload(expOffset: -1)),
        type: JwtType.accessToken,
      ),
      isNull,
    );
  });

  test('rejects a token that is not yet valid', () {
    final payload = _payload()..['nbf'] = _payload()['exp'];

    expect(
      codec.verify(token: _token(payload), type: JwtType.accessToken),
      isNull,
    );
  });

  test('rejects a token without expiry', () {
    expect(
      codec.verify(
        token: _token(_payload()..remove('exp')),
        type: JwtType.accessToken,
      ),
      isNull,
    );
  });

  test('refuses secrets shorter than 32 bytes', () {
    expect(
      () => JwtCodec(secret: 'too-short', issuer: _issuer),
      throwsArgumentError,
    );
  });

  test('rejects a foreign issuer', () {
    expect(
      codec.verify(
        token: _token(_payload(iss: 'other')),
        type: JwtType.accessToken,
      ),
      isNull,
    );
  });

  test('rejects a wrong secret', () {
    expect(
      codec.verify(
        token: _token(_payload(), secret: 'other'),
        type: JwtType.accessToken,
      ),
      isNull,
    );
  });

  test('rejects a tampered payload', () {
    final parts = _token(_payload()).split('.');
    final tampered = _payload()..['id'] = 'admin';

    expect(
      codec.verify(
        token: '${parts[0]}.${_b64(tampered)}.${parts[2]}',
        type: JwtType.accessToken,
      ),
      isNull,
    );
  });

  test('rejects alg none and other algorithms', () {
    final parts = _token(_payload()).split('.');

    expect(
      codec.verify(
        token: '${_b64({'alg': 'none', 'typ': 'JWT'})}.${parts[1]}.',
        type: JwtType.accessToken,
      ),
      isNull,
    );
    expect(
      codec.verify(
        token: _token(_payload(), header: {'alg': 'HS512', 'typ': 'JWT'}),
        type: JwtType.accessToken,
      ),
      isNull,
    );
  });

  test('rejects malformed tokens', () {
    for (final token in ['', 'abc', 'a.b', 'a.b.c.d', '!!!.???.***']) {
      expect(codec.verify(token: token, type: JwtType.accessToken), isNull);
    }
  });
}

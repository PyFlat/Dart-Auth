import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

class Totp {
  static const int digits = 6;
  static const Duration period = Duration(seconds: 30);

  static const String _base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  static const int _secretBytes = 20;
  static const int _recoveryCodeChars = 16;

  static final Random _random = Random.secure();

  static String generateSecret() {
    final bytes = List.generate(_secretBytes, (_) => _random.nextInt(256));
    return _base32Encode(bytes);
  }

  static int counterAt(DateTime time) =>
      time.millisecondsSinceEpoch ~/ period.inMilliseconds;

  static String generateCode({required String secret, required int counter}) {
    final message = ByteData(8)..setUint64(0, counter);
    final digest = Hmac(
      sha1,
      _base32Decode(secret),
    ).convert(message.buffer.asUint8List()).bytes;

    final offset = digest.last & 0x0f;
    final binary =
        (digest[offset] & 0x7f) << 24 |
        digest[offset + 1] << 16 |
        digest[offset + 2] << 8 |
        digest[offset + 3];

    return (binary % pow(10, digits)).toString().padLeft(digits, '0');
  }

  static int? matchCounter({
    required String secret,
    required String code,
    required int driftSteps,
    DateTime? now,
  }) {
    final current = counterAt(now ?? DateTime.now());
    int? match;
    for (var step = -driftSteps; step <= driftSteps; step++) {
      final counter = current + step;
      if (_constantTimeEquals(
        generateCode(secret: secret, counter: counter),
        code,
      )) {
        match = counter;
      }
    }
    return match;
  }

  static String otpauthUri({
    required String issuer,
    required String account,
    required String secret,
  }) {
    final label = Uri.encodeComponent('$issuer:$account');
    final query = Uri(
      queryParameters: {
        'secret': secret,
        'issuer': issuer,
        'algorithm': 'SHA1',
        'digits': '$digits',
        'period': '${period.inSeconds}',
      },
    ).query;
    return 'otpauth://totp/$label?$query';
  }

  static String generateRecoveryCode() {
    final chars = List.generate(
      _recoveryCodeChars,
      (_) => _base32Alphabet[_random.nextInt(_base32Alphabet.length)],
    ).join().toLowerCase();

    final groups = [
      for (var i = 0; i < chars.length; i += 4) chars.substring(i, i + 4),
    ];
    return groups.join('-');
  }

  static String normalizeCode(String code) =>
      code.replaceAll(RegExp(r'[\s-]'), '').toLowerCase();

  static String hashRecoveryCode(String code) =>
      sha256.convert(utf8.encode(normalizeCode(code))).toString();

  static bool _constantTimeEquals(String a, String b) {
    if (a.length != b.length) {
      return false;
    }
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
    }
    return diff == 0;
  }

  static String _base32Encode(List<int> bytes) {
    final out = StringBuffer();
    var buffer = 0;
    var bits = 0;
    for (final byte in bytes) {
      buffer = (buffer << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        out.write(_base32Alphabet[(buffer >> bits) & 31]);
      }
      buffer &= (1 << bits) - 1;
    }
    if (bits > 0) {
      out.write(_base32Alphabet[(buffer << (5 - bits)) & 31]);
    }
    return out.toString();
  }

  static Uint8List _base32Decode(String input) {
    final out = BytesBuilder();
    var buffer = 0;
    var bits = 0;
    for (final char in input.toUpperCase().replaceAll('=', '').split('')) {
      final value = _base32Alphabet.indexOf(char);
      if (value == -1) {
        throw FormatException('Invalid base32 character', input);
      }
      buffer = (buffer << 5) | value;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out.addByte((buffer >> bits) & 0xff);
        buffer &= (1 << bits) - 1;
      }
    }
    return out.takeBytes();
  }
}

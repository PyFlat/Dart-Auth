import 'package:json_annotation/json_annotation.dart';

part 'session_tokens.g.dart';

@JsonSerializable()
class SessionTokens {
  final String token;
  final DateTime issuedAt;
  final DateTime expiresAt;
  final String refreshToken;
  final DateTime refreshExpiresAt;

  SessionTokens({
    required this.token,
    required this.issuedAt,
    required this.expiresAt,
    required this.refreshToken,
    required this.refreshExpiresAt,
  });

  factory SessionTokens.fromJson(Map<String, dynamic> json) =>
      _$SessionTokensFromJson(json);

  Map<String, dynamic> toJson() => _$SessionTokensToJson(this);
}

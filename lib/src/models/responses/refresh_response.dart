import 'package:json_annotation/json_annotation.dart';

part 'refresh_response.g.dart';

@JsonSerializable(includeIfNull: false)
class RefreshResponse {
  final String token;
  final DateTime issuedAt;
  final DateTime expiresAt;
  final String? refreshToken;
  final DateTime? refreshExpiresAt;

  RefreshResponse({
    required this.token,
    required this.issuedAt,
    required this.expiresAt,
    this.refreshToken,
    this.refreshExpiresAt,
  });

  factory RefreshResponse.fromJson(Map<String, dynamic> json) =>
      _$RefreshResponseFromJson(json);

  Map<String, dynamic> toJson() => _$RefreshResponseToJson(this);
}

import 'package:json_annotation/json_annotation.dart';

part 'jwt_data.g.dart';

enum JwtType {
  accessToken,
  refreshToken,
  emailVerificationToken,
  passwordResetToken,
  twoFactorChallengeToken,
  urlToken,
}

@JsonSerializable()
class JwtData {
  final String id;
  final JwtType type;
  final int tokenVersion;

  JwtData({
    required this.id,
    this.type = JwtType.accessToken,
    this.tokenVersion = 0,
  });

  factory JwtData.fromJson(Map<String, dynamic> json) =>
      _$JwtDataFromJson(json);

  Map<String, dynamic> toJson() => _$JwtDataToJson(this);
}

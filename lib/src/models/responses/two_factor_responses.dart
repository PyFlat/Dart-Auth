import 'package:json_annotation/json_annotation.dart';

part 'two_factor_responses.g.dart';

@JsonSerializable()
class TwoFactorChallengeResponse {
  final bool twoFactorRequired;
  final String challengeToken;
  final DateTime expiresAt;

  TwoFactorChallengeResponse({
    this.twoFactorRequired = true,
    required this.challengeToken,
    required this.expiresAt,
  });

  factory TwoFactorChallengeResponse.fromJson(Map<String, dynamic> json) =>
      _$TwoFactorChallengeResponseFromJson(json);

  Map<String, dynamic> toJson() => _$TwoFactorChallengeResponseToJson(this);
}

@JsonSerializable()
class TwoFactorSetupResponse {
  final String secret;
  final String otpauthUri;

  TwoFactorSetupResponse({required this.secret, required this.otpauthUri});

  factory TwoFactorSetupResponse.fromJson(Map<String, dynamic> json) =>
      _$TwoFactorSetupResponseFromJson(json);

  Map<String, dynamic> toJson() => _$TwoFactorSetupResponseToJson(this);
}

@JsonSerializable()
class TwoFactorEnableResponse {
  final List<String> recoveryCodes;

  TwoFactorEnableResponse({required this.recoveryCodes});

  factory TwoFactorEnableResponse.fromJson(Map<String, dynamic> json) =>
      _$TwoFactorEnableResponseFromJson(json);

  Map<String, dynamic> toJson() => _$TwoFactorEnableResponseToJson(this);
}

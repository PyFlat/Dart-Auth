// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'two_factor_responses.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

TwoFactorChallengeResponse _$TwoFactorChallengeResponseFromJson(
  Map<String, dynamic> json,
) => TwoFactorChallengeResponse(
  twoFactorRequired: json['twoFactorRequired'] as bool? ?? true,
  challengeToken: json['challengeToken'] as String,
  expiresAt: DateTime.parse(json['expiresAt'] as String),
);

Map<String, dynamic> _$TwoFactorChallengeResponseToJson(
  TwoFactorChallengeResponse instance,
) => <String, dynamic>{
  'twoFactorRequired': instance.twoFactorRequired,
  'challengeToken': instance.challengeToken,
  'expiresAt': instance.expiresAt.toIso8601String(),
};

TwoFactorSetupResponse _$TwoFactorSetupResponseFromJson(
  Map<String, dynamic> json,
) => TwoFactorSetupResponse(
  secret: json['secret'] as String,
  otpauthUri: json['otpauthUri'] as String,
);

Map<String, dynamic> _$TwoFactorSetupResponseToJson(
  TwoFactorSetupResponse instance,
) => <String, dynamic>{
  'secret': instance.secret,
  'otpauthUri': instance.otpauthUri,
};

TwoFactorEnableResponse _$TwoFactorEnableResponseFromJson(
  Map<String, dynamic> json,
) => TwoFactorEnableResponse(
  recoveryCodes: (json['recoveryCodes'] as List<dynamic>)
      .map((e) => e as String)
      .toList(),
  tokens: json['tokens'] == null
      ? null
      : SessionTokens.fromJson(json['tokens'] as Map<String, dynamic>),
);

Map<String, dynamic> _$TwoFactorEnableResponseToJson(
  TwoFactorEnableResponse instance,
) => <String, dynamic>{
  'recoveryCodes': instance.recoveryCodes,
  'tokens': ?instance.tokens?.toJson(),
};

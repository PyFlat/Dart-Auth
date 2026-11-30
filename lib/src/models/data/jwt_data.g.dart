// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'jwt_data.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

JwtData _$JwtDataFromJson(Map<String, dynamic> json) => JwtData(
  id: json['id'] as String,
  type:
      $enumDecodeNullable(_$JwtTypeEnumMap, json['type']) ??
      JwtType.accessToken,
  tokenVersion: (json['tokenVersion'] as num?)?.toInt() ?? 0,
);

Map<String, dynamic> _$JwtDataToJson(JwtData instance) => <String, dynamic>{
  'id': instance.id,
  'type': _$JwtTypeEnumMap[instance.type]!,
  'tokenVersion': instance.tokenVersion,
};

const _$JwtTypeEnumMap = {
  JwtType.accessToken: 'accessToken',
  JwtType.refreshToken: 'refreshToken',
  JwtType.emailVerificationToken: 'emailVerificationToken',
  JwtType.passwordResetToken: 'passwordResetToken',
  JwtType.twoFactorChallengeToken: 'twoFactorChallengeToken',
  JwtType.urlToken: 'urlToken',
};

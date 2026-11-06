// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'user_data.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

UserData _$UserDataFromJson(Map<String, dynamic> json) => UserData(
  id: json['id'] as String,
  passwordHash: json['passwordHash'] as String?,
  tokenVersion: (json['tokenVersion'] as num?)?.toInt(),
  emailVerified: json['emailVerified'] as bool?,
  twoFactorEnabled: json['twoFactorEnabled'] as bool?,
  totpSecret: json['totpSecret'] as String?,
);

Map<String, dynamic> _$UserDataToJson(UserData instance) => <String, dynamic>{
  'id': instance.id,
  'passwordHash': instance.passwordHash,
  'tokenVersion': instance.tokenVersion,
  'emailVerified': instance.emailVerified,
  'twoFactorEnabled': instance.twoFactorEnabled,
};

// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'user_data.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

UserData _$UserDataFromJson(Map<String, dynamic> json) => UserData(
  id: json['id'] as String,
  passwordHash: json['passwordHash'] as String?,
  tokenVersion: (json['tokenVersion'] as num?)?.toInt() ?? 0,
  emailVerified: json['emailVerified'] as bool? ?? false,
  twoFactorEnabled: json['twoFactorEnabled'] as bool? ?? false,
  totpSecret: json['totpSecret'] as String?,
);

Map<String, dynamic> _$UserDataToJson(UserData instance) => <String, dynamic>{
  'id': instance.id,
  'emailVerified': instance.emailVerified,
  'twoFactorEnabled': instance.twoFactorEnabled,
};

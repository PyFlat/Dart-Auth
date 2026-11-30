// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'login_response.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

LoginResponse<TUser> _$LoginResponseFromJson<TUser extends AuthUser>(
  Map<String, dynamic> json,
  TUser Function(Object? json) fromJsonTUser,
) => LoginResponse<TUser>(
  token: json['token'] as String,
  issuedAt: DateTime.parse(json['issuedAt'] as String),
  expiresAt: DateTime.parse(json['expiresAt'] as String),
  refreshToken: json['refreshToken'] as String,
  refreshExpiresAt: DateTime.parse(json['refreshExpiresAt'] as String),
  user: fromJsonTUser(json['user']),
);

Map<String, dynamic> _$LoginResponseToJson<TUser extends AuthUser>(
  LoginResponse<TUser> instance,
  Object? Function(TUser value) toJsonTUser,
) => <String, dynamic>{
  'token': instance.token,
  'issuedAt': instance.issuedAt.toIso8601String(),
  'expiresAt': instance.expiresAt.toIso8601String(),
  'refreshToken': instance.refreshToken,
  'refreshExpiresAt': instance.refreshExpiresAt.toIso8601String(),
  'user': toJsonTUser(instance.user),
};

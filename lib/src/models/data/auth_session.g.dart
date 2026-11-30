// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'auth_session.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

AuthSession _$AuthSessionFromJson(Map<String, dynamic> json) => AuthSession(
  id: json['id'] as String,
  userId: json['userId'] as String,
  tokenHash: json['tokenHash'] as String,
  previousTokenHash: json['previousTokenHash'] as String?,
  tokenVersion: (json['tokenVersion'] as num).toInt(),
  createdAt: DateTime.parse(json['createdAt'] as String),
  lastUsedAt: DateTime.parse(json['lastUsedAt'] as String),
  expiresAt: DateTime.parse(json['expiresAt'] as String),
  userAgent: json['userAgent'] as String?,
);

Map<String, dynamic> _$AuthSessionToJson(AuthSession instance) =>
    <String, dynamic>{
      'id': instance.id,
      'userId': instance.userId,
      'tokenHash': instance.tokenHash,
      'previousTokenHash': instance.previousTokenHash,
      'tokenVersion': instance.tokenVersion,
      'createdAt': instance.createdAt.toIso8601String(),
      'lastUsedAt': instance.lastUsedAt.toIso8601String(),
      'expiresAt': instance.expiresAt.toIso8601String(),
      'userAgent': instance.userAgent,
    };

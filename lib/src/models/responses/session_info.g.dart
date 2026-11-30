// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'session_info.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

SessionInfo _$SessionInfoFromJson(Map<String, dynamic> json) => SessionInfo(
  id: json['id'] as String,
  createdAt: DateTime.parse(json['createdAt'] as String),
  lastUsedAt: DateTime.parse(json['lastUsedAt'] as String),
  expiresAt: DateTime.parse(json['expiresAt'] as String),
  userAgent: json['userAgent'] as String?,
  current: json['current'] as bool? ?? false,
);

Map<String, dynamic> _$SessionInfoToJson(SessionInfo instance) =>
    <String, dynamic>{
      'id': instance.id,
      'createdAt': instance.createdAt.toIso8601String(),
      'lastUsedAt': instance.lastUsedAt.toIso8601String(),
      'expiresAt': instance.expiresAt.toIso8601String(),
      'userAgent': instance.userAgent,
      'current': instance.current,
    };

// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'session_tokens.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

SessionTokens _$SessionTokensFromJson(Map<String, dynamic> json) =>
    SessionTokens(
      token: json['token'] as String,
      issuedAt: DateTime.parse(json['issuedAt'] as String),
      expiresAt: DateTime.parse(json['expiresAt'] as String),
      refreshToken: json['refreshToken'] as String,
      refreshExpiresAt: DateTime.parse(json['refreshExpiresAt'] as String),
    );

Map<String, dynamic> _$SessionTokensToJson(SessionTokens instance) =>
    <String, dynamic>{
      'token': instance.token,
      'issuedAt': instance.issuedAt.toIso8601String(),
      'expiresAt': instance.expiresAt.toIso8601String(),
      'refreshToken': instance.refreshToken,
      'refreshExpiresAt': instance.refreshExpiresAt.toIso8601String(),
    };

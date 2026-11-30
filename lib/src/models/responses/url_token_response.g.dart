// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'url_token_response.dart';

// **************************************************************************
// JsonSerializableGenerator
// **************************************************************************

UrlTokenResponse _$UrlTokenResponseFromJson(Map<String, dynamic> json) =>
    UrlTokenResponse(
      token: json['token'] as String,
      expiresAt: DateTime.parse(json['expiresAt'] as String),
    );

Map<String, dynamic> _$UrlTokenResponseToJson(UrlTokenResponse instance) =>
    <String, dynamic>{
      'token': instance.token,
      'expiresAt': instance.expiresAt.toIso8601String(),
    };

import 'package:json_annotation/json_annotation.dart';

part 'url_token_response.g.dart';

@JsonSerializable()
class UrlTokenResponse {
  final String token;
  final DateTime expiresAt;

  UrlTokenResponse({required this.token, required this.expiresAt});

  factory UrlTokenResponse.fromJson(Map<String, dynamic> json) =>
      _$UrlTokenResponseFromJson(json);

  Map<String, dynamic> toJson() => _$UrlTokenResponseToJson(this);
}

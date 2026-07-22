import 'package:json_annotation/json_annotation.dart';

import '../../../dart_auth.dart';

part 'login_response.g.dart';

@JsonSerializable(explicitToJson: true, genericArgumentFactories: true)
class LoginResponse<TUser extends UserData> {
  final String token;
  final DateTime issuedAt;
  final DateTime expiresAt;
  final String refreshToken;
  final DateTime refreshExpiresAt;
  final TUser user;

  LoginResponse({
    required this.token,
    required this.issuedAt,
    required this.expiresAt,
    required this.refreshToken,
    required this.refreshExpiresAt,
    required this.user,
  });

  factory LoginResponse.fromJson(
    Map<String, dynamic> json,
    TUser Function(Object? json) fromJsonTUser,
  ) => _$LoginResponseFromJson(json, fromJsonTUser);

  Map<String, dynamic> toJson(Object? Function(TUser value) toJsonTUser) =>
      _$LoginResponseToJson(this, toJsonTUser);
}

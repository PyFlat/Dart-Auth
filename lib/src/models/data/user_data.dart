import 'package:json_annotation/json_annotation.dart';

part 'user_data.g.dart';

abstract interface class AuthUser {
  String get id;
  String? get passwordHash;
  int get tokenVersion;
  bool get emailVerified;
  bool get twoFactorEnabled;
  String? get totpSecret;

  /// Sent to the client in login and register responses, so it must leave out
  /// [passwordHash], [tokenVersion] and [totpSecret].
  Map<String, dynamic> toJson();
}

@JsonSerializable()
class UserData implements AuthUser {
  @override
  final String id;

  @override
  @JsonKey(includeToJson: false)
  final String? passwordHash;

  @override
  @JsonKey(includeToJson: false)
  final int tokenVersion;

  @override
  final bool emailVerified;

  @override
  final bool twoFactorEnabled;

  @override
  @JsonKey(includeToJson: false)
  final String? totpSecret;

  const UserData({
    required this.id,
    this.passwordHash,
    this.tokenVersion = 0,
    this.emailVerified = false,
    this.twoFactorEnabled = false,
    this.totpSecret,
  });

  factory UserData.fromJson(Map<String, dynamic> json) =>
      _$UserDataFromJson(json);

  @override
  Map<String, dynamic> toJson() => _$UserDataToJson(this);
}

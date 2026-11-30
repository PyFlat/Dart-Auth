import 'package:json_annotation/json_annotation.dart';

part 'user_data.g.dart';

@JsonSerializable()
class UserData {
  final String id;
  @JsonKey(includeToJson: false)
  final String? passwordHash;
  @JsonKey(includeToJson: false)
  int? tokenVersion;
  bool? emailVerified;
  bool? twoFactorEnabled;

  @JsonKey(includeToJson: false)
  final String? totpSecret;

  UserData({
    required this.id,
    this.passwordHash,
    this.tokenVersion,
    this.emailVerified,
    this.twoFactorEnabled,
    this.totpSecret,
  });

  factory UserData.fromJson(Map<String, dynamic> json) =>
      _$UserDataFromJson(json);

  Map<String, dynamic> toJson() => _$UserDataToJson(this);
}

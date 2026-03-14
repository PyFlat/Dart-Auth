import 'package:json_annotation/json_annotation.dart';

part 'user_data.g.dart';

@JsonSerializable()
class UserData {
  final String id;
  final String? passwordHash;
  int? tokenVersion;
  bool? emailVerified;

  UserData({
    required this.id,
    this.passwordHash,
    this.tokenVersion,
    this.emailVerified,
  });

  factory UserData.fromJson(Map<String, dynamic> json) =>
      _$UserDataFromJson(json);

  Map<String, dynamic> toJson() => _$UserDataToJson(this);
}

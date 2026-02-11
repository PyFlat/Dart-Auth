import 'package:json_annotation/json_annotation.dart';

part 'register_data.g.dart';

@JsonSerializable()
class RegisterData {
  final String id;
  final String password;

  @JsonKey(includeFromJson: false, includeToJson: false)
  String? passwordHash;

  RegisterData({required this.id, required this.password});

  factory RegisterData.fromJson(Map<String, dynamic> json) =>
      _$RegisterDataFromJson(json);

  Map<String, dynamic> toJson() => _$RegisterDataToJson(this);
}

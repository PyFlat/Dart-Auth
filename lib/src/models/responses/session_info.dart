import 'package:json_annotation/json_annotation.dart';

part 'session_info.g.dart';

@JsonSerializable()
class SessionInfo {
  final String id;
  final DateTime createdAt;
  final DateTime lastUsedAt;
  final DateTime expiresAt;
  final String? userAgent;
  final bool current;

  SessionInfo({
    required this.id,
    required this.createdAt,
    required this.lastUsedAt,
    required this.expiresAt,
    this.userAgent,
    this.current = false,
  });

  factory SessionInfo.fromJson(Map<String, dynamic> json) =>
      _$SessionInfoFromJson(json);

  Map<String, dynamic> toJson() => _$SessionInfoToJson(this);
}

import 'package:json_annotation/json_annotation.dart';

import '../responses/session_info.dart';

part 'auth_session.g.dart';

@JsonSerializable()
class AuthSession {
  final String id;
  final String userId;
  final String tokenHash;
  final String? previousTokenHash;
  final int tokenVersion;
  final DateTime createdAt;
  final DateTime lastUsedAt;
  final DateTime expiresAt;
  final String? userAgent;

  const AuthSession({
    required this.id,
    required this.userId,
    required this.tokenHash,
    this.previousTokenHash,
    required this.tokenVersion,
    required this.createdAt,
    required this.lastUsedAt,
    required this.expiresAt,
    this.userAgent,
  });

  AuthSession rotate({
    required String tokenHash,
    required DateTime now,
    required DateTime expiresAt,
    int? tokenVersion,
  }) => AuthSession(
    id: id,
    userId: userId,
    tokenHash: tokenHash,
    previousTokenHash: this.tokenHash,
    tokenVersion: tokenVersion ?? this.tokenVersion,
    createdAt: createdAt,
    lastUsedAt: now,
    expiresAt: expiresAt,
    userAgent: userAgent,
  );

  SessionInfo toInfo({bool current = false}) => SessionInfo(
    id: id,
    createdAt: createdAt,
    lastUsedAt: lastUsedAt,
    expiresAt: expiresAt,
    userAgent: userAgent,
    current: current,
  );

  factory AuthSession.fromJson(Map<String, dynamic> json) =>
      _$AuthSessionFromJson(json);

  Map<String, dynamic> toJson() => _$AuthSessionToJson(this);
}

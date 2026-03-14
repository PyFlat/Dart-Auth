import 'dart:io';

import 'package:shelf/shelf.dart';

class RateLimiter {
  final Duration minInterval;
  final int maxPerWindow;
  final Duration window;

  final Map<String, DateTime> _lastAttempt = {};
  final Map<String, List<DateTime>> _attempts = {};

  RateLimiter({
    required this.minInterval,
    required this.maxPerWindow,
    required this.window,
  });

  String? _getIpFromRequest(Request req) {
    return req.headers['x-forwarded-for'] ??
        (req.context['shelf.io.connection_info'] as HttpConnectionInfo?)
            ?.remoteAddress
            .address;
  }

  bool allow(Request req) {
    final key = _getIpFromRequest(req) ?? 'unknown';

    final now = DateTime.now();

    final last = _lastAttempt[key];
    if (last != null && now.difference(last) < minInterval) {
      return false;
    }
    _lastAttempt[key] = now;

    _attempts.putIfAbsent(key, () => []);
    _attempts[key]!.removeWhere((t) => now.difference(t) > window);

    if (_attempts[key]!.length >= maxPerWindow) {
      return false;
    }

    _attempts[key]!.add(now);
    return true;
  }
}

import 'dart:io';

import 'package:shelf/shelf.dart';

class RateLimiter {
  final Duration minInterval;
  final int maxPerWindow;
  final Duration window;

  final Map<String, DateTime> _lastAttempt = {};
  final Map<String, List<DateTime>> _attempts = {};
  DateTime _lastSweep = DateTime.now();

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

    _sweepStaleEntries(now);

    final last = _lastAttempt[key];
    if (last != null && now.difference(last) < minInterval) {
      return false;
    }
    _lastAttempt[key] = now;

    final attempts = _attempts.putIfAbsent(key, () => []);
    attempts.removeWhere((t) => now.difference(t) > window);

    if (attempts.length >= maxPerWindow) {
      return false;
    }

    attempts.add(now);
    return true;
  }

  void _sweepStaleEntries(DateTime now) {
    if (now.difference(_lastSweep) < window) {
      return;
    }
    _lastSweep = now;

    _lastAttempt.removeWhere((_, last) => now.difference(last) > window);
    _attempts.removeWhere((key, attempts) {
      attempts.removeWhere((t) => now.difference(t) > window);
      return attempts.isEmpty && !_lastAttempt.containsKey(key);
    });
  }
}

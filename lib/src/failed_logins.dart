class FailedLogins {
  final int max;
  final Duration window;
  final Map<String, List<DateTime>> _attempts = {};
  DateTime _lastSweep = DateTime.now();

  FailedLogins({required this.max, required this.window});

  bool isLocked(String login) {
    if (max <= 0) {
      return false;
    }
    final now = DateTime.now();
    _sweep(now);
    final attempts = _attempts[_key(login)];
    if (attempts == null) {
      return false;
    }
    attempts.removeWhere((t) => now.difference(t) > window);
    return attempts.length >= max;
  }

  void add(String login) {
    if (max > 0) {
      _attempts.putIfAbsent(_key(login), () => []).add(DateTime.now());
    }
  }

  void clear(String login) => _attempts.remove(_key(login));

  static String _key(String login) => login.trim().toLowerCase();

  void _sweep(DateTime now) {
    if (now.difference(_lastSweep) < window) {
      return;
    }
    _lastSweep = now;
    _attempts.removeWhere((_, attempts) {
      attempts.removeWhere((t) => now.difference(t) > window);
      return attempts.isEmpty;
    });
  }
}

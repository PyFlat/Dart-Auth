class AuthSettings {
  final bool enableRegistration;
  final bool enablePasswordReset;
  final bool enablePasswordChange;
  final bool enableEmailVerification;
  final bool enable2FA;
  final bool enableSessions;
  final bool checkSessionOnRequest;
  final Duration sessionRotationGrace;
  final int maxFailedLogins;
  final Duration failedLoginWindow;
  final int passwordHashRounds;
  final Duration accessTokenTTL;
  final Duration refreshTokenTTL;
  final Duration passwordResetTokenTTL;
  final Duration emailVerificationTokenTTL;
  final Duration urlTokenTTL;
  final int maxBodyBytes;
  final EmailVerificationSettings emailVerificationSettings;
  final TwoFactorSettings twoFactorSettings;

  const AuthSettings({
    this.enableRegistration = true,
    this.enablePasswordReset = true,
    this.enablePasswordChange = true,
    this.enableEmailVerification = false,
    this.enable2FA = false,
    this.enableSessions = false,
    this.checkSessionOnRequest = false,
    this.sessionRotationGrace = const Duration(seconds: 30),
    this.maxFailedLogins = 10,
    this.failedLoginWindow = const Duration(minutes: 15),
    this.passwordHashRounds = 12,
    this.accessTokenTTL = const Duration(minutes: 60),
    this.refreshTokenTTL = const Duration(days: 30),
    this.passwordResetTokenTTL = const Duration(minutes: 30),
    this.emailVerificationTokenTTL = const Duration(hours: 1),
    this.urlTokenTTL = const Duration(seconds: 30),
    this.maxBodyBytes = 64 * 1024,
    this.emailVerificationSettings = const EmailVerificationSettings(),
    this.twoFactorSettings = const TwoFactorSettings(),
  });
}

class TwoFactorSettings {
  final String? issuer;
  final Duration challengeTokenTTL;
  final int allowedDriftSteps;
  final int recoveryCodeCount;

  const TwoFactorSettings({
    this.issuer,
    this.challengeTokenTTL = const Duration(minutes: 5),
    this.allowedDriftSteps = 1,
    this.recoveryCodeCount = 10,
  });
}

class EmailVerificationSettings {
  final String successHtml;
  final String failureHtml;

  const EmailVerificationSettings({
    this.successHtml = _defaultSuccessHtml,
    this.failureHtml = _defaultFailureHtml,
  });

  static const String _defaultSuccessHtml = '''
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Email Verified</title>
  <style>
    body {
      margin: 0;
      height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #0f172a;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: #e5e7eb;
    }

    .card {
      background: #020617;
      padding: 32px 40px;
      border-radius: 14px;
      box-shadow: 0 20px 40px rgba(0,0,0,0.6);
      text-align: center;
      max-width: 420px;
    }

    h1 {
      margin: 0 0 12px;
      font-size: 26px;
    }

    p {
      margin: 0;
      font-size: 15px;
      color: #94a3b8;
    }

    .icon {
      font-size: 42px;
      margin-bottom: 16px;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">✅</div>
    <h1>Email verified</h1>
    <p>You can safely close this tab.</p>
  </div>
</body>
</html>
''';

  static const String _defaultFailureHtml = '''
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Verification Failed</title>
  <style>
    body {
      margin: 0;
      height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #0f172a;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: #e5e7eb;
    }

    .card {
      background: #020617;
      padding: 32px 40px;
      border-radius: 14px;
      box-shadow: 0 20px 40px rgba(0,0,0,0.6);
      text-align: center;
      max-width: 420px;
    }

    h1 {
      margin: 0 0 12px;
      font-size: 26px;
    }

    p {
      margin: 0;
      font-size: 15px;
      color: #94a3b8;
    }

    .icon {
      font-size: 42px;
      margin-bottom: 16px;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">❌</div>
    <h1>Verification failed</h1>
    <p>The link is invalid or has expired.</p>
  </div>
</body>
</html>
''';
}

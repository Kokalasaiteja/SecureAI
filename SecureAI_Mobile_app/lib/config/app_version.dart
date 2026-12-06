class AppVersionConfig {
  static const String versionName = String.fromEnvironment(
    'APP_VERSION',
    defaultValue: '1.1.0',
  );

  static const int buildNumber = int.fromEnvironment(
    'APP_BUILD_NUMBER',
    defaultValue: 25,
  );

  static String get displayVersion => 'v$versionName (Build $buildNumber)';

  /// Semantic version comparison + build number comparison.
  static bool isRemoteNewer({
    required String remoteVersion,
    required int remoteBuildNumber,
  }) {
    if (remoteBuildNumber > buildNumber) return true;
    if (remoteBuildNumber < buildNumber && remoteBuildNumber > 0) return false;

    final localParts = versionName.split('.').map((e) => int.tryParse(e) ?? 0).toList();
    final remoteParts = remoteVersion.split('.').map((e) => int.tryParse(e) ?? 0).toList();
    final len = localParts.length > remoteParts.length ? localParts.length : remoteParts.length;
    for (int i = 0; i < len; i++) {
      final l = i < localParts.length ? localParts[i] : 0;
      final r = i < remoteParts.length ? remoteParts[i] : 0;
      if (r > l) return true;
      if (r < l) return false;
    }
    return false;
  }
}

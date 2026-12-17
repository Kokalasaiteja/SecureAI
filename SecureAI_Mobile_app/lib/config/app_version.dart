class AppVersionConfig {
  static const String versionName = String.fromEnvironment(
    'APP_VERSION',
    defaultValue: '1.1.1',
  );

  static const int buildNumber = int.fromEnvironment(
    'APP_BUILD_NUMBER',
    defaultValue: 29,
  );

  static String get displayVersion => 'v$versionName';

  /// Strict SemVer comparison (MAJOR.MINOR.PATCH integer parts) + build number.
  static bool isRemoteNewer({
    required String remoteVersion,
    required int remoteBuildNumber,
  }) {
    final localParts = parseVersionParts(versionName);
    final remoteParts = parseVersionParts(remoteVersion);
    final len = localParts.length > remoteParts.length ? localParts.length : remoteParts.length;
    for (int i = 0; i < len; i++) {
      final l = i < localParts.length ? localParts[i] : 0;
      final r = i < remoteParts.length ? remoteParts[i] : 0;
      if (r > l) return true;
      if (r < l) return false;
    }

    if (remoteBuildNumber > buildNumber) return true;
    return false;
  }

  static List<int> parseVersionParts(String raw) {
    final clean = raw.trim().replaceFirst(RegExp(r'^v'), '').split(RegExp(r'[-+]')).first;
    return clean.split('.').map((e) => int.tryParse(e) ?? 0).toList();
  }
}

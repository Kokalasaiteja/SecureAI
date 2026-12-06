import 'package:flutter_test/flutter_test.dart';
import 'package:secure_ai/config/app_version.dart';

void main() {
  group('AppVersionConfig version comparison tests', () {
    test('Higher remote build number triggers update alert', () {
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: AppVersionConfig.versionName,
          remoteBuildNumber: AppVersionConfig.buildNumber + 1,
        ),
        isTrue,
      );
    });

    test('Same or lower remote build number does not trigger update alert', () {
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: AppVersionConfig.versionName,
          remoteBuildNumber: AppVersionConfig.buildNumber,
        ),
        isFalse,
      );
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: AppVersionConfig.versionName,
          remoteBuildNumber: AppVersionConfig.buildNumber - 1,
        ),
        isFalse,
      );
    });

    test('Higher semantic version with matching build triggers update alert', () {
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: '9.9.9',
          remoteBuildNumber: AppVersionConfig.buildNumber,
        ),
        isTrue,
      );
    });
  });
}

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

    test('Strict SemVer comparison handles patch, multi-digit patch, minor, and major releases', () {
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: '1.0.1',
          remoteBuildNumber: AppVersionConfig.buildNumber,
        ),
        isTrue,
      );
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: '1.0.10',
          remoteBuildNumber: AppVersionConfig.buildNumber,
        ),
        isTrue,
      );
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: '1.1.0',
          remoteBuildNumber: AppVersionConfig.buildNumber,
        ),
        isTrue,
      );
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: '2.0.0',
          remoteBuildNumber: AppVersionConfig.buildNumber,
        ),
        isTrue,
      );
      expect(AppVersionConfig.versionName, '1.0.0');
      expect(AppVersionConfig.displayVersion, 'v1.0.0');
    });
  });
}

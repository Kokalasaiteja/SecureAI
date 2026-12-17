import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_ai/config/app_version.dart';
import 'package:secure_ai/widgets/http_error_widget.dart';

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
          remoteVersion: '1.1.2',
          remoteBuildNumber: AppVersionConfig.buildNumber,
        ),
        isTrue,
      );
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: '1.1.10',
          remoteBuildNumber: AppVersionConfig.buildNumber,
        ),
        isTrue,
      );
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: '1.2.0',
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
      expect(
        AppVersionConfig.isRemoteNewer(
          remoteVersion: '1.1.0',
          remoteBuildNumber: 27,
        ),
        isFalse,
      );
      expect(AppVersionConfig.versionName, '1.1.1');
      expect(AppVersionConfig.buildNumber, 29);
      expect(AppVersionConfig.displayVersion, 'v1.1.1');
    });
  });

  group('Session expiry & 401 handling widget tests', () {
    testWidgets('HttpErrorWidget renders Session Expired (401) state', (tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: HttpErrorWidget(statusCode: 401),
          ),
        ),
      );
      expect(find.text('Session Expired (401)'), findsOneWidget);
      expect(find.textContaining('Session Expired'), findsOneWidget);
    });
  });
}

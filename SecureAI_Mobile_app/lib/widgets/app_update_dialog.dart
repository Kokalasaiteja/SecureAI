import 'dart:ui';
import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:url_launcher/url_launcher.dart';
import '../config/app_version.dart';
import '../main.dart';
import '../services/api_service.dart';
import '../theme/app_theme.dart';

class _AppUpdateLifecycleObserver with WidgetsBindingObserver {
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      AppUpdateChecker.checkOnResume();
    }
  }
}

class AppUpdateChecker {
  static bool _checkedThisSession = false;
  static bool _dialogVisible = false;
  static bool _observerRegistered = false;
  static DateTime? _lastCheckAt;

  static void _ensureObserver() {
    if (_observerRegistered) return;
    _observerRegistered = true;
    WidgetsBinding.instance.addObserver(_AppUpdateLifecycleObserver());
  }

  static void checkOnceAfterFrame(BuildContext context) {
    _ensureObserver();
    if (_checkedThisSession) return;
    _checkedThisSession = true;
    _lastCheckAt = DateTime.now();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final target = rootNavigatorKey.currentContext ?? (context.mounted ? context : null);
      if (target != null && target.mounted) {
        checkAndPrompt(target, manual: false);
      }
    });
  }

  static void checkOnResume() {
    final now = DateTime.now();
    if (_lastCheckAt != null && now.difference(_lastCheckAt!) < const Duration(minutes: 2)) {
      return;
    }
    final target = rootNavigatorKey.currentContext;
    if (target == null || !target.mounted || _dialogVisible) return;
    _lastCheckAt = now;
    checkAndPrompt(target, manual: false);
  }

  static BuildContext? _resolveDialogContext() {
    final rootCtx = rootNavigatorKey.currentContext;
    if (rootCtx != null && rootCtx.mounted) return rootCtx;
    return null;
  }

  static Future<void> checkAndPrompt(BuildContext context, {bool manual = false}) async {
    _ensureObserver();
    if (_dialogVisible) return;

    BuildContext? hostContext = _resolveDialogContext() ?? (context.mounted ? context : null);
    if (hostContext == null) return;

    bool loadingOpen = false;
    if (manual) {
      loadingOpen = true;
      showDialog<void>(
        context: hostContext,
        barrierDismissible: false,
        builder: (ctx) => const _CheckingUpdateDialog(),
      ).whenComplete(() {
        loadingOpen = false;
      });
    }

    Map<String, dynamic> info;
    try {
      info = await ApiService.checkAppUpdate();
      _lastCheckAt = DateTime.now();
    } finally {
      if (loadingOpen) {
        rootNavigatorKey.currentState?.maybePop();
        loadingOpen = false;
      }
    }

    hostContext = _resolveDialogContext();
    if (hostContext == null || !hostContext.mounted) return;

    if (info['success'] != true) {
      if (manual) {
        _dialogVisible = true;
        try {
          await showDialog<void>(
            context: hostContext,
            barrierDismissible: true,
            builder: (ctx) => _UpdateStatusDialog(
              icon: Icons.cloud_off_rounded,
              accentColor: const Color(0xFFF59E0B),
              title: "Unable to Check Updates",
              message: "Could not reach SecureAI update servers right now. Please verify your internet connection and try again.",
              currentVersion: "${AppVersionConfig.displayVersion} (Build ${AppVersionConfig.buildNumber})",
              onRetry: () {
                Navigator.of(ctx).pop();
                final retryCtx = _resolveDialogContext();
                if (retryCtx != null) {
                  checkAndPrompt(retryCtx, manual: true);
                }
              },
            ),
          );
        } finally {
          _dialogVisible = false;
        }
      }
      return;
    }

    if (info['has_update'] != true) {
      if (manual) {
        final latestDisplay = info['version_display']?.toString().trim() ?? AppVersionConfig.displayVersion;
        final remoteBuild = (info['latest_build_number'] as int?) ?? AppVersionConfig.buildNumber;
        _dialogVisible = true;
        try {
          await showDialog<void>(
            context: hostContext,
            barrierDismissible: true,
            builder: (ctx) => _UpdateStatusDialog(
              icon: Icons.verified_rounded,
              accentColor: AppTheme.accentTeal,
              title: "You're Up to Date",
              message: "No newer updates are available. You are running the latest published version of SecureAI ($latestDisplay • Build $remoteBuild).",
              currentVersion: "${AppVersionConfig.displayVersion} (Build ${AppVersionConfig.buildNumber})",
            ),
          );
        } finally {
          _dialogVisible = false;
        }
      }
      return;
    }

    final int remoteBuild = (info['latest_build_number'] as int?) ?? 0;
    if (!manual && remoteBuild > 0) {
      final prefs = await SharedPreferences.getInstance();
      final dismissed = prefs.getInt('dismissed_update_build') ?? 0;
      if (dismissed == remoteBuild) return;
    }

    hostContext = _resolveDialogContext();
    if (hostContext == null || !hostContext.mounted) return;
    _dialogVisible = true;
    try {
      await showDialog<void>(
        context: hostContext,
        barrierDismissible: true,
        builder: (ctx) => _AppUpdateDialog(info: info),
      );
    } finally {
      _dialogVisible = false;
    }
  }
}

class _CheckingUpdateDialog extends StatelessWidget {
  const _CheckingUpdateDialog();

  @override
  Widget build(BuildContext context) {
    return BackdropFilter(
      filter: ImageFilter.blur(sigmaX: 10, sigmaY: 10),
      child: Dialog(
        backgroundColor: Colors.transparent,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 22),
          decoration: BoxDecoration(
            color: const Color(0xF00F172A),
            borderRadius: BorderRadius.circular(20),
            border: Border.all(color: AppTheme.accentTeal.withValues(alpha: 0.4), width: 1.3),
          ),
          child: const Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              SizedBox(
                width: 24,
                height: 24,
                child: CircularProgressIndicator(color: AppTheme.accentTeal, strokeWidth: 2.5),
              ),
              SizedBox(width: 16),
              Expanded(
                child: Text(
                  "Checking for SecureAI updates...",
                  style: TextStyle(color: Colors.white, fontSize: 14, fontWeight: FontWeight.w600),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _UpdateStatusDialog extends StatelessWidget {
  final IconData icon;
  final Color accentColor;
  final String title;
  final String message;
  final String currentVersion;
  final VoidCallback? onRetry;

  const _UpdateStatusDialog({
    required this.icon,
    required this.accentColor,
    required this.title,
    required this.message,
    required this.currentVersion,
    this.onRetry,
  });

  @override
  Widget build(BuildContext context) {
    return BackdropFilter(
      filter: ImageFilter.blur(sigmaX: 12, sigmaY: 12),
      child: Dialog(
        backgroundColor: Colors.transparent,
        insetPadding: const EdgeInsets.symmetric(horizontal: 22, vertical: 24),
        child: Container(
          padding: const EdgeInsets.all(22),
          decoration: BoxDecoration(
            color: const Color(0xF00F172A),
            borderRadius: BorderRadius.circular(22),
            border: Border.all(color: accentColor.withValues(alpha: 0.45), width: 1.4),
            boxShadow: [
              BoxShadow(
                color: Colors.black.withValues(alpha: 0.5),
                blurRadius: 28,
                offset: const Offset(0, 10),
              ),
              BoxShadow(
                color: accentColor.withValues(alpha: 0.16),
                blurRadius: 24,
                spreadRadius: -4,
              ),
            ],
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 56,
                height: 56,
                decoration: BoxDecoration(
                  color: accentColor.withValues(alpha: 0.16),
                  shape: BoxShape.circle,
                  border: Border.all(color: accentColor.withValues(alpha: 0.55), width: 1.5),
                ),
                child: Icon(icon, color: accentColor, size: 28),
              ),
              const SizedBox(height: 14),
              Text(
                title,
                textAlign: TextAlign.center,
                style: const TextStyle(color: Colors.white, fontSize: 19, fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 8),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                decoration: BoxDecoration(
                  color: Colors.white.withValues(alpha: 0.06),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: Colors.white.withValues(alpha: 0.12)),
                ),
                child: Text(
                  "Installed: $currentVersion",
                  style: TextStyle(color: accentColor, fontSize: 12, fontWeight: FontWeight.w600),
                ),
              ),
              const SizedBox(height: 12),
              Text(
                message,
                textAlign: TextAlign.center,
                style: const TextStyle(color: Color(0xFFD1D5DB), fontSize: 13, height: 1.45),
              ),
              const SizedBox(height: 18),
              if (onRetry != null) ...[
                SizedBox(
                  width: double.infinity,
                  child: ElevatedButton.icon(
                    onPressed: onRetry,
                    icon: const Icon(Icons.refresh_rounded, size: 18),
                    label: const Text("Try Again", style: TextStyle(fontWeight: FontWeight.bold)),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: accentColor,
                      foregroundColor: Colors.black,
                      padding: const EdgeInsets.symmetric(vertical: 12),
                      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                    ),
                  ),
                ),
                const SizedBox(height: 8),
              ],
              SizedBox(
                width: double.infinity,
                child: TextButton(
                  onPressed: () => Navigator.of(context).pop(),
                  style: TextButton.styleFrom(
                    backgroundColor: onRetry == null ? const Color(0xFF0D9488) : Colors.white.withValues(alpha: 0.06),
                    foregroundColor: Colors.white,
                    padding: const EdgeInsets.symmetric(vertical: 12),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                  ),
                  child: Text(
                    onRetry == null ? "OK" : "Close",
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _AppUpdateDialog extends StatelessWidget {
  final Map<String, dynamic> info;

  const _AppUpdateDialog({required this.info});

  Future<void> _launchApkDownload(BuildContext context, String urlStr) async {
    final uri = Uri.tryParse(urlStr);
    if (uri == null) return;
    final launched = await launchUrl(uri, mode: LaunchMode.externalApplication);
    if (!launched && context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Could not open download link. Visit secureai-7wgj.onrender.com to download the APK.'),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final rawDisplay = info['version_display']?.toString().trim() ?? 'New Release';
    final versionDisplay = rawDisplay.startsWith('v') || rawDisplay == 'New Release' ? rawDisplay : 'v$rawDisplay';
    final remoteBuild = (info['latest_build_number'] as int?) ?? 0;
    final arm64Url = info['arm64_apk_url']?.toString() ?? '';
    final universalUrl = info['universal_apk_url']?.toString() ?? '';
    final arm64Size = info['arm64_size']?.toString() ?? '';
    final universalSize = info['universal_size']?.toString() ?? '';
    final notes = info['release_notes']?.toString() ?? 'New features and security updates are ready.';

    return BackdropFilter(
      filter: ImageFilter.blur(sigmaX: 12, sigmaY: 12),
      child: Dialog(
        backgroundColor: Colors.transparent,
        insetPadding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
        child: Container(
          padding: const EdgeInsets.all(22),
          decoration: BoxDecoration(
            color: const Color(0xF00F172A),
            borderRadius: BorderRadius.circular(22),
            border: Border.all(
              color: AppTheme.accentTeal.withValues(alpha: 0.45),
              width: 1.4,
            ),
            boxShadow: [
              BoxShadow(
                color: Colors.black.withValues(alpha: 0.5),
                blurRadius: 28,
                offset: const Offset(0, 10),
              ),
              BoxShadow(
                color: AppTheme.accentTeal.withValues(alpha: 0.18),
                blurRadius: 26,
                spreadRadius: -4,
              ),
            ],
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 56,
                height: 56,
                decoration: BoxDecoration(
                  color: AppTheme.accentTeal.withValues(alpha: 0.16),
                  shape: BoxShape.circle,
                  border: Border.all(color: AppTheme.accentTeal.withValues(alpha: 0.55), width: 1.5),
                ),
                child: const Icon(Icons.system_update_rounded, color: AppTheme.accentTeal, size: 28),
              ),
              const SizedBox(height: 14),
              const Text(
                "App Update Available",
                textAlign: TextAlign.center,
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 19,
                  fontWeight: FontWeight.bold,
                ),
              ),
              const SizedBox(height: 8),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                decoration: BoxDecoration(
                  color: Colors.white.withValues(alpha: 0.06),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: Colors.white.withValues(alpha: 0.12)),
                ),
                child: Text(
                  "${AppVersionConfig.displayVersion}  ->  $versionDisplay",
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    color: Color(0xFF5EEAD4),
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Text(
                notes,
                textAlign: TextAlign.center,
                style: const TextStyle(
                  color: Color(0xFFD1D5DB),
                  fontSize: 13,
                  height: 1.45,
                ),
              ),
              const SizedBox(height: 18),
              SizedBox(
                width: double.infinity,
                child: ElevatedButton.icon(
                  onPressed: () async {
                    Navigator.of(context).pop();
                    await _launchApkDownload(context, arm64Url.isNotEmpty ? arm64Url : universalUrl);
                  },
                  icon: const Icon(Icons.download_rounded, size: 19),
                  label: Text(
                    arm64Size.isNotEmpty
                        ? "Download & Update APK ($arm64Size)"
                        : "Download & Update APK",
                    style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13.5),
                  ),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: const Color(0xFF0D9488),
                    foregroundColor: Colors.white,
                    padding: const EdgeInsets.symmetric(vertical: 13, horizontal: 14),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                  ),
                ),
              ),
              if (universalUrl.isNotEmpty && universalUrl != arm64Url) ...[
                const SizedBox(height: 8),
                TextButton(
                  onPressed: () async {
                    Navigator.of(context).pop();
                    await _launchApkDownload(context, universalUrl);
                  },
                  child: Text(
                    universalSize.isNotEmpty
                        ? "Use Universal APK ($universalSize) instead"
                        : "Use Universal APK instead",
                    style: const TextStyle(color: Color(0xFF93C5FD), fontSize: 12),
                  ),
                ),
              ],
              const SizedBox(height: 4),
              TextButton(
                onPressed: () async {
                  if (remoteBuild > 0) {
                    final prefs = await SharedPreferences.getInstance();
                    await prefs.setInt('dismissed_update_build', remoteBuild);
                  }
                  if (context.mounted) Navigator.of(context).pop();
                },
                child: const Text(
                  "Remind Me Next Release",
                  style: TextStyle(color: Color(0xFF9CA3AF), fontSize: 12.5),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

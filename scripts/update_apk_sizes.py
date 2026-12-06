import json
import os
import re
import sys


INITIAL_RELEASE_BUILD = 28


def _parse_semver(ver_str):
    m = re.match(r'^v?(\d+)\.(\d+)\.(\d+)', (ver_str or '').strip())
    if not m:
        return (1, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def step_version(ver_str, bump_type='patch'):
    """
    Advances semantic version strictly according to SemVer (MAJOR.MINOR.PATCH):
    - patch: backward-compatible bug fixes (1.0.0 -> 1.0.1 -> ... -> 1.0.9 -> 1.0.10)
    - minor: backward-compatible features added, resets patch to 0 (1.0.x -> 1.1.0, 1.9.x -> 1.10.0)
    - major: incompatible / major changes, resets minor and patch to 0 (1.x.y -> 2.0.0)
    """
    major, minor, patch = _parse_semver(ver_str)
    bump = (bump_type or 'patch').strip().lower()
    if bump == 'major':
        return f"{major + 1}.0.0"
    if bump == 'minor':
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def detect_bump_type(commit_message=None, release_type=None):
    """
    Determines strict SemVer bump type ('major', 'minor', or 'patch') from an
    explicit release_type selector or Conventional Commit / tag markers.
    """
    explicit = (release_type if release_type is not None else os.environ.get('RELEASE_TYPE', '')).strip().lower()
    if explicit in ('major', 'minor', 'patch'):
        return explicit

    msg = (commit_message if commit_message is not None else os.environ.get('COMMIT_MESSAGE', '')).strip()
    if not msg:
        return 'patch'

    if (
        re.search(r'\bBREAKING[ -]CHANGE\s*:', msg, re.IGNORECASE)
        or re.search(r'\[major\]|#major', msg, re.IGNORECASE)
        or re.match(r'^[a-zA-Z]+(?:\([^)]+\))?!:', msg)
    ):
        return 'major'

    if (
        re.search(r'\[minor\]|#minor', msg, re.IGNORECASE)
        or re.match(r'^feat(?:\([^)]+\))?:', msg, re.IGNORECASE)
    ):
        return 'minor'

    return 'patch'


def _read_pubspec_version(base_dir):
    pubspec_path = os.path.join(base_dir, 'SecureAI_Mobile_app', 'pubspec.yaml')
    version_name = '1.0.0'
    build_number = INITIAL_RELEASE_BUILD
    if os.path.exists(pubspec_path):
        with open(pubspec_path, 'r', encoding='utf-8') as f:
            for line in f:
                m = re.match(r'^\s*version:\s*([0-9]+\.[0-9]+\.[0-9]+)(?:\+([0-9]+))?', line)
                if m:
                    version_name = m.group(1)
                    if m.group(2):
                        build_number = int(m.group(2))
                    break
    return version_name, build_number


def resolve_release_version(base_dir, run_number=None, release_type=None, commit_message=None):
    """
    Determines the exact (version_name, build_number) strictly per SemVer 1.0.0:
    - Baseline major release (run_number <= 28) starts at 1.0.0:
      1 (Major): First major release and baseline for backward compatibility
      0 (Minor): Zero added backward-compatible features on top of 1.0.0
      0 (Patch): Zero backward-compatible bug fixes on top of 1.0.0
    - Subsequent builds advance strictly according to change scope:
      patch (default bug fix) -> Z+1, minor (feature) -> Y+1.0, major (breaking) -> X+1.0.0.
    - Respects manual bumps in pubspec.yaml if strictly greater than the stepped version.
    """
    pub_ver, pub_build = _read_pubspec_version(base_dir)
    manifest_path = os.path.join(base_dir, 'SecureAI_Web', 'media', 'app_version.json')

    current_build = run_number if run_number is not None else pub_build
    env_build = os.environ.get('APK_BUILD_NUMBER', '').strip()
    if run_number is None and env_build.isdigit():
        current_build = int(env_build)

    env_ver = os.environ.get('APK_VERSION_NAME', '').strip()
    if env_ver:
        return env_ver.lstrip('v'), current_build

    if current_build <= INITIAL_RELEASE_BUILD:
        return pub_ver, current_build

    prev_ver = None
    prev_build = 0
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path, 'r', encoding='utf-8') as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                prev_ver = loaded.get('latest_version')
                prev_build = int(loaded.get('latest_build_number') or 0)
        except Exception:
            prev_ver = None
            prev_build = 0

    if prev_ver and prev_build >= INITIAL_RELEASE_BUILD and current_build > prev_build:
        bump = detect_bump_type(commit_message=commit_message, release_type=release_type)
        stepped = step_version(prev_ver, bump_type=bump)
        final_tuple = max(_parse_semver(stepped), _parse_semver(pub_ver))
        return f"{final_tuple[0]}.{final_tuple[1]}.{final_tuple[2]}", current_build

    return pub_ver, current_build


def get_apk_sizes():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    media_dir = os.path.join(base_dir, 'SecureAI_Web', 'media')

    apks = {
        'universal': 'app-release.apk',
        'arm64': 'app-arm64-v8a-release.apk',
        'arm32': 'app-armeabi-v7a-release.apk',
        'x86_64': 'app-x86_64-release.apk',
    }

    sizes = {}
    for key, filename in apks.items():
        path = os.path.join(media_dir, filename)
        if os.path.exists(path):
            size_mb = os.path.getsize(path) / 1000000.0  # Decimal MB standard
            sizes[key] = f"{size_mb:.1f} MB"
        else:
            sizes[key] = None
    return sizes


def update_files():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sizes = get_apk_sizes()
    print(f"Calculated APK sizes: {sizes}")

    if not sizes['universal']:
        print("APKs not found in media, skipping.")
        return

    # 1. Update root README.md
    readme_path = os.path.join(base_dir, 'README.md')
    if os.path.exists(readme_path):
        with open(readme_path, 'r', encoding='utf-8') as f:
            content = f.read()

        content = re.sub(r'app-release\.apk`\)\s*\|\s*Local:[^)]+\)\s*\*\([^)]+\*', f"app-release.apk`](https://secureai-7wgj.onrender.com/media/app-release.apk) | Local: [`SecureAI_Web/media/app-release.apk`](./SecureAI_Web/media/app-release.apk) *({sizes['universal']} - All ABIs*", content)
        content = re.sub(r'app-arm64-v8a-release\.apk`\)\s*\|\s*Local:[^)]+\)\s*\*\([^)]+\*', f"app-arm64-v8a-release.apk`](https://secureai-7wgj.onrender.com/media/app-arm64-v8a-release.apk) | Local: [`SecureAI_Web/media/app-arm64-v8a-release.apk`](./SecureAI_Web/media/app-arm64-v8a-release.apk) *({sizes['arm64']} - 64-bit ARM smartphones*", content)
        content = re.sub(r'app-armeabi-v7a-release\.apk`\)\s*\|\s*Local:[^)]+\)\s*\*\([^)]+\*', f"app-armeabi-v7a-release.apk`](https://secureai-7wgj.onrender.com/media/app-armeabi-v7a-release.apk) | Local: [`SecureAI_Web/media/app-armeabi-v7a-release.apk`](./SecureAI_Web/media/app-armeabi-v7a-release.apk) *({sizes['arm32']} - 32-bit ARM smartphones*", content)
        content = re.sub(r'app-x86_64-release\.apk`\)\s*\|\s*Local:[^)]+\)\s*\*\([^)]+\*', f"app-x86_64-release.apk`](https://secureai-7wgj.onrender.com/media/app-x86_64-release.apk) | Local: [`SecureAI_Web/media/app-x86_64-release.apk`](./SecureAI_Web/media/app-x86_64-release.apk) *({sizes['x86_64']} - Android Studio emulators*", content)

        content = re.sub(r'\|\s*\*\*`app-release\.apk`\*\*\s*\*\(Universal Build\)\*\s*\|\s*\*\*~?[0-9.]+\s*MB\*\*', f"| **`app-release.apk`** *(Universal Build)* | **~{sizes['universal']}**", content)
        content = re.sub(r'\|\s*\*\*`app-arm64-v8a-release\.apk`\*\*\s*\*\(Targeted Build\)\*\s*\|\s*\*\*~?[0-9.]+\s*MB\*\*', f"| **`app-arm64-v8a-release.apk`** *(Targeted Build)* | **~{sizes['arm64']}**", content)
        content = re.sub(r'\|\s*\*\*`app-armeabi-v7a-release\.apk`\*\*\s*\*\(Targeted Build\)\*\s*\|\s*\*\*~?[0-9.]+\s*MB\*\*', f"| **`app-armeabi-v7a-release.apk`** *(Targeted Build)* | **~{sizes['arm32']}**", content)
        content = re.sub(r'\|\s*\*\*`app-x86_64-release\.apk`\*\*\s*\*\(Emulator Build\)\*\s*\|\s*\*\*~?[0-9.]+\s*MB\*\*', f"| **`app-x86_64-release.apk`** *(Emulator Build)* | **~{sizes['x86_64']}**", content)

        content = re.sub(r'app-arm64-v8a-release\.apk\s*#\s*64-bit optimized APK build \([0-9.]+\s*MB\)', f"app-arm64-v8a-release.apk # 64-bit optimized APK build ({sizes['arm64']})", content)
        content = re.sub(r'app-armeabi-v7a-release\.apk\s*#\s*32-bit legacy APK build \([0-9.]+\s*MB\)', f"app-armeabi-v7a-release.apk # 32-bit legacy APK build ({sizes['arm32']})", content)
        content = re.sub(r'app-x86_64-release\.apk\s*#\s*Emulator APK build \([0-9.]+\s*MB\)', f"app-x86_64-release.apk    # Emulator APK build ({sizes['x86_64']})", content)
        content = re.sub(r'app-release\.apk\s*#\s*Universal all-device APK build \([0-9.]+\s*MB\)', f"app-release.apk           # Universal all-device APK build ({sizes['universal']})", content)

        with open(readme_path, 'w', encoding='utf-8') as f:
            f.write(content)
        print("Updated root README.md successfully.")

    # 2. Update modal template
    modal_path = os.path.join(base_dir, 'SecureAI_Web', 'templates', 'apk_download_modal.html')
    if os.path.exists(modal_path):
        with open(modal_path, 'r', encoding='utf-8') as f:
            modal_content = f.read()

        modal_content = re.sub(r'border-indigo-400/40">[^<]+</span>', f'border-indigo-400/40">{sizes["arm64"]}</span>', modal_content)
        modal_content = re.sub(r'border-teal-500/30">[^<]+</span>', f'border-teal-500/30">{sizes["universal"]}</span>', modal_content)
        modal_content = re.sub(r'border-pink-500/30">[^<]+</span>', f'border-pink-500/30">{sizes["arm32"]}</span>', modal_content)
        modal_content = re.sub(r'border-cyan-500/30">[^<]+</span>', f'border-cyan-500/30">{sizes["x86_64"]}</span>', modal_content)

        with open(modal_path, 'w', encoding='utf-8') as f:
            f.write(modal_content)
        print("Updated apk_download_modal.html successfully.")

    # 3. Update SecureAI_Web/media/app_version.json for mobile in-app update notifications
    version_name, build_number = resolve_release_version(base_dir)
    release_notes = os.environ.get(
        'APK_RELEASE_NOTES',
        'Improved QR detection (including Paytm/UPI), password analyzer accuracy, detailed threat explanations, and stability fixes.',
    ).strip()
    version_manifest_path = os.path.join(base_dir, 'SecureAI_Web', 'media', 'app_version.json')
    manifest = {
        'latest_version': version_name,
        'latest_build_number': build_number,
        'version_display': f'v{version_name}',
        'arm64_apk_url': 'https://secureai-7wgj.onrender.com/media/app-arm64-v8a-release.apk',
        'universal_apk_url': 'https://secureai-7wgj.onrender.com/media/app-release.apk',
        'armeabi_apk_url': 'https://secureai-7wgj.onrender.com/media/app-armeabi-v7a-release.apk',
        'arm64_size': sizes.get('arm64') or '',
        'universal_size': sizes.get('universal') or '',
        'armeabi_size': sizes.get('arm32') or '',
        'release_notes': release_notes,
    }
    with open(version_manifest_path, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2)
    print(f"Updated app_version.json successfully: {manifest['version_display']} (build {build_number})")


if __name__ == '__main__':
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if '--resolve-version' in sys.argv:
        run_arg = os.environ.get('GITHUB_RUN_NUMBER', '').strip()
        run_num = int(run_arg) if run_arg.isdigit() else None
        ver, bld = resolve_release_version(base_dir, run_number=run_num)
        print(f"version_name={ver}")
        print(f"build_number={bld}")
    else:
        update_files()

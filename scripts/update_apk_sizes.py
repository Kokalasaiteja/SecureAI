import json
import os
import re


def _read_pubspec_version(base_dir):
    pubspec_path = os.path.join(base_dir, 'SecureAI_Mobile_app', 'pubspec.yaml')
    version_name = '1.1.0'
    build_number = 25
    if os.path.exists(pubspec_path):
        with open(pubspec_path, 'r', encoding='utf-8') as f:
            for line in f:
                m = re.match(r'^\s*version:\s*([0-9]+\.[0-9]+\.[0-9]+)(?:\+([0-9]+))?', line)
                if m:
                    version_name = m.group(1)
                    if m.group(2):
                        build_number = int(m.group(2))
                    break
    env_build = os.environ.get('APK_BUILD_NUMBER', '').strip()
    if env_build.isdigit():
        build_number = int(env_build)
    env_ver = os.environ.get('APK_VERSION_NAME', '').strip()
    if env_ver:
        version_name = env_ver
    return version_name, build_number


def get_apk_sizes():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    media_dir = os.path.join(base_dir, 'SecureAI_Web', 'media')
    
    apks = {
        'universal': 'app-release.apk',
        'arm64': 'app-arm64-v8a-release.apk',
        'arm32': 'app-armeabi-v7a-release.apk',
        'x86_64': 'app-x86_64-release.apk'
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
            
        # Replace sizes in table and lists
        content = re.sub(r'app-release\.apk`\)\s*\|\s*Local:[^)]+\)\s*\*\([^)]+\*', f"app-release.apk`](https://secureai-7wgj.onrender.com/media/app-release.apk) | Local: [`SecureAI_Web/media/app-release.apk`](./SecureAI_Web/media/app-release.apk) *({sizes['universal']} - All ABIs*", content)
        content = re.sub(r'app-arm64-v8a-release\.apk`\)\s*\|\s*Local:[^)]+\)\s*\*\([^)]+\*', f"app-arm64-v8a-release.apk`](https://secureai-7wgj.onrender.com/media/app-arm64-v8a-release.apk) | Local: [`SecureAI_Web/media/app-arm64-v8a-release.apk`](./SecureAI_Web/media/app-arm64-v8a-release.apk) *({sizes['arm64']} - 64-bit ARM smartphones*", content)
        content = re.sub(r'app-armeabi-v7a-release\.apk`\)\s*\|\s*Local:[^)]+\)\s*\*\([^)]+\*', f"app-armeabi-v7a-release.apk`](https://secureai-7wgj.onrender.com/media/app-armeabi-v7a-release.apk) | Local: [`SecureAI_Web/media/app-armeabi-v7a-release.apk`](./SecureAI_Web/media/app-armeabi-v7a-release.apk) *({sizes['arm32']} - 32-bit ARM smartphones*", content)
        content = re.sub(r'app-x86_64-release\.apk`\)\s*\|\s*Local:[^)]+\)\s*\*\([^)]+\*', f"app-x86_64-release.apk`](https://secureai-7wgj.onrender.com/media/app-x86_64-release.apk) | Local: [`SecureAI_Web/media/app-x86_64-release.apk`](./SecureAI_Web/media/app-x86_64-release.apk) *({sizes['x86_64']} - Android Studio emulators*", content)

        # Table rows
        content = re.sub(r'\|\s*\*\*`app-release\.apk`\*\*\s*\*\(Universal Build\)\*\s*\|\s*\*\*~?[0-9.]+\s*MB\*\*', f"| **`app-release.apk`** *(Universal Build)* | **~{sizes['universal']}**", content)
        content = re.sub(r'\|\s*\*\*`app-arm64-v8a-release\.apk`\*\*\s*\*\(Targeted Build\)\*\s*\|\s*\*\*~?[0-9.]+\s*MB\*\*', f"| **`app-arm64-v8a-release.apk`** *(Targeted Build)* | **~{sizes['arm64']}**", content)
        content = re.sub(r'\|\s*\*\*`app-armeabi-v7a-release\.apk`\*\*\s*\*\(Targeted Build\)\*\s*\|\s*\*\*~?[0-9.]+\s*MB\*\*', f"| **`app-armeabi-v7a-release.apk`** *(Targeted Build)* | **~{sizes['arm32']}**", content)
        content = re.sub(r'\|\s*\*\*`app-x86_64-release\.apk`\*\*\s*\*\(Emulator Build\)\*\s*\|\s*\*\*~?[0-9.]+\s*MB\*\*', f"| **`app-x86_64-release.apk`** *(Emulator Build)* | **~{sizes['x86_64']}**", content)
        
        # Directory tree comments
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

        # Update size badges
        modal_content = re.sub(r'border-indigo-400/40">[^<]+</span>', f'border-indigo-400/40">{sizes["arm64"]}</span>', modal_content)
        modal_content = re.sub(r'border-teal-500/30">[^<]+</span>', f'border-teal-500/30">{sizes["universal"]}</span>', modal_content)
        modal_content = re.sub(r'border-pink-500/30">[^<]+</span>', f'border-pink-500/30">{sizes["arm32"]}</span>', modal_content)
        modal_content = re.sub(r'border-cyan-500/30">[^<]+</span>', f'border-cyan-500/30">{sizes["x86_64"]}</span>', modal_content)

        with open(modal_path, 'w', encoding='utf-8') as f:
            f.write(modal_content)
        print("Updated apk_download_modal.html successfully.")

    # 3. Update SecureAI_Web/media/app_version.json for mobile in-app update notifications
    version_name, build_number = _read_pubspec_version(base_dir)
    release_notes = os.environ.get(
        'APK_RELEASE_NOTES',
        'Improved QR detection (including Paytm/UPI), password analyzer accuracy, detailed threat explanations, and stability fixes.',
    ).strip()
    version_manifest_path = os.path.join(base_dir, 'SecureAI_Web', 'media', 'app_version.json')
    manifest = {
        'latest_version': version_name,
        'latest_build_number': build_number,
        'version_display': f'{version_name} (Build {build_number})',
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
    print(f"Updated app_version.json successfully: {manifest['version_display']}")

if __name__ == '__main__':
    update_files()


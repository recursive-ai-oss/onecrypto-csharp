#!/usr/bin/env bash
# Finds or installs an Android SDK with what the Android smoke app needs: platform-tools, an API 35 platform, build-tools, the
# emulator and an x86_64 system image. Prints the SDK directory on the last line of standard output.
#
#   tools/fetch-android-sdk.sh [destination]
#
# An existing SDK (ANDROID_HOME, ANDROID_SDK_ROOT or ~/android-sdk) that already has the components is used as it is, read-only.
# Otherwise the command-line tools are downloaded from dl.google.com into the destination (default ~/onecrypto/android-sdk or
# $PWD/.cache/android-sdk) and sdkmanager installs the rest. sdkmanager asks to accept the Android SDK licences; this script
# answers yes to exactly those prompts, so running it means you accept them: https://developer.android.com/studio/terms
# Needs a JDK 17 or newer on PATH (JAVA_HOME). Nothing is installed system-wide.
set -euo pipefail

API=35
BUILD_TOOLS=35.0.0
IMAGE="system-images;android-$API;google_apis;x86_64"
CMDLINE_ZIP=commandlinetools-linux-11076708_latest.zip
CMDLINE_SHA256=2d2d50857e4eb553af5a6dc3ad507a17adf43d115264b1afc116f95c92e5e258

have() {
  [ -d "$1/platform-tools" ] && [ -d "$1/platforms/android-$API" ] && [ -d "$1/build-tools/$BUILD_TOOLS" ] && [ -d "$1/emulator" ] \
    && { [ -d "$1/system-images/android-$API/google_apis/x86_64" ] || [ -d "$1/system-images/android-$API/google_apis_playstore/x86_64" ]; }
}

for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/android-sdk"; do
  if [ -n "$d" ] && have "$d"; then echo "$d"; exit 0; fi
done

dest="${1:-}"
if [ -z "$dest" ]; then
  if [ -d "$HOME/onecrypto" ]; then dest="$HOME/onecrypto/android-sdk"; else dest="$PWD/.cache/android-sdk"; fi
fi
mkdir -p "$dest/cmdline-tools"
if [ ! -x "$dest/cmdline-tools/latest/bin/sdkmanager" ]; then
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/cl.zip" "https://dl.google.com/android/repository/$CMDLINE_ZIP"
  echo "$CMDLINE_SHA256  $tmp/cl.zip" | sha256sum -c - >&2
  unzip -q "$tmp/cl.zip" -d "$tmp"
  rm -rf "$dest/cmdline-tools/latest"
  mv "$tmp/cmdline-tools" "$dest/cmdline-tools/latest"
  rm -rf "$tmp"
fi
sdkmanager="$dest/cmdline-tools/latest/bin/sdkmanager"
# `yes` ends with SIGPIPE when sdkmanager stops reading, which pipefail would report.
set +o pipefail
yes | "$sdkmanager" --sdk_root="$dest" --licenses >&2
set -o pipefail
"$sdkmanager" --sdk_root="$dest" "platform-tools" "platforms;android-$API" "build-tools;$BUILD_TOOLS" "emulator" "$IMAGE" >&2
have "$dest" || { echo "SDK at $dest is missing a component" >&2; exit 1; }
echo "$dest"

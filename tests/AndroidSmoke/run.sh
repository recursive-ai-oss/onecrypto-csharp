#!/usr/bin/env bash
# Builds the Android smoke app trimmed, starts a headless x86_64 emulator, installs the app, runs it and reads its result from logcat.
#
#   tests/AndroidSmoke/run.sh <work dir>
#
# Needs: a full JDK 17 or 21 with `jar` and `keytool` (set JAVA_HOME if the default java is a newer or partial one), /dev/kvm that you can open, curl and unzip. Everything else is fetched into
# <work dir>: the .NET SDK and its android workload, and (unless ANDROID_HOME/~/android-sdk already has them) the Android SDK, whose
# licence prompts tools/fetch-android-sdk.sh answers. The emulator's AVD, adb's key and its server all live under <work dir>, on a
# private adb port, so a shared adb server or an existing emulator is never touched.
#
# Environment: RID=android-x64 (default; the emulator is x86_64), AOT=1 to ask for NativeAOT instead of the trimmed runtime build,
# SMOKE_TIMEOUT=900 seconds to wait for the result.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="$(mkdir -p "${1:?usage: run.sh <work dir>}" && cd "$1" && pwd)"
rid="${RID:-android-x64}"
timeout_s="${SMOKE_TIMEOUT:-900}"
pkg=org.recursiveai.onecrypto.smoke

# --- .NET SDK with the android workload, inside the work dir
export DOTNET_ROOT="$work/dotnet" DOTNET_CLI_HOME="$work/cli-home" NUGET_PACKAGES="$work/nuget" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 MSBUILDDISABLENODEREUSE=1
export PATH="$DOTNET_ROOT:$PATH"
sdk_version="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$repo/global.json" | head -1)"
if [ ! -x "$DOTNET_ROOT/dotnet" ]; then
  curl -fsSL -o "$work/dotnet-install.sh" https://dot.net/v1/dotnet-install.sh
  bash "$work/dotnet-install.sh" --version "$sdk_version" --install-dir "$DOTNET_ROOT" >&2
fi
dotnet workload list 2>/dev/null | grep -q '^android' || dotnet workload install android >&2

# --- Android SDK and a signing key that only exists for this run
sdk="$("$repo/tools/fetch-android-sdk.sh" "$work/android-sdk" | tail -1)"
export ANDROID_HOME="$sdk" ANDROID_SDK_ROOT="$sdk"
ks="$work/smoke.keystore"
[ -f "$ks" ] || keytool -genkeypair -keystore "$ks" -storepass smokepass -keypass smokepass -alias smoke -keyalg RSA -keysize 2048 -validity 3 -dname "CN=smoke" >&2

# --- build
out="$work/publish"
rm -rf "$out"
extra=()
[ "${AOT:-0}" = 1 ] && extra+=(-p:PublishAot=true)
ONECRYPTO_ARTIFACTS="$work/artifacts" dotnet publish "$here/OneCrypto.AndroidSmoke.csproj" -c Release -r "$rid" -v quiet -clp:NoSummary \
  ${JAVA_HOME:+-p:JavaSdkDirectory="$JAVA_HOME"} -p:AndroidSdkDirectory="$sdk" -p:AndroidKeyStore=true -p:AndroidSigningKeyStore="$ks" -p:AndroidSigningKeyAlias=smoke \
  -p:AndroidSigningStorePass=smokepass -p:AndroidSigningKeyPass=smokepass "${extra[@]}" -o "$out" | tee "$work/build.log"
apk="$(ls "$out"/*-Signed.apk 2>/dev/null | head -1 || true)"
[ -n "$apk" ] || { echo "no signed apk in $out" >&2; exit 1; }
echo "BUILD apk=$(basename "$apk") bytes=$(stat -c %s "$apk")"

# --- emulator, on private ports with a private adb key
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm is not usable: the x86_64 emulator needs it" >&2; exit 2; }
export ANDROID_USER_HOME="$work/android-user" ANDROID_AVD_HOME="$work/avd" ANDROID_EMULATOR_HOME="$work/android-user"
export ADB_VENDOR_KEYS="$work/android-user/adbkey" ANDROID_ADB_SERVER_PORT=$((20000 + RANDOM % 20000))
mkdir -p "$ANDROID_USER_HOME" "$ANDROID_AVD_HOME"
unset DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR
adb="$sdk/platform-tools/adb"
port=$((5554 + 2 * (RANDOM % 100)))
serial="emulator-$port"
image="system-images;android-35;google_apis;x86_64"
[ -d "$sdk/system-images/android-35/google_apis/x86_64" ] || image="system-images;android-35;google_apis_playstore;x86_64"
emu_pid=
cleanup() {
  "$adb" -s "$serial" emu kill >/dev/null 2>&1 || true
  [ -n "$emu_pid" ] && kill "$emu_pid" >/dev/null 2>&1 || true
  "$adb" kill-server >/dev/null 2>&1 || true
  rm -rf "$ANDROID_AVD_HOME"
}
trap cleanup EXIT
echo no | "$sdk/cmdline-tools/latest/bin/avdmanager" create avd -n smoke -k "$image" -d pixel_6 --force >&2
"$sdk/emulator/emulator" -avd smoke -port "$port" -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect -memory 3072 \
  > "$work/emulator.log" 2>&1 &
emu_pid=$!
"$adb" -s "$serial" wait-for-device
for _ in $(seq 1 180); do
  [ "$("$adb" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break
  sleep 5
done
[ "$("$adb" -s "$serial" shell getprop sys.boot_completed | tr -d '\r')" = 1 ] || { echo "emulator did not finish booting" >&2; exit 3; }
echo "EMULATOR $("$adb" -s "$serial" shell getprop ro.build.version.release | tr -d '\r') api=$("$adb" -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r') abi=$("$adb" -s "$serial" shell getprop ro.product.cpu.abi | tr -d '\r')"

# --- run
"$adb" -s "$serial" install -r "$apk" >&2
"$adb" -s "$serial" logcat -c
"$adb" -s "$serial" shell monkey -p "$pkg" -c android.intent.category.LAUNCHER 1 >/dev/null
log="$work/smoke.log"
: > "$log"
deadline=$((SECONDS + timeout_s))
while [ $SECONDS -lt $deadline ]; do
  "$adb" -s "$serial" logcat -d -v threadtime OneCrypto:I AndroidRuntime:E "*:S" | sed -e 's/^[0-9-]* [0-9:.]* *[0-9]* *[0-9]* [IEWD] OneCrypto: *//' -e 's/^<blank>$//' > "$log"
  grep -q 'SMOKE-RESULT' "$log" && break
  # the app died without a result
  "$adb" -s "$serial" shell pidof "$pkg" >/dev/null 2>&1 || { sleep 10; grep -q 'SMOKE-RESULT' "$log" && break; grep -q 'FATAL' "$log" && break; }
  sleep 5
done
"$adb" -s "$serial" logcat -d > "$work/logcat-full.log" 2>&1 || true
"$adb" -s "$serial" logcat -d -b crash > "$work/crash.log" 2>&1 || true
grep -E '^(STEP|PLATFORM|SMOKE-RESULT)' "$log" || true
grep -q '^SMOKE-RESULT PASS' "$log" || { echo "smoke did not pass; see $log and $work/crash.log" >&2; exit 1; }
"$repo/tools/check-availability.sh" "$log"

#!/usr/bin/env bash
# Builds the iOS smoke app NativeAOT-compiled for the simulator, boots a simulator, installs and runs the app and reads its console.
#
#   tests/IosSmoke/run.sh <work dir>
#
# Needs macOS on Apple silicon with Xcode (its command-line tools and an iOS simulator runtime) and curl. The .NET SDK and its ios
# workload are fetched into <work dir>. The simulator device is created for this run and deleted at the end.
# Environment: SMOKE_TIMEOUT=900 seconds to wait for the result.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="$(mkdir -p "${1:?usage: run.sh <work dir>}" && cd "$1" && pwd)"
timeout_s="${SMOKE_TIMEOUT:-900}"
bundle=org.recursiveai.onecrypto.smoke

export DOTNET_ROOT="$work/dotnet" DOTNET_CLI_HOME="$work/cli-home" NUGET_PACKAGES="$work/nuget" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 MSBUILDDISABLENODEREUSE=1
export PATH="$DOTNET_ROOT:$PATH"
sdk_version="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$repo/global.json" | head -1)"
if [ ! -x "$DOTNET_ROOT/dotnet" ]; then
  curl -fsSL -o "$work/dotnet-install.sh" https://dot.net/v1/dotnet-install.sh
  bash "$work/dotnet-install.sh" --version "$sdk_version" --install-dir "$DOTNET_ROOT" >&2
fi
# The iOS workload only builds with the Xcode release it was made for, so install the manifest that matches the installed Xcode
# (for Xcode 27.1 the newest 27.1.* manifest) rather than the newest one.
if ! dotnet workload list 2>/dev/null | grep -q '^ios'; then
  xcode="$(xcodebuild -version | sed -n 's/^Xcode \([0-9]*\.[0-9]*\).*/\1/p')"
  manifest="$(curl -fsSL https://api.nuget.org/v3-flatcontainer/microsoft.net.sdk.ios.manifest-10.0.100/index.json | tr -d ' \n' | grep -o "\"$xcode\.[0-9]*\"" | tr -d '"' | tail -1)"
  [ -n "$manifest" ] || { echo "no iOS workload manifest for Xcode $xcode" >&2; exit 2; }
  echo "{\"microsoft.net.sdk.ios\": \"$manifest/10.0.100\"}" > "$work/rollback.json"
  dotnet workload install ios --from-rollback-file "$work/rollback.json" >&2
fi

echo "XCODE $(xcodebuild -version 2>&1 | tr '\n' ' ')"
rm -rf "$work/artifacts" "$work/smoke.log"
ONECRYPTO_ARTIFACTS="$work/artifacts" dotnet build "$here/OneCrypto.IosSmoke.csproj" -c Release -r iossimulator-arm64 -v quiet -clp:NoSummary \
  | tee "$work/build.log"
app="$(find "$work/artifacts" -name '*.app' -type d -path "$work/artifacts/bin/*iossimulator*" | head -1)"
[ -n "$app" ] || { echo "no .app under $work/artifacts" >&2; exit 1; }
echo "BUILD app=$app size=$(du -sk "$app" | cut -f1)KB"

# The NativeAOT compile for a real device (it cannot run here; the simulator takes the trimmed Mono runtime). DEVICE_AOT=1 to include it.
if [ "${DEVICE_AOT:-0}" = 1 ]; then
  ONECRYPTO_ARTIFACTS="$work/artifacts-device" dotnet build "$here/OneCrypto.IosSmoke.csproj" -c Release -r ios-arm64 -p:EnableCodeSigning=false -p:BuildIpa=false -v quiet -clp:NoSummary \
    | tee "$work/build-device.log"
  echo "DEVICE-AOT built, warnings: $(grep -c ': warning ' "$work/build-device.log" || true)"
fi

# A fresh iPhone on the newest installed iOS runtime that accepts one.
devtype=com.apple.CoreSimulator.SimDeviceType.iPhone-17
udid=
for runtime in $(xcrun simctl list runtimes available | sed -n 's/.*\(com\.apple\.CoreSimulator\.SimRuntime\.iOS-[0-9-]*\).*/\1/p' | sort -r); do
  udid="$(xcrun simctl create onecrypto-smoke "$devtype" "$runtime" 2>/dev/null)" && break || udid=
done
[ -n "$udid" ] || { echo "no installed iOS simulator runtime accepts $devtype" >&2; exit 2; }
cleanup() { xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true; xcrun simctl delete "$udid" >/dev/null 2>&1 || true; }
trap cleanup EXIT
xcrun simctl boot "$udid"
xcrun simctl bootstatus "$udid" -b >/dev/null
echo "SIMULATOR $runtime $devtype"
xcrun simctl install "$udid" "$app"
log="$work/smoke.log"
xcrun simctl launch --console --terminate-running-process "$udid" "$bundle" > "$work/launch.log" 2>&1 &
launch_pid=$!
sleep 5
container="$(xcrun simctl get_app_container "$udid" "$bundle" data)"
deadline=$((SECONDS + timeout_s))
while [ $SECONDS -lt $deadline ]; do
  grep -qs '^SMOKE-RESULT' "$container/Documents/smoke.log" && break
  sleep 5
done
if ! grep -qs '^SMOKE-RESULT' "$container/Documents/smoke.log"; then
  # Still running after the timeout: record whether it is busy and where.
  pid="$(pgrep -f "/OneCrypto.IosSmoke.app/OneCrypto.IosSmoke" | head -1 || true)"
  if [ -n "$pid" ]; then ps -o %cpu,etime -p "$pid" >&2; sample "$pid" 3 -file "$work/sample.txt" >/dev/null 2>&1 || true; fi
fi
kill "$launch_pid" 2>/dev/null || true
cp "$container/Documents/smoke.log" "$log" 2>/dev/null || : > "$log"
grep -E '^(STEP|PLATFORM|SMOKE-RESULT)' "$log" || true
grep -q '^SMOKE-RESULT PASS' "$log" || { echo "smoke did not pass; see $log and $work/launch.log" >&2; head -c 3000 "$work/launch.log" >&2; xcrun simctl spawn "$udid" log show --last 3m --style compact --predicate 'process == "OneCrypto.IosSmoke" OR process == "ReportCrash" OR eventMessage CONTAINS "OneCrypto.IosSmoke"' 2>&1 | tail -40 | cut -c1-300 >&2; exit 1; }
"$repo/tools/check-availability.sh" "$log"

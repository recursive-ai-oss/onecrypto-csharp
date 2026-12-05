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
dotnet workload list 2>/dev/null | grep -q '^ios' || dotnet workload install ios >&2

echo "XCODE $(xcodebuild -version 2>&1 | tr '\n' ' ')"
out="$work/publish"
rm -rf "$out"
ONECRYPTO_ARTIFACTS="$work/artifacts" dotnet publish "$here/OneCrypto.IosSmoke.csproj" -c Release -r iossimulator-arm64 -v quiet -clp:NoSummary -o "$out" \
  | tee "$work/build.log"
app="$(find "$out" -maxdepth 2 -name '*.app' -type d | head -1)"
[ -n "$app" ] || { echo "no .app in $out" >&2; exit 1; }
echo "BUILD app=$(basename "$app") bytes=$(du -sk "$app" | cut -f1)KB"

# A fresh device on the newest installed iOS runtime.
runtime="$(xcrun simctl list runtimes available | sed -n 's/.*\(com\.apple\.CoreSimulator\.SimRuntime\.iOS-[0-9-]*\).*/\1/p' | tail -1)"
[ -n "$runtime" ] || { echo "no iOS simulator runtime is installed" >&2; exit 2; }
devtype="$(xcrun simctl list devicetypes | sed -n 's/.*(\(com\.apple\.CoreSimulator\.SimDeviceType\.iPhone-[^)]*\)).*/\1/p' | tail -1)"
udid="$(xcrun simctl create onecrypto-smoke "$devtype" "$runtime")"
cleanup() { xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true; xcrun simctl delete "$udid" >/dev/null 2>&1 || true; }
trap cleanup EXIT
xcrun simctl boot "$udid"
xcrun simctl bootstatus "$udid" -b >/dev/null
echo "SIMULATOR $runtime $devtype"
xcrun simctl install "$udid" "$app"
log="$work/smoke.log"
set +e
# --console attaches the app's standard output; the app exits 0 on a pass.
perl -e 'alarm shift; exec @ARGV' "$timeout_s" xcrun simctl launch --console-pty --terminate-running-process "$udid" "$bundle" > "$log" 2>&1
set -e
grep -E '^(STEP|PLATFORM|SMOKE-RESULT)' "$log" || true
grep -q '^SMOKE-RESULT PASS' "$log" || { echo "smoke did not pass; see $log" >&2; exit 1; }
"$repo/tools/check-availability.sh" "$log"

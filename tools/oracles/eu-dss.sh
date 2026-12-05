#!/usr/bin/env bash
# Installs the EU DSS demonstration bundle (released webapp, run as a black box through its REST API) and a Temurin JRE.
# Neither is ever opened: the bundle is unpacked only to start it. Installs into $ONECRYPTO_ORACLES/eu-dss-<version> and
# is a no-op when already present.
#
# Usage: tools/oracles/eu-dss.sh          # prints the install prefix on the last line
source "$(dirname "$0")/lib.sh"

DSS_VERSION=6.5.1
DSS_SHA256=f0e10bb218795b966824887a8c73b555ab9d88a8e84997882d3e5a807cc9cb37
DSS_URL="https://ec.europa.eu/digital-building-blocks/artifact/content/repositories/esignaturedss/eu/europa/ec/joinup/sd-dss/dss-demo-bundle/$DSS_VERSION/dss-demo-bundle-$DSS_VERSION.zip"
JRE_VERSION=21.0.13.1_2
JRE_SHA256=18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0
JRE_URL="https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_x64_linux_hotspot_$JRE_VERSION.tar.gz"
PREFIX="$ORACLES/eu-dss-$DSS_VERSION"

if [ ! -x "$PREFIX/jre/bin/java" ]; then
  mkdir -p "$PREFIX/jre"
  fetch_pinned "$JRE_URL" "$JRE_SHA256" "$ORACLES/src/temurin-jre-$JRE_VERSION.tar.gz" >&2
  tar -xzf "$ORACLES/src/temurin-jre-$JRE_VERSION.tar.gz" -C "$PREFIX/jre" --strip-components=1
fi
if [ ! -d "$PREFIX/bundle" ]; then
  fetch_pinned "$DSS_URL" "$DSS_SHA256" "$ORACLES/src/dss-demo-bundle-$DSS_VERSION.zip" >&2
  mkdir -p "$PREFIX/bundle"
  unzip -q "$ORACLES/src/dss-demo-bundle-$DSS_VERSION.zip" -d "$PREFIX/bundle"
fi
echo "$PREFIX"

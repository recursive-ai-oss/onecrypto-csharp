#!/usr/bin/env bash
# Prepares the EU DSS 6.5.1 release libraries (Maven Central, LGPL-2.1) and our small command-line driver, and prints the
# directory to export as ONECRYPTO_DSS_HOME. DSS is only ever executed, through its documented public API; no jar is opened
# and no source is read. Needs a JDK (11+) on PATH; Apache Maven 3.9.x is fetched into the oracle cache when missing.
source "$(dirname "$0")/lib.sh"
HERE=$(cd "$(dirname "$0")/../dss" && pwd)
DSS_VERSION=6.5.1
MVN_VERSION=3.9.9
MVN_SHA512=a555254d6b53d267965a3404ecb14e53c3827c09c3b94b5678835887ab404556bfaf78dcfe03ba76fa2508649dca8531c74bca4d5846513522404d48e8c4ac8b
OUT="$ORACLES/eu-dss-$DSS_VERSION"
if [ ! -f "$OUT/driver.jar" ]; then
  mkdir -p "$OUT"
  mvn_tgz="$ORACLES/src/apache-maven-$MVN_VERSION-bin.tar.gz"
  if ! command -v mvn >/dev/null; then
    [ -s "$mvn_tgz" ] || curl -fsSL --retry 3 -o "$mvn_tgz" "https://archive.apache.org/dist/maven/maven-3/$MVN_VERSION/binaries/apache-maven-$MVN_VERSION-bin.tar.gz"
    echo "$MVN_SHA512  $mvn_tgz" | sha512sum -c - >&2
    tar -xzf "$mvn_tgz" -C "$ORACLES"
    export PATH="$ORACLES/apache-maven-$MVN_VERSION/bin:$PATH"
  fi
  mvn -q -B -f "$HERE/pom.xml" -Dmaven.repo.local="$ORACLES/src/m2" dependency:copy-dependencies -DoutputDirectory="$OUT/lib" >&2
  mkdir -p "$OUT/classes"
  javac -nowarn -cp "$OUT/lib/*" -d "$OUT/classes" "$HERE"/src/*.java >&2
  (cd "$OUT/classes" && jar cf "$OUT/driver.jar" .)
fi
java -version 2>&1 | head -1 | sed 's/^/java: /' >&2
ls "$OUT/lib" | grep -E '^dss-(cades|validation|service)-' >&2 || true
echo "$OUT"

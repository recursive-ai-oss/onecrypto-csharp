#!/usr/bin/env bash
# Installs the EU DSS demonstration bundle (a released webapp) and a Temurin JRE user-locally, and runs the webapp so its REST
# validation service can be used as a black-box oracle for AdES verdicts. Linux x64 only. The webapp is only ever executed:
# neither its jars nor its sources are opened.
#   tools/oracles/eu-dss.sh                 -> installs (idempotent), prints the install directory
#   eval "$(tools/oracles/eu-dss.sh --env)" -> exports JAVA_HOME, ONECRYPTO_DSS_HOME and ONECRYPTO_DSS_URL
#   tools/oracles/eu-dss.sh --start [port]  -> starts the server (default port 8089), waits until it answers, prints its URL
#   tools/oracles/eu-dss.sh --stop          -> stops it
#   tools/oracles/eu-dss.sh --versions      -> the versions as the oracle reports itself (JRE, Tomcat, the bundle's name)
# Validation is served at $ONECRYPTO_DSS_URL/services/rest/validation/validateSignature (the REST API the bundle documents).
# Pins: dss-demo-bundle 6.5.1 (published at ec.europa.eu/digital-building-blocks/artifact, LGPL-2.1 for DSS), SHA-256 below;
# Temurin 21.0.13.1+2 JRE (GPLv2 with Classpath Exception), SHA-256 below. The bundle is 617 MB and the download is slow
# (about 15 minutes); only Tomcat and the webapp are extracted from it, its bundled Windows JRE is not used.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ver=6.5.1
dir=$ORACLES/eu-dss-$ver
bundle=dss-demo-bundle-$ver
zip=$dir/dl/$bundle.zip
jre_name=OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz
bundle_sha=f0e10bb218795b966824887a8c73b555ab9d88a8e84997882d3e5a807cc9cb37
jre_sha=18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0
port=${2:-${ONECRYPTO_DSS_PORT:-8089}}

install() {
  [ -f "$dir/.installed" ] && return 0
  mkdir -p "$dir/dl"
  fetch_pinned "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/$jre_name" "$jre_sha" "$dir/dl/$jre_name"
  fetch_pinned "https://ec.europa.eu/digital-building-blocks/artifact/repository/esignaturedss/eu/europa/ec/joinup/sd-dss/dss-demo-bundle/$ver/$bundle.zip" "$bundle_sha" "$zip"
  rm -rf "$dir/jre" "$dir/tomcat"; mkdir -p "$dir/jre"
  tar -xzf "$dir/dl/$jre_name" -C "$dir/jre" --strip-components=1
  unzip -q -o "$zip" "$bundle/apache-tomcat-*/*" -d "$dir/x"
  mv "$dir"/x/$bundle/apache-tomcat-* "$dir/tomcat"; rm -rf "$dir/x"
  chmod +x "$dir"/tomcat/bin/*.sh
  touch "$dir/.installed"
}

env_lines() {
  echo "export JAVA_HOME=$dir/jre ONECRYPTO_DSS_HOME=$dir ONECRYPTO_DSS_URL=http://127.0.0.1:$port"
}

base=$dir/base
case "${1:-}" in
  --env) install; env_lines ;;
  --versions)
    install
    "$dir/jre/bin/java" -version 2>&1 | head -1
    JAVA_HOME=$dir/jre "$dir/tomcat/bin/version.sh" 2>/dev/null | grep -E 'Server version|JVM Version' || true
    echo "$bundle" ;;
  --start)
    install
    rm -rf "$base"; mkdir -p "$base"/{logs,temp,work,webapps}
    cp -r "$dir/tomcat/conf" "$base/conf"
    # a private HTTP port and a private shutdown port; AJP stays off (it is commented out in the stock configuration)
    sed -i -e "s/port=\"8080\"/port=\"$port\" address=\"127.0.0.1\"/" -e "s/port=\"8005\"/port=\"$((port + 1000))\"/" "$base/conf/server.xml"
    ln -s "$(ls "$dir"/tomcat/webapps/ROOT.war 2>/dev/null || true)" "$base/webapps/ROOT.war" 2>/dev/null || true
    [ -e "$base/webapps/ROOT.war" ] || { echo "the bundle's ROOT.war is missing" >&2; exit 4; }
    export JAVA_HOME=$dir/jre CATALINA_HOME=$dir/tomcat CATALINA_BASE=$base CATALINA_PID=$base/pid
    export CATALINA_OPTS="-Xmx${ONECRYPTO_DSS_HEAP:-2g} -Djava.io.tmpdir=$base/temp"
    "$dir/tomcat/bin/catalina.sh" start >"$base/logs/start.out" 2>&1
    for _ in $(seq 1 180); do
      if curl -s -o /dev/null -m 3 "http://127.0.0.1:$port/services/rest/validation/swagger-ui/index.html" 2>/dev/null; then echo "http://127.0.0.1:$port"; exit 0; fi
      sleep 2
    done
    echo "the server did not answer within 6 minutes; see $base/logs" >&2; exit 5 ;;
  --stop)
    export JAVA_HOME=$dir/jre CATALINA_HOME=$dir/tomcat CATALINA_BASE=$base CATALINA_PID=$base/pid
    [ -f "$base/pid" ] && "$dir/tomcat/bin/catalina.sh" stop 10 -force >/dev/null 2>&1 || true ;;
  "") install; echo "$dir" ;;
  *) echo "usage: $0 [--env|--start [port]|--stop|--versions]" >&2; exit 2 ;;
esac

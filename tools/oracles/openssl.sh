#!/usr/bin/env bash
# Installs the pinned OpenSSL release used as a black-box oracle (ML-KEM, ML-DSA, SLH-DSA, Ed448, CMS, ts, ocsp).
# The release tarball is fetched, checked against its published SHA-256 and built with its standard toolchain; the
# build tree is never opened or read. Installs into $ONECRYPTO_ORACLES/openssl-<version> (default ~/onecrypto/oracles)
# and is a no-op when that install already reports the right version, so any Linux or macOS machine can provision
# itself at the start of a job.
#
# Usage: tools/oracles/openssl.sh            # prints the install prefix on the last line
#        eval "$(tools/oracles/openssl.sh --env)"  # exports ONECRYPTO_OPENSSL_HOME, ONECRYPTO_OPENSSL, ONECRYPTO_OPENSSL_LIB
source "$(dirname "$0")/lib.sh"

VERSION=3.5.9
SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
URL="https://www.openssl.org/source/openssl-$VERSION.tar.gz"
PREFIX="$ORACLES/openssl-$VERSION"

libdir() { if [ -d "$PREFIX/lib64" ]; then echo "$PREFIX/lib64"; else echo "$PREFIX/lib"; fi; }

installed() {
  [ -x "$PREFIX/bin/openssl" ] || return 1
  local lib; lib=$(libdir)
  LD_LIBRARY_PATH="$lib" DYLD_LIBRARY_PATH="$lib" "$PREFIX/bin/openssl" version 2>/dev/null | grep -q "OpenSSL $VERSION "
}

if ! installed; then
  tarball="$ORACLES/src/openssl-$VERSION.tar.gz"
  fetch_pinned "$URL" "$SHA256" "$tarball" >&2
  build="$ORACLES/src/openssl-$VERSION-build"
  rm -rf "$build"
  mkdir -p "$build"
  tar -xzf "$tarball" -C "$build" --strip-components=1
  jobs=${ONECRYPTO_BUILD_JOBS:-4}
  (
    cd "$build"
    ./Configure --prefix="$PREFIX" --openssldir="$PREFIX/ssl" no-tests shared >"$ORACLES/src/openssl-$VERSION-configure.log" 2>&1
    nice make -j"$jobs" >"$ORACLES/src/openssl-$VERSION-make.log" 2>&1
    make install_sw >"$ORACLES/src/openssl-$VERSION-install.log" 2>&1
  )
  rm -rf "$build"
  installed || { echo "OpenSSL $VERSION did not install correctly; see $ORACLES/src/openssl-$VERSION-*.log" >&2; exit 1; }
fi

if [ "${1:-}" = "--env" ]; then
  lib=$(libdir)
  echo "export ONECRYPTO_OPENSSL_HOME='$PREFIX' ONECRYPTO_OPENSSL='$PREFIX/bin/openssl' ONECRYPTO_OPENSSL_LIB='$lib'"
else
  echo "$PREFIX"
fi

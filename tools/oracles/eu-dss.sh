#!/usr/bin/env bash
# The one entry point to the EU DSS 6.5.1 black-box oracle (DSS release libraries from Maven Central plus our driver in tools/dss;
# see eu-dss-cades.sh, which prepares them). DSS is only executed through its documented public API: no jar is opened, no source is read.
#   tools/oracles/eu-dss.sh                 -> prepares (idempotent) and prints the directory to export as ONECRYPTO_DSS_HOME
#   eval "$(tools/oracles/eu-dss.sh --env)" -> exports ONECRYPTO_DSS_HOME and DSS (a command prefix for the driver)
#   tools/oracles/eu-dss.sh --run validate --in sig.pdf --anchor root.cer [--time ISO] [--offline | --crl a.crl] [--etsi out.xml] [--simple out.xml]
# Verbs: validate (CAdES, XAdES, PAdES, ASiC; trust by --anchor, so test PKIs work, and by --tl for Trusted Lists), sign and extend (CAdES, ASiC, and XAdES with --xades).
# Needs a JDK (11+) on PATH, as on the worker nodes; Maven is fetched into the oracle cache when missing.
here=$(dirname "${BASH_SOURCE[0]}")
home=$("$here/eu-dss-cades.sh" 2>/dev/null | tail -1) || exit $?
case "${1:-}" in
  --env) echo "export ONECRYPTO_DSS_HOME=$home DSS='java -Djava.awt.headless=true -cp $home/driver.jar:$home/lib/* DssDriver'" ;;
  --run) shift; exec java -Djava.awt.headless=true -cp "$home/driver.jar:$home/lib/*" DssDriver "$@" ;;
  "") echo "$home" ;;
  *) echo "usage: $0 [--env|--run VERB ...]" >&2; exit 2 ;;
esac

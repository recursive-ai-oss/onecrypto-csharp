Signatures produced by the EU DSS demonstration bundle 6.5.1 (REST signature service, run as a black box by `tools/oracles/dss-sign.py`) over
a throwaway P-256 key made with OpenSSL for the purpose. They test that we verify what another implementation writes; nothing here is a real key.

- `enveloped-B-B.xml`: XAdES-BASELINE-B, enveloped. DSS writes the enveloped form with an XPath Filter 2.0 `subtract` of `/descendant::ds:Signature`
  where our own signer writes the enveloped-signature transform.

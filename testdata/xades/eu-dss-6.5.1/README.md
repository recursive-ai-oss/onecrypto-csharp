Signatures produced once by the EU DSS demonstration webapp 6.5.1 (its REST signature service, run as a black box with helper scripts that are no longer in the repository) over
a throwaway P-256 key made with OpenSSL for the purpose. They test that we verify what another implementation writes; nothing here is a real key.

- `enveloped-B-B.xml`: XAdES-BASELINE-B, enveloped. DSS writes the enveloped form with an XPath Filter 2.0 `subtract` of `/descendant::ds:Signature`
  where our own signer writes the enveloped-signature transform.

The same kind of signature is now made by `tools/oracles/eu-dss.sh --run sign --xades ...`, which drives the DSS release libraries directly; `DssInteropTests` does that on every run of the differential instead of reading these files.

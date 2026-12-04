Generated test keys (throwaway, no password): an Ed25519 certificate with an X25519 encryption subkey and an added
ML-KEM-768 + X25519 encryption subkey (RFC 9980), once as a version 4 key and once as a version 6 key. Made with
`PgpKeyGenerator.Generate` (profiles `Rfc4880Curve25519` and `Rfc9580`) and `PgpKeyEditor.AddSubkey(..., PgpSubkeyKind.PostQuantumEncryption, ...)`.
Used by `tools/oracles/pqc-interop.sh`.

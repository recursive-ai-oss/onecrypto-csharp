Generated test keys (throwaway, no password): an Ed25519 certificate with an X25519 encryption subkey and an added
ML-KEM-768 + X25519 encryption subkey (RFC 9980), once as a version 4 key and once as a version 6 key. Made by `tools/oracles/pq-subkey-fixtures.cs` (`dotnet run tools/oracles/pq-subkey-fixtures.cs -- testdata/openpgp/pq-subkey`; fresh random keys each run).
Used by `tools/oracles/pqc-interop.sh`.
